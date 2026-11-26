"""High-throughput batch ingestion, agent enrollment, and adaptive policy routes."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from typing import Any

import anyio
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError as PydanticValidationError

from server.api.deps import (
    AgentPrincipal,
    _extract_token,
    authenticate_agent_request,
    get_storage,
    require_agent,
    resolve_operator_token,
    verify_agent_identity,
)
from server.api.errors import AuthenticationError, ForbiddenError
from server.config import config
from server.ingestion.admission import AdmissionController
from server.ingestion.decompression import DecompressionError, decompress_bytes_bounded, read_bounded_payload
from server.ingestion.models import (
    AgentPolicyResponse,
    AgentRegisterRequest,
    AgentRegisterResponse,
    BatchAckResponse,
    BatchStatusResponse,
    TelemetryBatch,
    batch_to_internal_payload,
    canonical_batch_digest,
)
from server.ingestion.sequence_tracker import EndpointSequenceTracker
from server.monitoring.ingestion_metrics import ingestion_metrics
from server.plugin_registry import registry
from shared.protocol import CRYPTO_SCHEME_AESGCM, CRYPTO_SCHEME_HPKE

logger = logging.getLogger("insiedr.api.ingestion")

router = APIRouter(prefix="/api/v1", tags=["High-Throughput Ingestion"])

MAX_COMPRESSED_BATCH_BYTES = 2 * 1024 * 1024
MAX_DECODED_BATCH_BYTES = 8 * 1024 * 1024

admission_controller = AdmissionController()
sequence_tracker = EndpointSequenceTracker()


def _is_https_request(request: Request) -> bool:
    is_secure = getattr(request, "is_secure", False)
    if not is_secure and hasattr(request, "url"):
        is_secure = request.url.scheme == "https"
    client_host = getattr(getattr(request, "client", None), "host", "") or ""
    is_trusted_proxy = (
        not client_host
        or client_host in ("127.0.0.1", "::1", "localhost", "testclient")
        or client_host.startswith(
            ("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.",
             "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.",
             "172.31.", "192.168.")
        )
    )
    if not is_secure and is_trusted_proxy and hasattr(request, "headers"):
        is_secure = request.headers.get("x-forwarded-proto", "").lower() == "https"
    return bool(is_secure)


def _decode_batch_request_body(raw_bytes: bytes, request: Request) -> tuple[TelemetryBatch, dict[str, Any]]:
    """Parse either a plain TelemetryBatch JSON or a WireEnvelope-wrapped TelemetryBatch."""
    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid UTF-8 JSON body") from exc

    if not isinstance(obj, dict):
        raise ValueError("Batch request body must be a JSON object")

    scheme = obj.get("scheme") or request.headers.get("X-CRYPTO-SCHEME")
    if scheme in (CRYPTO_SCHEME_AESGCM, CRYPTO_SCHEME_HPKE):
        plugin = registry.get(str(scheme))
        if plugin is None:
            raise ValueError(f"Unsupported crypto scheme: {scheme}")
        if hasattr(plugin, "validate_envelope"):
            plugin.validate_envelope(obj)
        plaintext = plugin.decrypt(obj)
        inner_encoding = obj.get("compression") or request.headers.get("X-PAYLOAD-COMPRESSION")
        if inner_encoding:
            plaintext = decompress_bytes_bounded(plaintext, str(inner_encoding), MAX_DECODED_BATCH_BYTES)
        batch = TelemetryBatch.model_validate_json(plaintext)
        envelope = dict(obj)
        envelope.setdefault("payload_id", str(batch.batch_id))
        envelope.setdefault("scheme", str(scheme))
        return batch, envelope

    batch = TelemetryBatch.model_validate(obj)
    digest = canonical_batch_digest(obj)
    envelope = {
        "protocol_version": "2.0",
        "scheme": "tls-batch-v1",
        "key_id": "tls",
        "payload_id": str(batch.batch_id),
        "created_at": batch.events[0].event_time.isoformat(),
        "ciphertext": digest,
        "batch_digest": digest,
    }
    return batch, envelope


def _build_policy_payload(request: Request) -> tuple[str, dict[str, Any], dict[str, Any], str | None]:
    controller = getattr(request.app.state, "admission_controller", admission_controller)
    spool_usage, disk_usage, queue_age, pressure_state = controller.current_pressure()
    policy_matrix = {
        "policy_version": "v1-audit-default",
        "audit_only_mode": True,
        "warn_timeout_secs": 30,
        "offline_warn_fallback": "audit",
        "rules": [
            {
                "id": "POL-USB-RESTRICTED",
                "sensitivity": "restricted",
                "channel": "usb",
                "destination_trust": "untrusted_external",
                "user_scope": "*",
                "action": "warn_justify",
                "reason": "Audit/Warn before writing restricted material to untrusted removable USB",
            }
        ],
    }
    sig_hmac = None
    try:
        from shared.crypto_utils import sign_hmac_sha256

        secret = config.load_aes_key()
        canonical = json.dumps(policy_matrix, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig_hmac = sign_hmac_sha256(secret, canonical)
    except Exception:
        sig_hmac = None
    throttle_hint = {
        "pressure_state": pressure_state,
        "spool_usage": round(spool_usage, 3),
        "disk_usage": round(disk_usage, 3),
        "queue_age_seconds": round(queue_age, 2),
        "allow_background_replay": pressure_state == "normal",
    }
    return pressure_state, throttle_hint, policy_matrix, sig_hmac


def build_control_directive(
    request: Request,
    *,
    pending_tasks: list[dict[str, Any]] | None = None,
    config_update: dict[str, Any] | None = None,
) -> dict[str, Any]:
    pressure_state, throttle_hint, policy_matrix, sig_hmac = _build_policy_payload(request)
    formatted_tasks = [
        {
            "task_id": t["task_id"],
            "command": t["command"],
            "params": t.get("params") or {},
            "signature": t.get("signature"),
        }
        for t in (pending_tasks or [])
    ]
    return {
        "policy_version": str(policy_matrix.get("policy_version") or "v1"),
        "pressure_state": pressure_state,
        "allow_background_replay": bool(throttle_hint.get("allow_background_replay", True)),
        "policy_matrix": policy_matrix,
        "signature_hmac": sig_hmac,
        "pending_tasks": formatted_tasks,
        "config_update": config_update,
    }


@router.post("/ingest/batch", status_code=202, response_model=BatchAckResponse)
async def ingest_batch(request: Request, storage=Depends(get_storage)):
    started = time.monotonic()
    state = request.app.state
    state.ingest_in_flight = getattr(state, "ingest_in_flight", 0) + 1
    reserved = 0
    controller = getattr(state, "admission_controller", admission_controller)
    try:
        if config.require_https and not _is_https_request(request):
            return JSONResponse({"ok": False, "error": "HTTPS is required for telemetry ingestion"}, status_code=403)

        try:
            agent = authenticate_agent_request(request)
        except AuthenticationError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=401)
        except ForbiddenError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=403)

        try:
            raw = await read_bounded_payload(
                request,
                max_compressed_bytes=MAX_COMPRESSED_BATCH_BYTES,
                max_decoded_bytes=MAX_DECODED_BATCH_BYTES,
            )
        except DecompressionError as exc:
            ingestion_metrics.inc("ingest_rejected_batches_total")
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=exc.status_code)

        try:
            batch, envelope = _decode_batch_request_body(raw, request)
        except PydanticValidationError as exc:
            ingestion_metrics.inc("ingest_rejected_batches_total")
            return JSONResponse({"ok": False, "error": "Batch validation failed", "details": exc.errors()}, status_code=422)
        except DecompressionError as exc:
            ingestion_metrics.inc("ingest_rejected_batches_total")
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=exc.status_code)
        except ValueError as exc:
            ingestion_metrics.inc("ingest_rejected_batches_total")
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=422)

        ingestion_metrics.inc("ingest_received_events_total", batch.event_count)

        try:
            verify_agent_identity(str(batch.endpoint_id), agent)
        except AuthenticationError as exc:
            ingestion_metrics.inc("ingest_rejected_batches_total")
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=401)
        except ForbiddenError as exc:
            ingestion_metrics.inc("ingest_rejected_batches_total")
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=403)

        effective_priority = controller.validate_priority(batch.priority, batch.events)
        decision = controller.check(
            tenant_id=agent.tenant_id,
            endpoint_id=str(batch.endpoint_id),
            event_count=batch.event_count,
            payload_bytes=len(raw),
            priority=effective_priority,
        )
        if not decision.allowed:
            if decision.status_code == 429:
                ingestion_metrics.inc("agent_throttled_total")
            else:
                ingestion_metrics.inc("ingest_rejected_batches_total")
            retry_secs = max(1, (decision.retry_after_ms + 999) // 1000)
            return JSONResponse(
                {
                    "ok": False,
                    "error": decision.reason,
                    "retry_after_ms": decision.retry_after_ms,
                    "pressure_state": decision.pressure_state,
                },
                status_code=decision.status_code,
                headers={"Retry-After": str(retry_secs)},
            )

        if storage is None:
            return JSONResponse(
                {"ok": False, "error": "storage is not configured"},
                status_code=503,
                headers={"Retry-After": "5"},
            )

        reserved = controller.enter(len(raw))
        if not reserved:
            ingestion_metrics.inc("agent_throttled_total")
            return JSONResponse(
                {"ok": False, "error": "ingestion concurrency saturated", "retry_after_ms": 1000},
                status_code=503,
                headers={"Retry-After": "1"},
            )

        internal_payload = batch_to_internal_payload(batch)
        internal_payload["priority"] = effective_priority
        internal_payload["_preserve_event_ids"] = True

        def _persist() -> bool:
            batch_id_str = str(batch.batch_id)
            atomic_dedup = getattr(storage, "atomic_payload_deduplication", False)
            ensure_live = getattr(storage, "ensure_live", None)
            if callable(ensure_live) or not atomic_dedup:
                get_payload = getattr(storage, "get_payload", None)
                if callable(get_payload):
                    existing = get_payload(batch_id_str)
                    if existing:
                        if str(existing.get("agent_id")) != str(batch.endpoint_id):
                            raise ValueError("conflicting batch_id for different endpoint")
                        existing_cipher = existing.get("ciphertext_hash")
                        new_cipher = hashlib.sha256(str(envelope.get("ciphertext", "")).encode()).hexdigest() if envelope.get("ciphertext") else None
                        if existing_cipher and new_cipher and existing_cipher != new_cipher:
                            raise ValueError("conflicting batch_id with different payload checksum")
                        if callable(ensure_live):
                            ensure_live(batch_id_str)
                        return False
            inserted = storage.store_raw_payload(envelope, internal_payload)
            return inserted is not False

        try:
            persisted = await anyio.to_thread.run_sync(_persist)
        except ValueError as conflict_exc:
            msg = str(conflict_exc).lower()
            if "duplicate" in msg or "conflict" in msg:
                ingestion_metrics.inc("ingest_rejected_batches_total")
                return JSONResponse(
                    {"ok": False, "error": str(conflict_exc), "batch_id": str(batch.batch_id)},
                    status_code=409,
                )
            ingestion_metrics.inc("ingest_rejected_batches_total")
            return JSONResponse({"ok": False, "error": str(conflict_exc)}, status_code=422)
        except Exception as exc:
            logger.warning("Batch persistence failed for %s: %s", batch.batch_id, exc)
            return JSONResponse(
                {"ok": False, "error": "durable persistence temporarily unavailable"},
                status_code=503,
                headers={"Retry-After": "5"},
            )

        if persisted:
            if not getattr(type(storage), "risk_in_replay", False):
                ingestion_metrics.inc("ingest_accepted_events_total", batch.event_count)
                try:
                    from server.api.events import dispatch_agent_event, dispatch_telemetry_event
                    dispatch_telemetry_event(str(batch.batch_id))
                    dispatch_agent_event({
                        "agent_id": str(batch.endpoint_id),
                        "hostname": internal_payload["hostname"],
                        "username": internal_payload["username"],
                        "status": "active",
                        "collected_at": internal_payload["collected_at"],
                    })
                except Exception:
                    pass
            gaps = sequence_tracker.observe(
                str(batch.endpoint_id),
                batch.agent_epoch,
                batch.sequence_start,
                batch.sequence_end,
            )
            if gaps:
                ingestion_metrics.inc("agent_sequence_gaps_total", gaps)
        else:
            if not getattr(type(storage), "risk_in_replay", False):
                ingestion_metrics.inc("ingest_duplicate_events_total", batch.event_count)

        def _process_control_and_piggyback() -> dict[str, Any]:
            from server.api.agents import record_agent_task_result_sync

            if batch.heartbeat is not None and hasattr(storage, "upsert_agent_heartbeat"):
                hb = batch.heartbeat
                hb_metrics = hb.metrics.model_dump() if hb.metrics is not None else {}
                try:
                    import inspect as _inspect

                    hb_kwargs: dict[str, Any] = {
                        "agent_id": str(batch.endpoint_id),
                        "hostname": hb.hostname or internal_payload["hostname"],
                        "ip_address": hb.ip_address or getattr(getattr(request, "client", None), "host", "127.0.0.1"),
                        "agent_version": hb.agent_version or "2.0.0",
                        "status": hb.status or "healthy",
                        "metrics": hb_metrics,
                        "config_version": hb.config_version or "v1.0",
                    }
                    sig = _inspect.signature(storage.upsert_agent_heartbeat)
                    if "tenant_id" in sig.parameters or any(
                        p.kind == _inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                    ):
                        hb_kwargs["tenant_id"] = agent.tenant_id
                    storage.upsert_agent_heartbeat(**hb_kwargs)
                except Exception as hb_exc:
                    logger.warning("Piggybacked heartbeat upsert failed for %s: %s", batch.endpoint_id, hb_exc)

            if batch.task_results:
                for tres in batch.task_results:
                    record_agent_task_result_sync(
                        storage,
                        str(batch.endpoint_id),
                        agent.tenant_id,
                        tres.task_id,
                        tres.status,
                        tres.exit_code,
                        tres.message,
                        tres.timestamp,
                    )

            pending_tasks: list[dict[str, Any]] = []
            if hasattr(storage, "get_pending_agent_tasks"):
                try:
                    pending_tasks = storage.get_pending_agent_tasks(str(batch.endpoint_id))
                    if pending_tasks and hasattr(storage, "mark_tasks_dispatched"):
                        storage.mark_tasks_dispatched([t["task_id"] for t in pending_tasks])
                except Exception as task_exc:
                    logger.warning("Failed fetching pending tasks during batch ingest for %s: %s", batch.endpoint_id, task_exc)

            return build_control_directive(request, pending_tasks=pending_tasks)

        control_directive = await anyio.to_thread.run_sync(_process_control_and_piggyback)
        ingestion_metrics.observe("ingest_ack_latency_seconds", time.monotonic() - started)
        return BatchAckResponse(
            batch_id=str(batch.batch_id),
            accepted_events=batch.event_count,
            duplicate=not persisted,
            retry_after_ms=0,
            control=control_directive,
        )
    finally:
        if reserved:
            controller.leave(reserved)
        state.ingest_in_flight -= 1


@router.get("/ingest/status/{batch_id}", response_model=BatchStatusResponse)
async def get_batch_status(batch_id: str, request: Request, storage=Depends(get_storage)):
    if config.agent_auth_enforced or config.operator_auth_enforced:
        op_token = _extract_token(request, specific_header="X-Operator-Key")
        if resolve_operator_token(op_token) is None:
            authenticate_agent_request(request)

    if storage is None:
        return JSONResponse({"ok": False, "error": "storage is not configured"}, status_code=503)

    def _lookup():
        getter = getattr(storage, "get_batch_status", None)
        if callable(getter):
            return getter(batch_id)
        existing = storage.get_payload(batch_id) if hasattr(storage, "get_payload") else None
        if existing:
            return {
                "batch_id": batch_id,
                "endpoint_id": existing.get("agent_id"),
                "status": "durably_accepted",
                "received_at": None,
            }
        return None

    info = await anyio.to_thread.run_sync(_lookup)
    if not info:
        return BatchStatusResponse(batch_id=batch_id, status="not_found")
    return BatchStatusResponse(**info)


@router.post("/agent/register", response_model=AgentRegisterResponse)
async def register_agent(
    body: AgentRegisterRequest,
    request: Request,
    storage=Depends(get_storage),
):
    if config.agent_auth_enforced or config.operator_auth_enforced:
        authorized = False
        op_token = _extract_token(request, specific_header="X-Operator-Key")
        if resolve_operator_token(op_token) is not None:
            authorized = True
        enrollment_secret = os.environ.get("INSIEDR_ENROLLMENT_TOKEN")
        provided_enroll = request.headers.get("X-Enrollment-Token") or _extract_token(request)
        if enrollment_secret and provided_enroll and hmac.compare_digest(provided_enroll, enrollment_secret):
            authorized = True
        if not authorized:
            # Allow an already authenticated agent to rotate its credential.
            agent = authenticate_agent_request(request)
            verify_agent_identity(body.endpoint_id, agent)

    if storage is None or not hasattr(storage, "register_agent_credential"):
        return JSONResponse({"ok": False, "error": "credential storage unavailable"}, status_code=503)

    issued_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(issued_token.encode("utf-8")).hexdigest()
    await anyio.to_thread.run_sync(
        lambda: storage.register_agent_credential(
            body.endpoint_id,
            token_hash,
            hostname=body.hostname,
            agent_epoch=body.agent_epoch,
        )
    )
    return AgentRegisterResponse(
        endpoint_id=body.endpoint_id,
        agent_token=issued_token,
        token_issued=True,
    )


@router.get("/agent/policy", response_model=AgentPolicyResponse)
async def get_agent_policy(
    request: Request,
    agent: AgentPrincipal = Depends(require_agent),
):
    pressure_state, throttle_hint, policy_matrix, sig_hmac = _build_policy_payload(request)
    recommended_interval = 2000 if pressure_state == "normal" else 5000 if pressure_state == "elevated" else 15000

    return AgentPolicyResponse(
        policy_version="v1",
        heartbeat_interval_seconds=30,
        batching={
            "max_events": 500,
            "max_uncompressed_bytes": 1048576,
            "flush_interval_ms": recommended_interval,
            "flush_jitter_ms": 500,
        },
        compression={"algorithm": "zstd", "level": 3},
        spool={
            "persistent": True,
            "max_size_mb": 1024,
            "segment_size_mb": 16,
            "high_watermark_percent": 75,
            "critical_watermark_percent": 90,
        },
        transport={
            "connect_timeout_seconds": 5,
            "request_timeout_seconds": 15,
            "max_inflight_batches": 1,
            "retry_initial_ms": 1000,
            "retry_max_ms": 60000,
            "retry_jitter": True,
        },
        throttle_hint=throttle_hint,
        policy_matrix=policy_matrix,
        signature_hmac=sig_hmac,
    )
