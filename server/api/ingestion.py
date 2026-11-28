"""High-throughput batch ingestion, agent enrollment, and adaptive policy routes."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from typing import Any, Mapping

import anyio
from fastapi import APIRouter, Depends, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, Response
from google.protobuf.message import DecodeError as ProtoDecodeError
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
from server.ingestion.kafka_buffer import submit_telemetry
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
from server.proto import config_pb2
from server.proto.codec import (
    telemetry_batch_proto_to_model,
    verify_config_envelope_ed25519,
    wire_envelope_proto_to_dict,
)
from shared.protocol import (
    CRYPTO_SCHEME_AESGCM,
    CRYPTO_SCHEME_HPKE,
    INGEST_CONTENT_TYPE,
    INGEST_PROTOBUF_CONTENT_TYPE,
)

logger = logging.getLogger("insiedr.api.ingestion")

router = APIRouter(prefix="/api/v1", tags=["High-Throughput Ingestion"])
ws_ingest_router = APIRouter(tags=["High-Throughput Ingestion WebSocket"])

MAX_COMPRESSED_BATCH_BYTES = 2 * 1024 * 1024
MAX_DECODED_BATCH_BYTES = 8 * 1024 * 1024

admission_controller = AdmissionController()
sequence_tracker = EndpointSequenceTracker()


class UnsupportedMediaTypeError(ValueError):
    status_code = 415


def _normalize_content_type(raw: str | None) -> str:
    return (raw or "").split(";", 1)[0].strip().lower()


def _is_https_request(request: Any) -> bool:
    is_secure = getattr(request, "is_secure", False)
    if not is_secure and hasattr(request, "url"):
        is_secure = request.url.scheme in ("https", "wss")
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


def _decode_protobuf_batch_bytes(raw_bytes: bytes, headers: Mapping[str, str]) -> tuple[TelemetryBatch, dict[str, Any]]:
    """Parse either a WireEnvelopeProto or a raw TelemetryBatchProto binary buffer."""
    header_scheme = headers.get("X-CRYPTO-SCHEME") or headers.get("x-crypto-scheme")
    envelope_obj: dict[str, Any] | None = None
    content_format = "protobuf"

    if header_scheme in (CRYPTO_SCHEME_AESGCM, CRYPTO_SCHEME_HPKE):
        envelope_obj, content_format = wire_envelope_proto_to_dict(raw_bytes)
    else:
        try:
            candidate_env, candidate_fmt = wire_envelope_proto_to_dict(raw_bytes)
            if candidate_env.get("scheme") in (CRYPTO_SCHEME_AESGCM, CRYPTO_SCHEME_HPKE) and candidate_env.get("ciphertext"):
                envelope_obj = candidate_env
                content_format = candidate_fmt
        except Exception:
            envelope_obj = None

    if envelope_obj is not None:
        scheme = str(envelope_obj.get("scheme") or "")
        plugin = registry.get(scheme)
        if plugin is None:
            raise ValueError(f"Unsupported crypto scheme: {scheme}")
        if hasattr(plugin, "validate_envelope"):
            plugin.validate_envelope(envelope_obj)
        plaintext = plugin.decrypt(envelope_obj)
        inner_encoding = envelope_obj.get("compression") or headers.get("X-PAYLOAD-COMPRESSION") or headers.get("x-payload-compression")
        if inner_encoding:
            plaintext = decompress_bytes_bounded(plaintext, str(inner_encoding), MAX_DECODED_BATCH_BYTES)
        if content_format == "json":
            batch = TelemetryBatch.model_validate_json(plaintext)
        else:
            batch = telemetry_batch_proto_to_model(plaintext)
        envelope = dict(envelope_obj)
        envelope.setdefault("payload_id", str(batch.batch_id))
        envelope.setdefault("scheme", scheme)
        return batch, envelope

    batch = telemetry_batch_proto_to_model(raw_bytes)
    digest = hashlib.sha256(raw_bytes).hexdigest()
    created_at = batch.events[0].event_time.isoformat() if batch.events else ""
    envelope = {
        "protocol_version": "2.0",
        "scheme": "tls-protobuf-v1",
        "key_id": "tls",
        "payload_id": str(batch.batch_id),
        "created_at": created_at,
        "ciphertext": digest,
        "batch_digest": digest,
    }
    return batch, envelope


def _decode_json_batch_bytes(raw_bytes: bytes, headers: Mapping[str, str]) -> tuple[TelemetryBatch, dict[str, Any]]:
    """Parse either a plain TelemetryBatch JSON or a WireEnvelope-wrapped TelemetryBatch."""
    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid UTF-8 JSON body") from exc

    if not isinstance(obj, dict):
        raise ValueError("Batch request body must be a JSON object")

    scheme = obj.get("scheme") or headers.get("X-CRYPTO-SCHEME") or headers.get("x-crypto-scheme")
    if scheme in (CRYPTO_SCHEME_AESGCM, CRYPTO_SCHEME_HPKE):
        plugin = registry.get(str(scheme))
        if plugin is None:
            raise ValueError(f"Unsupported crypto scheme: {scheme}")
        if hasattr(plugin, "validate_envelope"):
            plugin.validate_envelope(obj)
        plaintext = plugin.decrypt(obj)
        inner_encoding = obj.get("compression") or headers.get("X-PAYLOAD-COMPRESSION") or headers.get("x-payload-compression")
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


def _decode_batch_request_body(
    raw_bytes: bytes,
    request: Any,
    *,
    force_protobuf: bool = False,
) -> tuple[TelemetryBatch, dict[str, Any]]:
    """Content-Type aware batch decoder supporting application/x-protobuf and application/json."""
    headers = getattr(request, "headers", {}) or {}
    content_type = _normalize_content_type(headers.get("content-type"))
    if force_protobuf or content_type == INGEST_PROTOBUF_CONTENT_TYPE:
        return _decode_protobuf_batch_bytes(raw_bytes, headers)
    if content_type in ("", INGEST_CONTENT_TYPE):
        return _decode_json_batch_bytes(raw_bytes, headers)
    raise UnsupportedMediaTypeError(f"Unsupported Content-Type: {content_type}")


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


def _store_batch(storage, envelope, payload) -> bool:
    batch_id_str = payload["payload_id"]
    atomic_dedup = getattr(storage, "atomic_payload_deduplication", False)
    ensure_live = getattr(storage, "ensure_live", None)
    if callable(ensure_live) or not atomic_dedup:
        get_payload = getattr(storage, "get_payload", None)
        if callable(get_payload):
            existing = get_payload(batch_id_str)
            if existing:
                if str(existing.get("agent_id")) != payload["agent_id"]:
                    raise ValueError("conflicting batch_id for different endpoint")
                existing_cipher = existing.get("ciphertext_hash")
                new_cipher = hashlib.sha256(str(envelope.get("ciphertext", "")).encode()).hexdigest() if envelope.get("ciphertext") else None
                if existing_cipher and new_cipher and existing_cipher != new_cipher:
                    raise ValueError("conflicting batch_id with different payload checksum")
                if callable(ensure_live):
                    ensure_live(batch_id_str)
                return False
    inserted = storage.store_raw_payload(envelope, payload)
    return inserted is not False


def persist_batch(storage, envelope, payload) -> bool:
    persisted = _store_batch(storage, envelope, payload)
    if persisted:
        if not getattr(type(storage), "risk_in_replay", False):
            from server.services.notification_service import notify_searchable_batch
            notify_searchable_batch(payload["tenant_id"], len(payload["collectors"]))
            ingestion_metrics.inc("ingest_accepted_events_total", len(payload["collectors"]))
            try:
                from server.api.events import dispatch_agent_event, dispatch_telemetry_event
                dispatch_telemetry_event(payload["payload_id"])
                dispatch_agent_event({
                    "agent_id": payload["agent_id"],
                    "hostname": payload["hostname"],
                    "tenant_id": payload["tenant_id"],
                    "username": payload["username"],
                    "status": "active",
                    "collected_at": payload["collected_at"],
                })
            except Exception:
                pass
            try:
                from server.services.notification_service import notification_service
                notification_service.publish_notification(
                    "endpoint.status",
                    tenant_id=payload["tenant_id"],
                    payload={
                        "endpoint_id": payload["agent_id"],
                        "hostname": payload["hostname"],
                        "status": "online",
                        "last_seen_at": payload["collected_at"],
                    },
                )
            except Exception:
                pass
            # F1: score every newly stored batch (queued off the ACK path).
            from server.risk.dispatch import schedule_risk_evaluation
            schedule_risk_evaluation(storage, payload, payload["tenant_id"])
        gaps = sequence_tracker.observe(
            payload["agent_id"],
            payload["agent_epoch"],
            payload["sequence_start"],
            payload["sequence_end"],
        )
        if gaps:
            ingestion_metrics.inc("agent_sequence_gaps_total", gaps)
    else:
        if not getattr(type(storage), "risk_in_replay", False):
            ingestion_metrics.inc("ingest_duplicate_events_total", len(payload["collectors"]))

    return persisted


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
        except UnsupportedMediaTypeError as exc:
            ingestion_metrics.inc("ingest_rejected_batches_total")
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=415)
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
        internal_payload["tenant_id"] = agent.tenant_id
        internal_payload["priority"] = effective_priority
        internal_payload["_preserve_event_ids"] = True

        try:
            persisted = await anyio.to_thread.run_sync(
                submit_telemetry, state, storage, "batch", envelope, internal_payload, agent.tenant_id,
            )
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


async def _ingest_decoded_batch(
    *,
    conn: Any,
    agent: AgentPrincipal,
    storage: Any,
    raw_len: int,
    batch: TelemetryBatch,
    envelope: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    """Shared durable persistence + control directive pipeline for HTTP and WebSocket ingestion."""
    started = time.monotonic()
    state = conn.app.state
    controller = getattr(state, "admission_controller", admission_controller)
    ingestion_metrics.inc("ingest_received_events_total", batch.event_count)

    try:
        verify_agent_identity(str(batch.endpoint_id), agent)
    except AuthenticationError as exc:
        ingestion_metrics.inc("ingest_rejected_batches_total")
        return 401, {"ok": False, "status_code": 401, "error": str(exc)}
    except ForbiddenError as exc:
        ingestion_metrics.inc("ingest_rejected_batches_total")
        return 403, {"ok": False, "status_code": 403, "error": str(exc)}

    effective_priority = controller.validate_priority(batch.priority, batch.events)
    decision = controller.check(
        tenant_id=agent.tenant_id,
        endpoint_id=str(batch.endpoint_id),
        event_count=batch.event_count,
        payload_bytes=raw_len,
        priority=effective_priority,
    )
    if not decision.allowed:
        if decision.status_code == 429:
            ingestion_metrics.inc("agent_throttled_total")
        else:
            ingestion_metrics.inc("ingest_rejected_batches_total")
        return decision.status_code, {
            "ok": False,
            "status_code": decision.status_code,
            "error": decision.reason,
            "retry_after_ms": decision.retry_after_ms,
            "pressure_state": decision.pressure_state,
        }

    if storage is None:
        return 503, {"ok": False, "status_code": 503, "error": "storage is not configured"}

    reserved = controller.enter(raw_len)
    if not reserved:
        ingestion_metrics.inc("agent_throttled_total")
        return 503, {"ok": False, "status_code": 503, "error": "ingestion concurrency saturated", "retry_after_ms": 1000}

    try:
        internal_payload = batch_to_internal_payload(batch)
        internal_payload["tenant_id"] = agent.tenant_id
        internal_payload["priority"] = effective_priority
        internal_payload["_preserve_event_ids"] = True

        try:
            persisted = await anyio.to_thread.run_sync(
                submit_telemetry, state, storage, "batch", envelope, internal_payload, agent.tenant_id,
            )
        except ValueError as conflict_exc:
            msg = str(conflict_exc).lower()
            ingestion_metrics.inc("ingest_rejected_batches_total")
            code = 409 if ("duplicate" in msg or "conflict" in msg) else 422
            return code, {"ok": False, "status_code": code, "error": str(conflict_exc), "batch_id": str(batch.batch_id)}
        except Exception as exc:
            logger.warning("WS batch persistence failed for %s: %s", batch.batch_id, exc)
            return 503, {"ok": False, "status_code": 503, "error": "durable persistence temporarily unavailable"}

        def _process_control() -> dict[str, Any]:
            from server.api.agents import record_agent_task_result_sync

            if batch.heartbeat is not None and hasattr(storage, "upsert_agent_heartbeat"):
                hb = batch.heartbeat
                hb_metrics = hb.metrics.model_dump() if hb.metrics is not None else {}
                try:
                    storage.upsert_agent_heartbeat(
                        agent_id=str(batch.endpoint_id),
                        hostname=hb.hostname or internal_payload["hostname"],
                        ip_address=hb.ip_address or getattr(getattr(conn, "client", None), "host", "127.0.0.1"),
                        agent_version=hb.agent_version or "2.0.0",
                        status=hb.status or "healthy",
                        metrics=hb_metrics,
                        config_version=hb.config_version or "v1.0",
                    )
                except Exception:
                    pass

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
                except Exception:
                    pass

            return build_control_directive(conn, pending_tasks=pending_tasks)

        control_directive = await anyio.to_thread.run_sync(_process_control)
        ingestion_metrics.observe("ingest_ack_latency_seconds", time.monotonic() - started)
        ack = BatchAckResponse(
            batch_id=str(batch.batch_id),
            accepted_events=batch.event_count,
            duplicate=not persisted,
            retry_after_ms=0,
            control=control_directive,
        )
        return 202, ack.model_dump()
    finally:
        controller.leave(reserved)


async def _handle_agent_ingest_ws(websocket: WebSocket) -> None:
    """High-throughput WebSocket ingester supporting binary Protobuf frames (`bytes`) and JSON text frames."""
    if config.require_https and not _is_https_request(websocket):
        await websocket.close(code=1008)
        return
    try:
        agent = authenticate_agent_request(websocket)  # type: ignore[arg-type]
    except (AuthenticationError, ForbiddenError):
        await websocket.close(code=1008)
        return

    await websocket.accept()
    storage = get_storage(websocket)
    state = websocket.app.state
    state.ingest_in_flight = getattr(state, "ingest_in_flight", 0) + 1
    try:
        while True:
            frame = await websocket.receive()
            if frame["type"] == "websocket.disconnect":
                break

            raw_bytes: bytes | None = frame.get("bytes")
            raw_text: str | None = frame.get("text")
            if raw_bytes is not None:
                if len(raw_bytes) > MAX_COMPRESSED_BATCH_BYTES:
                    ingestion_metrics.inc("ingest_rejected_batches_total")
                    await websocket.send_text(json.dumps({"ok": False, "status_code": 413, "error": "WebSocket binary frame exceeds limit"}))
                    continue
                encoding = websocket.headers.get("content-encoding")
                if not encoding and raw_bytes.startswith(b"\x28\xb5\x2f\xfd"):
                    encoding = "zstd"
                try:
                    decoded_bytes = decompress_bytes_bounded(raw_bytes, encoding, MAX_DECODED_BATCH_BYTES)
                    batch, envelope = _decode_batch_request_body(decoded_bytes, websocket, force_protobuf=True)
                except (UnsupportedMediaTypeError, DecompressionError, PydanticValidationError, ProtoDecodeError, ValueError) as exc:
                    ingestion_metrics.inc("ingest_rejected_batches_total")
                    err_status = int(getattr(exc, "status_code", 422))
                    await websocket.send_text(json.dumps({"ok": False, "status_code": err_status, "error": str(exc)}))
                    continue
                status_code, resp_payload = await _ingest_decoded_batch(
                    conn=websocket,
                    agent=agent,
                    storage=storage,
                    raw_len=len(raw_bytes),
                    batch=batch,
                    envelope=envelope,
                )
                payload_out = {"status_code": status_code, **resp_payload}
                await websocket.send_text(json.dumps(payload_out, default=str))
            elif raw_text is not None:
                raw_utf8 = raw_text.encode("utf-8")
                if len(raw_utf8) > MAX_COMPRESSED_BATCH_BYTES:
                    ingestion_metrics.inc("ingest_rejected_batches_total")
                    await websocket.send_text(json.dumps({"ok": False, "status_code": 413, "error": "WebSocket text frame exceeds limit"}))
                    continue
                try:
                    batch, envelope = _decode_json_batch_bytes(raw_utf8, websocket.headers)
                except (DecompressionError, PydanticValidationError, ValueError) as exc:
                    ingestion_metrics.inc("ingest_rejected_batches_total")
                    err_status = int(getattr(exc, "status_code", 422))
                    await websocket.send_text(json.dumps({"ok": False, "status_code": err_status, "error": str(exc)}))
                    continue
                status_code, resp_payload = await _ingest_decoded_batch(
                    conn=websocket,
                    agent=agent,
                    storage=storage,
                    raw_len=len(raw_utf8),
                    batch=batch,
                    envelope=envelope,
                )
                payload_out = {"status_code": status_code, **resp_payload}
                await websocket.send_text(json.dumps(payload_out, default=str))
    except WebSocketDisconnect:
        pass
    finally:
        state.ingest_in_flight -= 1


@router.websocket("/ingest/ws")
async def ingest_batch_websocket(websocket: WebSocket) -> None:
    await _handle_agent_ingest_ws(websocket)


@ws_ingest_router.websocket("/ws/ingest")
async def ingest_batch_websocket_alias(websocket: WebSocket) -> None:
    await _handle_agent_ingest_ws(websocket)


@router.post("/agent/config/verify")
async def verify_signed_config_envelope(
    request: Request,
    agent: AgentPrincipal = Depends(require_agent),
):
    """Verify an Ed25519-signed Protobuf ConfigEnvelope (push/pull) against the server trust key."""
    content_type = _normalize_content_type(request.headers.get("content-type"))
    if content_type != INGEST_PROTOBUF_CONTENT_TYPE:
        return JSONResponse(
            {"ok": False, "verified": False, "error": f"Unsupported Content-Type: {content_type}"},
            status_code=415,
        )

    pubkey_hex = (
        getattr(request.app.state, "ed25519_pubkey_hex", None)
        or os.environ.get("INSIEDR_ED25519_PUBKEY_HEX", "")
    ).strip()
    if not pubkey_hex:
        return JSONResponse(
            {"ok": False, "verified": False, "error": "Ed25519 verification public key is not configured on server"},
            status_code=503,
        )
    try:
        pubkey_bytes = bytes.fromhex(pubkey_hex)
    except ValueError:
        return JSONResponse(
            {"ok": False, "verified": False, "error": "Invalid server Ed25519 public key hex"},
            status_code=500,
        )
    if len(pubkey_bytes) != 32:
        return JSONResponse(
            {"ok": False, "verified": False, "error": "Invalid server Ed25519 public key length"},
            status_code=500,
        )

    raw = await read_bounded_payload(
        request,
        max_compressed_bytes=MAX_COMPRESSED_BATCH_BYTES,
        max_decoded_bytes=MAX_DECODED_BATCH_BYTES,
    )
    envelope = config_pb2.ConfigEnvelope()
    try:
        envelope.ParseFromString(raw)
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "verified": False, "error": f"Invalid ConfigEnvelope protobuf: {exc}"},
            status_code=422,
        )

    if not envelope.host_id:
        return JSONResponse(
            {"ok": False, "verified": False, "error": "ConfigEnvelope host_id is required"},
            status_code=422,
        )
    try:
        verify_agent_identity(envelope.host_id, agent)
    except AuthenticationError as exc:
        return JSONResponse({"ok": False, "verified": False, "error": str(exc)}, status_code=401)
    except ForbiddenError as exc:
        return JSONResponse({"ok": False, "verified": False, "error": str(exc)}, status_code=403)

    if not verify_config_envelope_ed25519(envelope, pubkey_bytes):
        return JSONResponse(
            {"ok": False, "verified": False, "error": "Invalid Ed25519 config envelope or signature"},
            status_code=403,
        )

    return Response(
        content=json.dumps({
            "ok": True,
            "envelope_id": envelope.envelope_id,
            "host_id": envelope.host_id,
            "direction": config_pb2.ConfigEnvelopeDirection.Name(envelope.direction),
            "verified": True,
        }),
        media_type="application/json",
    )
