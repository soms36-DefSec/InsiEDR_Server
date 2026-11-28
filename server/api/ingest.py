from __future__ import annotations

import hashlib
import json
import inspect
import logging
import os
import threading
from datetime import datetime, timezone, timedelta
from typing import Any

from shared.protocol import (
    HEADER_CRYPTO_SCHEME,
    HEADER_PROTOCOL_VERSION,
    HEADER_AGENT_ID,
    HEADER_PAYLOAD_ID,
    HEADER_KEY_ID,
    INGEST_CONTENT_TYPE,
    INGEST_PROTOBUF_CONTENT_TYPE,
    PROTOCOL_VERSION,
    TELEMETRY_SCHEMA,
    CRYPTO_SCHEME_AESGCM,
    CRYPTO_SCHEME_FERNET,
    CRYPTO_SCHEME_HPKE,
    parse_json_bytes,
    validate_telemetry_payload,
)

from server.config import config
from server.ingestion.decompression import DecompressionError, decompress_bytes_bounded
from server.ingestion.models import batch_to_internal_payload
from server.plugin_registry import registry
from server.proto.codec import telemetry_batch_proto_to_model, wire_envelope_proto_to_dict
from server.api.deps import authenticate_agent_request, verify_agent_identity
from server.api.errors import AuthenticationError, ForbiddenError


class IngestError(Exception):
    status_code = 400

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        if status_code is not None:
            self.status_code = status_code


class ValidationError(IngestError):
    status_code = 422


class StorageUnavailableError(IngestError):
    status_code = 503


def _hash_json(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _hash_text(value: str | None) -> str | None:
    return hashlib.sha256(value.encode("utf-8")).hexdigest() if value is not None else None


def _parse_iso(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise IngestError(f"missing or invalid timestamp: {field_name}")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IngestError(f"invalid timestamp: {field_name}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _validate_age(value: Any, field_name: str) -> None:
    parsed = _parse_iso(value, field_name)
    now = datetime.now(timezone.utc)
    window = timedelta(hours=config.replay_window_hours)
    if parsed < now - window:
        raise IngestError(f"{field_name} is outside replay window")
    if parsed > now + timedelta(minutes=5):
        raise IngestError(f"{field_name} is in the future")


def validate_envelope_shape(body: Any) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise IngestError("request body must be a JSON object")
    required = ["protocol_version", "scheme", "payload_id", "created_at"]
    for k in required:
        if k not in body:
            raise IngestError(f"missing envelope field: {k}")
    scheme = str(body.get("scheme", ""))
    plugin = registry.get(scheme)
    if plugin and hasattr(plugin, "validate_envelope"):
        try:
            plugin.validate_envelope(body)
        except Exception as exc:
            raise IngestError(str(exc)) from exc
    elif scheme == CRYPTO_SCHEME_AESGCM:
        for k in ("key_id", "nonce", "ciphertext"):
            if not body.get(k):
                raise IngestError(f"missing envelope field: {k}")
    elif scheme == CRYPTO_SCHEME_HPKE:
        for k in ("key_id", "encapped_key", "nonce", "ciphertext"):
            if not body.get(k):
                raise IngestError(f"missing envelope field: {k}")
    elif scheme == CRYPTO_SCHEME_FERNET:
        if not body.get("token"):
            raise IngestError("missing envelope field: token")
    elif scheme == "plaintext":
        if not (body.get("ciphertext") or body.get("payload")):
            raise IngestError("missing envelope field: ciphertext")
    return body


def validate_collector_results(payload: dict[str, Any]) -> None:
    collectors = payload.get("collectors")
    if not isinstance(collectors, list):
        raise ValidationError("collectors must be a list")
    if len(collectors) > config.max_collectors_per_payload:
        raise ValidationError(f"collector count ({len(collectors)}) exceeds maximum limit of {config.max_collectors_per_payload}")
    success_count = 0
    failed_count = 0
    for index, collector in enumerate(collectors):
        if not isinstance(collector, dict):
            raise ValidationError(f"collector[{index}] must be an object")
        for field in ("collector", "collected_at", "hostname", "status"):
            if not isinstance(collector.get(field), str) or not collector.get(field):
                raise ValidationError(f"collector[{index}].{field} is missing or invalid")
        status = collector.get("status")
        if status not in ("success", "failed", "critical", "unsupported"):
            raise ValidationError(f"collector[{index}].status is invalid")
        if status == "success":
            success_count += 1
            if "payload" not in collector:
                raise ValidationError(f"collector[{index}].payload is required for success")
        elif status == "failed":
            failed_count += 1
            error = collector.get("error")
            if not isinstance(error, dict):
                raise ValidationError(f"collector[{index}].error is required for failure")
        elif status == "critical":
            failed_count += 1  # count as failure for summary
    summary = payload.get("summary")
    if not isinstance(summary, dict):
        raise ValidationError("summary is required")
    expected = {
        "collector_count": len(collectors),
        "success_count": success_count,
        "failed_count": failed_count,
    }
    for key, value in expected.items():
        if summary.get(key) != value:
            raise ValidationError(f"summary.{key} mismatch")


def _check_duplicate_policy(storage, envelope: dict[str, Any], payload: dict[str, Any]) -> bool:
    get_payload = getattr(storage, "get_payload", None)
    if not callable(get_payload):
        return False
    existing = get_payload(str(payload.get("payload_id")))
    if not existing:
        return False
    if existing.get('envelope_hash'):
        if existing.get('agent_id') != str(payload.get('agent_id')):
            raise IngestError('duplicate payload_id with different content or identity')
        if existing['envelope_hash'] == _hash_json(envelope):
            return True
        if not existing.get('decrypted_payload_hash'):
            raise IngestError('duplicate payload_id with different content or identity')
        # Preserve supported legacy crypto retry behavior: when there is no
        # ciphertext hash (e.g. Fernet token envelopes), verify original plaintext
        # identity below rather than requiring the same randomized envelope.
    existing_envelope = existing.get("encrypted_envelope_json") or {}
    if isinstance(existing_envelope, str):
        try:
            existing_envelope = json.loads(existing_envelope)
        except json.JSONDecodeError:
            existing_envelope = {}
    # The persisted plaintext hash may describe the privacy-scrubbed payload.
    # An exact, already authenticated encrypted envelope is the original retry;
    # it must not be rejected because storage redacted a credential.
    if existing_envelope and _hash_json(existing_envelope) == _hash_json(envelope):
        return True
    existing_cipher_hash = existing.get("ciphertext_hash") or _hash_text(existing_envelope.get("ciphertext"))
    existing_decrypted_hash = existing.get("decrypted_payload_hash")
    new_cipher_hash = _hash_text(envelope.get("ciphertext"))
    new_decrypted_hash = _hash_json(payload)
    if existing_cipher_hash and existing_cipher_hash != new_cipher_hash:
        raise IngestError("duplicate payload_id with different ciphertext")
    if existing_decrypted_hash and existing_decrypted_hash != new_decrypted_hash:
        raise IngestError("duplicate payload_id with different decrypted payload")
    return True


_ingest_concurrency = max(1, int(os.environ.get('INSIEDR_INGEST_CONCURRENCY', '32')))
_ingest_slots = threading.BoundedSemaphore(_ingest_concurrency)
_ingest_wait_seconds = float(os.environ.get('INSIEDR_INGEST_WAIT_SECONDS', '2.0'))


async def process_encrypted_request(req) -> tuple[int, dict[str, Any]]:
    # Admission precedes buffering/decrypting a request. There is no unbounded
    # in-process queue; agents retain their durable spool until a successful ACK.
    storage = getattr(getattr(getattr(req, 'app', None), 'state', None), 'storage', None)
    use_dynamic = getattr(type(storage), 'enter_ingest', None) is not None
    request_bytes=None
    if use_dynamic:
        try:
            declared=int(req.headers.get('content-length',''))
            request_bytes=declared if declared>0 else None
        except (ValueError,TypeError):
            pass
    entered = storage.enter_ingest(request_bytes) if use_dynamic else _ingest_slots.acquire(timeout=_ingest_wait_seconds)
    if not entered:
        raise StorageUnavailableError('Ingestion is busy; retain payload and retry')
    try:
        return await _process_encrypted_request(req)
    finally:
        if use_dynamic:
            storage.leave_ingest(entered)
        else:
            _ingest_slots.release()


async def _read_bounded_raw_bytes(req: Any, max_bytes: int) -> bytes | None:
    """Read incoming request stream bounded by max_bytes without parsing JSON."""
    if hasattr(req, "stream") and callable(req.stream):
        total_bytes = 0
        chunks: list[bytes] = []
        try:
            async for chunk in req.stream():
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise IngestError(f"request size exceeds limit of {max_bytes} bytes", status_code=413)
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)
            if hasattr(req, "_body"):
                req._body = raw_bytes
            return raw_bytes
        except IngestError:
            raise
        except Exception as exc:
            raise IngestError("error reading request body stream", status_code=400) from exc
    if hasattr(req, "body") and callable(req.body):
        raw_bytes = await req.body() if inspect.iscoroutinefunction(req.body) else req.body()
        if len(raw_bytes) > max_bytes:
            raise IngestError(f"request size exceeds limit of {max_bytes} bytes", status_code=413)
        return raw_bytes
    return None


async def _read_bounded_request_body(req: Any, max_bytes: int) -> dict[str, Any]:
    """
    Read incoming request stream bounded by max_bytes.
    Protects against memory exhaustion from unannounced or chunked payloads.
    """
    raw_bytes = await _read_bounded_raw_bytes(req, max_bytes)
    if raw_bytes is None:
        if hasattr(req, "json") and callable(req.json):
            if inspect.iscoroutinefunction(req.json):
                return await req.json()
            return req.json()
        if hasattr(req, "get_json") and callable(req.get_json):
            return req.get_json(force=True)
        raise IngestError("unable to parse request JSON body")

    try:
        return json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise IngestError("invalid JSON body") from exc


async def _process_encrypted_request(req) -> tuple[int, dict[str, Any]]:
    # 0. Master Ingestion Switch Check (Early Exit)
    if not config.enable_log_ingestion:
        raise StorageUnavailableError('Telemetry ingestion is paused; retain payload and retry')

    # 1. Transport Security (HTTPS) Enforcement & Request Admission
    content_len = req.headers.get("content-length")
    if content_len:
        try:
            if int(content_len) > config.max_request_bytes:
                raise IngestError(f"request size exceeds limit of {config.max_request_bytes} bytes", status_code=413)
        except ValueError:
            pass

    is_secure = getattr(req, "is_secure", False)
    if not is_secure and hasattr(req, "url"):
        is_secure = (req.url.scheme == "https")
    # Only trust x-forwarded-proto if coming from a trusted local or internal reverse proxy peer
    client_host = getattr(getattr(req, "client", None), "host", "") or ""
    is_trusted_proxy = not client_host or client_host in ("127.0.0.1", "::1", "localhost", "testclient") or client_host.startswith(
        ("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.")
    )
    if not is_secure and is_trusted_proxy and hasattr(req, "headers"):
        is_secure = (req.headers.get("x-forwarded-proto", "").lower() == "https")
    if config.require_https and not is_secure:
        raise IngestError("HTTPS is required for telemetry ingestion", status_code=403)

    # Basic header validation + Content-Type negotiation (Protobuf or JSON)
    raw_ct = getattr(req, "content_type", req.headers.get("content-type", "")) or ""
    norm_ct = raw_ct.split(";", 1)[0].strip().lower()
    is_protobuf = norm_ct == INGEST_PROTOBUF_CONTENT_TYPE
    if not (norm_ct == INGEST_CONTENT_TYPE or is_protobuf):
        raise IngestError("invalid content type", status_code=415)
    headers = req.headers
    scheme = headers.get(HEADER_CRYPTO_SCHEME)
    proto = headers.get(HEADER_PROTOCOL_VERSION)
    agent_id = headers.get(HEADER_AGENT_ID)
    payload_id = headers.get(HEADER_PAYLOAD_ID)
    if not scheme or not proto or not agent_id or not payload_id:
        raise IngestError("missing required headers")
    if proto != PROTOCOL_VERSION:
        raise IngestError("protocol version mismatch")

    # 2. Agent Authentication & Identity Binding (Centralized & Hardened)
    try:
        agent_principal = authenticate_agent_request(req)
        verify_agent_identity(agent_id, agent_principal)
    except AuthenticationError as e:
        raise IngestError(str(getattr(e, "detail", str(e))), status_code=401)
    except ForbiddenError as e:
        raise IngestError(str(getattr(e, "detail", str(e))), status_code=403)

    # 3. Bounded Request Body Read (Protects against chunked memory exhaustion)
    content_format = "json"
    if is_protobuf:
        raw_bytes = await _read_bounded_raw_bytes(req, config.max_request_bytes)
        if raw_bytes is None:
            raise IngestError("unable to read protobuf request body")
        try:
            body, content_format = wire_envelope_proto_to_dict(raw_bytes)
        except Exception as exc:
            raise IngestError("invalid protobuf envelope") from exc
    else:
        body = await _read_bounded_request_body(req, config.max_request_bytes)

    envelope = validate_envelope_shape(body)
    _validate_age(envelope.get("created_at"), "envelope.created_at")

    # header/envelope consistency
    if envelope.get("scheme") != scheme:
        raise IngestError("scheme header mismatch")
    if envelope.get("protocol_version") != proto:
        raise IngestError("envelope protocol mismatch")
    if envelope.get("payload_id") != payload_id:
        raise IngestError("payload_id mismatch")
    if scheme in (CRYPTO_SCHEME_AESGCM, CRYPTO_SCHEME_HPKE):
        key_id = headers.get(HEADER_KEY_ID)
        if not key_id:
            raise IngestError("missing required header: X-KEY-ID")
        if envelope.get("key_id") != key_id:
            raise IngestError("key_id mismatch")

    # select crypto plugin
    plugin = registry.get(scheme)
    if not plugin:
        raise IngestError("unsupported crypto scheme")

    # attempt decrypt
    try:
        plaintext_bytes = plugin.decrypt(envelope)
    except Exception as exc:
        raise IngestError("decryption failed") from exc

    inner_encoding = envelope.get("compression") or headers.get("X-PAYLOAD-COMPRESSION")
    if inner_encoding:
        try:
            plaintext_bytes = decompress_bytes_bounded(plaintext_bytes, str(inner_encoding), config.max_request_bytes)
        except DecompressionError as exc:
            raise IngestError(str(exc), status_code=exc.status_code) from exc

    if is_protobuf and content_format == "protobuf":
        try:
            batch = telemetry_batch_proto_to_model(plaintext_bytes)
            payload = batch_to_internal_payload(batch)
        except Exception as exc:
            raise IngestError(f"decrypted protobuf payload invalid: {exc}") from exc
    else:
        try:
            payload = parse_json_bytes(plaintext_bytes)
        except Exception as exc:
            raise IngestError("decrypted payload JSON invalid") from exc

    # validate decrypted telemetry
    try:
        validate_telemetry_payload(payload)
        validate_collector_results(payload)
    except IngestError:
        raise
    except Exception as exc:
        raise ValidationError(f"telemetry validation failed: {exc}") from exc

    # additional consistency checks
    if payload.get("payload_id") != payload_id:
        raise IngestError("decrypted payload_id mismatch")
    if payload.get("agent_id") != agent_id:
        raise IngestError("decrypted agent_id mismatch")
    if payload.get("schema") != TELEMETRY_SCHEMA:
        raise ValidationError("telemetry schema mismatch")
    _validate_age(payload.get("collected_at"), "payload.collected_at")

    from server.security.tenant_scope import reject_supplied_tenant

    try:
        tenant_id = reject_supplied_tenant(payload.get("tenant_id"), agent_principal.tenant_id)
    except ForbiddenError as exc:
        raise IngestError(str(exc), status_code=403) from exc
    if not payload.get("tenant_id") and tenant_id != config.agent_tenants.get(agent_id, config.default_tenant_id):
        payload["tenant_id"] = tenant_id

    # Resolve storage from app.state (FastAPI) or app.extensions (legacy)
    app = getattr(req, "app", None)
    storage = getattr(app.state, "storage", None) if app and hasattr(app, "state") else None

    if storage is None and app and hasattr(app, "extensions"):
        storage = app.extensions.get("insiedr_storage")

    if storage is None:
        raise StorageUnavailableError("storage is not configured")

    try:
        import anyio
        from server.ingestion.kafka_buffer import submit_telemetry

        await anyio.to_thread.run_sync(
            submit_telemetry, getattr(app, "state", None), storage, "legacy", envelope, payload, agent_principal.tenant_id,
        )
    except Exception as exc:
        import traceback
        traceback.print_exc()
        if isinstance(exc, IngestError):
            raise
        raise StorageUnavailableError("storage persistence failed") from exc

    return 202, {"ok": True, "payload_id": payload_id, "status": "accepted"}


def _store_legacy(storage, envelope, payload):
    # The durable storage transaction owns idempotency. The RAM replay
    # adapter has an additional live-event projection to repair on retry,
    # so it retains the pre-read needed by ensure_live().
    ensure_live = getattr(storage, "ensure_live", None)
    atomic_dedup = getattr(storage, "atomic_payload_deduplication", False)
    if callable(ensure_live) or not atomic_dedup:
        if _check_duplicate_policy(storage, envelope, payload):
            if callable(ensure_live):
                ensure_live(str(payload["payload_id"]))
            return False
    inserted = storage.store_raw_payload(envelope, payload)
    # Read caches expire on short TTLs. Scanning/deleting Redis keys for
    # every envelope destroys caching and adds synchronous disk work.
    return inserted is not False


def persist_legacy(storage, envelope, payload, tenant_id) -> bool:
    if not _store_legacy(storage, envelope, payload):
        return False
    payload_id = payload["payload_id"]
    # Dispatch coalesced tenant-scoped real-time notifications (no raw telemetry payloads)
    try:
        from server.api.events import dispatch_agent_event, dispatch_telemetry_event
        from server.services.notification_service import notification_service
        from server.storage.watermark import watermark_tracker

        dispatch_telemetry_event(str(payload_id))
        dispatch_agent_event({
            "agent_id": payload.get("agent_id"),
            "hostname": payload.get("hostname"),
            "username": payload.get("username"),
            "status": "active",
            "collected_at": payload.get("collected_at"),
            "tenant_id": tenant_id,
        })
        wm_seq = watermark_tracker.current(tenant_id)
        notification_service.notify_telemetry_committed(
            tenant_id=tenant_id,
            committed_events=max(1, len(payload.get("collectors") or [])),
            watermark=f"commit-{wm_seq}",
        )
        notification_service.publish_notification(
            "endpoint.status",
            tenant_id=tenant_id,
            payload={
                "endpoint_id": payload.get("agent_id"),
                "hostname": payload.get("hostname"),
                "status": "online",
                "last_seen_at": payload.get("collected_at"),
            },
        )
    except Exception:
        pass

    # Evaluate heuristics and risk scoring asynchronously (only if detection pipeline is enabled)
    if config.enable_detection_pipeline:
        try:
            from server.risk.pipeline import process_telemetry_risk
            from server.services.notification_service import notification_service

            if not getattr(type(storage), 'risk_in_replay', False):
                risk_result = process_telemetry_risk(storage, payload)
                if isinstance(risk_result, dict) and (risk_result.get("risk_score", 0) >= 40 or risk_result.get("alert_created")):
                    notification_service.publish_notification(
                        "alert.created",
                        tenant_id=tenant_id,
                        payload={
                            "endpoint_id": payload.get("agent_id"),
                            "hostname": payload.get("hostname"),
                            "risk_score": risk_result.get("risk_score"),
                            "risk_level": risk_result.get("risk_level"),
                        },
                    )
        except Exception as risk_err:
            logging.getLogger("insiedr.api.ingest").warning("Risk evaluation non-fatal notice: %s", risk_err)
    return True
