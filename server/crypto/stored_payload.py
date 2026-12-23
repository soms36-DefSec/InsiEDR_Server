"""Decode a decrypted, stored telemetry payload back into the internal payload dictionary."""
from __future__ import annotations

import json
from typing import Any, Iterable

from server.ingestion.decompression import decompress_bytes_bounded
from server.ingestion.models import TelemetryBatch, batch_to_internal_payload
from shared.protocol import parse_json_bytes

ZSTD_MAGIC = bytes.fromhex("28b52ffd")


def decrypt_stored_envelope(envelope: Any, scheme: str | None = None) -> dict[str, Any] | None:
    """Decrypt a stored envelope (dict or JSON text). Raises when its key is no longer configured."""
    if isinstance(envelope, str):
        envelope = json.loads(envelope) if envelope else None
    if not isinstance(envelope, dict):
        return None
    from server.plugin_registry import registry

    if not registry.schemes():
        registry.initialize()
    plugin = registry.get(envelope.get("scheme") or scheme or "aes-256-gcm")
    return decode_stored_payload(plugin.decrypt(envelope), envelope)


def find_collector_entry(decrypted: Any, collector: Any, *, payload_id: str, event_ids: Iterable[Any] = (),
                         collected_at: Any = None) -> dict[str, Any] | None:
    """The batch entry that one collector_results row was written from.

    A batch can hold several events of one collector: match by event id, then by collection time, and return None
    instead of guessing.
    """
    from server.services.telemetry_router import _as_utc
    from server.storage.telemetry_projection import canonical_event_id

    def name(value: Any) -> str:
        return str(value or "").lower().replace("-", "_")

    found = [c for c in (decrypted or {}).get("collectors") or []
             if isinstance(c, dict) and name(c.get("collector")) == name(collector)]
    if len(found) > 1:
        ids = {str(i) for i in event_ids if i}
        when = _as_utc(collected_at)
        found = [c for i, c in enumerate(found)
                 if canonical_event_id(payload_id, str(c["collector"]), i, c.get("id")) in ids] or [
                     c for c in found if when is not None and _as_utc(c.get("collected_at")) == when]
    return found[0] if len(found) == 1 else None


def decode_stored_payload(plaintext: bytes, envelope: dict[str, Any]) -> dict[str, Any]:
    """Accept what agents send: optionally compressed JSON payloads, JSON batches, or protobuf batches."""
    encoding = envelope.get("compression") or ("zstd" if plaintext.startswith(ZSTD_MAGIC) else None)
    if encoding:
        plaintext = decompress_bytes_bounded(plaintext, str(encoding))
    if plaintext.lstrip()[:1] == b"{":
        payload = parse_json_bytes(plaintext)
        if "events" in payload and "collectors" not in payload:
            return batch_to_internal_payload(TelemetryBatch.model_validate(payload))
        return payload
    from server.proto.codec import telemetry_batch_proto_to_model

    return batch_to_internal_payload(telemetry_batch_proto_to_model(plaintext))
