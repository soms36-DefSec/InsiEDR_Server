"""Pydantic v2 contracts and payload normalization for high-throughput batch ingestion."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_JSON_NESTING_DEPTH = 12


def _enforce_nesting_depth(value: Any, max_depth: int = MAX_JSON_NESTING_DEPTH, depth: int = 0) -> None:
    if depth > max_depth:
        raise ValueError(f"JSON nesting depth exceeds maximum of {max_depth}")
    if isinstance(value, dict):
        for v in value.values():
            _enforce_nesting_depth(v, max_depth=max_depth, depth=depth + 1)
    elif isinstance(value, list):
        for item in value:
            _enforce_nesting_depth(item, max_depth=max_depth, depth=depth + 1)


def canonical_batch_digest(value: Any) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class TelemetryEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    event_id: UUID
    sequence: int = Field(ge=0)
    event_time: datetime
    event_type: str = Field(min_length=1, max_length=64)
    event_action: str = Field(min_length=1, max_length=128)
    priority: Literal["critical", "normal", "background"] = "normal"
    status: Literal["success", "failed", "critical", "unsupported"] | None = None
    user_name: str | None = Field(default=None, max_length=128)
    process_name: str | None = Field(default=None, max_length=260)
    quality: dict[str, Any] | None = None
    feature_quality: dict[str, str] | None = None
    error: dict[str, Any] | None = None
    payload: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_payload_depth(self) -> TelemetryEvent:
        _enforce_nesting_depth(self.payload)
        return self


class PiggybackedHostMetrics(BaseModel):
    model_config = ConfigDict(extra="ignore")

    cpu_percent: float | None = None
    cpu_status: str = "available"
    memory_mb: float | None = None
    memory_status: str = "available"
    spool_queue_depth: int = 0


class PiggybackedHeartbeat(BaseModel):
    model_config = ConfigDict(extra="ignore")

    hostname: str | None = None
    ip_address: str | None = None
    agent_version: str | None = None
    status: str = "healthy"
    metrics: PiggybackedHostMetrics | None = None
    config_version: str | None = None


class PiggybackedTaskResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    agent_id: str | None = None
    task_id: str
    status: str = "unknown"
    exit_code: int = 0
    message: str = ""
    timestamp: str | None = None


class TelemetryBatch(BaseModel):
    model_config = ConfigDict(extra="ignore")

    schema_version: Literal[1]
    batch_id: UUID
    endpoint_id: str = Field(min_length=1, max_length=128)
    agent_epoch: str = Field(min_length=1, max_length=128)
    hostname: str | None = Field(default=None, max_length=255)
    username: str | None = Field(default=None, max_length=128)
    sequence_start: int = Field(ge=0)
    sequence_end: int = Field(ge=0)
    event_count: int = Field(ge=1, le=1000)
    priority: Literal["critical", "normal", "background"] = "normal"
    events: list[TelemetryEvent] = Field(min_length=1, max_length=1000)
    heartbeat: PiggybackedHeartbeat | None = None
    task_results: list[PiggybackedTaskResult] | None = None

    @model_validator(mode="after")
    def _validate_batch_consistency(self) -> TelemetryBatch:
        if self.event_count != len(self.events):
            raise ValueError(f"event_count ({self.event_count}) does not match events length ({len(self.events)})")
        if self.sequence_start > self.sequence_end:
            raise ValueError("sequence_start cannot exceed sequence_end")
        seqs = [ev.sequence for ev in self.events]
        if min(seqs) < self.sequence_start or max(seqs) > self.sequence_end:
            raise ValueError("event sequence values must fall within [sequence_start, sequence_end]")
        return self


class BatchAckResponse(BaseModel):
    ok: bool = True
    batch_id: str
    status: Literal["durably_accepted"] = "durably_accepted"
    # Every event of the batch the server has taken responsibility for, including those dropped as
    # `rejected_events`. The Rust agent releases a batch from its spool only when this equals the number it
    # sent, so it stays the batch size: a smaller number would make the agent resend the batch forever.
    accepted_events: int
    duplicate: bool = False
    retry_after_ms: int = 0
    control: dict[str, Any] | None = None
    # F9: events dropped because event_time was outside [now - replay window, now + 5 min]. Not stored.
    rejected_events: int = 0


class BatchStatusResponse(BaseModel):
    ok: bool = True
    batch_id: str
    endpoint_id: str | None = None
    status: Literal["durably_accepted", "committed", "quarantined", "not_found"]
    received_at: str | None = None


class AgentRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    endpoint_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)
    agent_epoch: str | None = Field(default=None, max_length=128)
    agent_version: str | None = Field(default="2.1.0", max_length=64)
    os_system: str | None = Field(default="Windows", max_length=64)


class AgentRegisterResponse(BaseModel):
    ok: bool = True
    endpoint_id: str
    agent_token: str | None = None
    token_issued: bool = False
    policy_version: str = "v1"


class AgentPolicyResponse(BaseModel):
    ok: bool = True
    policy_version: str = "v1"
    heartbeat_interval_seconds: int = 30
    batching: dict[str, int]
    compression: dict[str, Any]
    spool: dict[str, Any]
    transport: dict[str, Any]
    throttle_hint: dict[str, Any]
    policy_matrix: dict[str, Any] = Field(default_factory=dict)
    signature_hmac: str | None = None


MAX_FUTURE_SKEW = timedelta(minutes=5)  # events further ahead than this are flagged as a clock problem


def screen_event_times(
    batch: TelemetryBatch,
    *,
    replay_window_hours: int,
    now: datetime | None = None,
    max_future_skew: timedelta = MAX_FUTURE_SKEW,
    max_future_hours: int = 48,
) -> tuple[TelemetryBatch | None, dict[str, int]]:
    """Drop events whose event_time is outside ``[now - replay_window_hours, now + max_future_hours]`` (F9).

    Events between ``max_future_skew`` (5 min) and ``max_future_hours`` ahead are kept and counted as ``ahead``:
    they come from a PC whose clock runs fast, and refusing them would make the agent discard real logs. They are
    stored unchanged (rewriting their time would break idempotent retries). Naive timestamps count as UTC. Returns
    the batch with only the kept events (the same object when nothing was dropped, ``None`` when nothing is left)
    and ``{"too_old": n, "too_new": m, "ahead": k, "max_ahead_seconds": s}``. The batch keeps its sequence range,
    so dropping events does not look like a sequence gap.
    """
    current = now or datetime.now(timezone.utc)
    oldest = current - timedelta(hours=replay_window_hours)
    flag_after = current + max_future_skew
    newest = current + max(timedelta(hours=max_future_hours), max_future_skew)
    kept: list[TelemetryEvent] = []
    too_old = too_new = ahead = 0
    max_ahead = 0.0
    for ev in batch.events:
        ev_time = ev.event_time if ev.event_time.tzinfo else ev.event_time.replace(tzinfo=timezone.utc)
        if ev_time < oldest:
            too_old += 1
        elif ev_time > newest:
            too_new += 1
        else:
            if ev_time > flag_after:
                ahead += 1
                max_ahead = max(max_ahead, (ev_time - current).total_seconds())
            kept.append(ev)
    counts = {"too_old": too_old, "too_new": too_new, "ahead": ahead, "max_ahead_seconds": int(max_ahead)}
    if not kept:
        return None, counts
    if len(kept) == len(batch.events):
        return batch, counts
    return batch.model_copy(update={"events": kept, "event_count": len(kept)}), counts


def batch_to_internal_payload(batch: TelemetryBatch, *, received_at: datetime | None = None) -> dict[str, Any]:
    """Adapt a TelemetryBatch into the internal collector-compatible payload shape.

    Preserves each event's stable UUID as `id` and avoids injecting wall-clock
    timestamps so `payload_registry` decrypted payload hashes remain identical
    across idempotent retries.
    """
    latest_event_time = max(ev.event_time for ev in batch.events)
    if latest_event_time.tzinfo is None:
        latest_event_time = latest_event_time.replace(tzinfo=timezone.utc)
    collected_iso = latest_event_time.astimezone(timezone.utc).isoformat(timespec="milliseconds")

    hostname = batch.hostname or batch.endpoint_id
    username = batch.username or next((ev.user_name for ev in batch.events if ev.user_name), None) or "SYSTEM"

    collectors: list[dict[str, Any]] = []
    success_count = 0
    failed_count = 0
    for ev in batch.events:
        ev_time = ev.event_time
        if ev_time.tzinfo is None:
            ev_time = ev_time.replace(tzinfo=timezone.utc)
        ev_payload = dict(ev.payload)
        ev_payload.setdefault("event_action", ev.event_action)
        ev_payload.setdefault("sequence", ev.sequence)
        if ev.user_name:
            ev_payload.setdefault("user_name", ev.user_name)
        if ev.process_name:
            ev_payload.setdefault("process_name", ev.process_name)
        ev_status = ev.status or ("critical" if ev.priority == "critical" else "success")
        if ev_status == "success":
            success_count += 1
        elif ev_status in ("critical", "failed"):
            failed_count += 1
        entry: dict[str, Any] = {
            "id": str(ev.event_id),
            "collector": ev.event_type,
            "collected_at": ev_time.astimezone(timezone.utc).isoformat(timespec="milliseconds"),
            "hostname": hostname,
            "status": ev_status,
            "payload": ev_payload,
            "priority": ev.priority,
            "sequence": ev.sequence,
        }
        if ev.quality is not None:
            entry["quality"] = ev.quality
        if ev.feature_quality is not None:
            entry["feature_quality"] = ev.feature_quality
        if ev.error is not None:
            entry["error"] = ev.error
        collectors.append(entry)

    out: dict[str, Any] = {
        "protocol_version": "2.0",
        "schema": "insiedr.agent.telemetry.v1",
        "payload_id": str(batch.batch_id),
        "agent_id": str(batch.endpoint_id),
        "agent_epoch": batch.agent_epoch,
        "sequence_start": batch.sequence_start,
        "sequence_end": batch.sequence_end,
        "priority": batch.priority,
        "hostname": hostname,
        "username": username,
        "collected_at": collected_iso,
        "summary": {
            "collector_count": len(collectors),
            "success_count": success_count,
            "failed_count": failed_count,
        },
        "collectors": collectors,
    }
    if received_at is not None:
        out["received_at"] = received_at.astimezone(timezone.utc).isoformat(timespec="milliseconds")
    return out
