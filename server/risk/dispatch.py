"""
server/risk/dispatch.py
-----------------------
One entry point that every ingest route (batch, WebSocket, legacy, Kafka
consumer) uses to run risk scoring after a payload has been durably stored.

Scoring runs off the ACK path as a ``risk_eval`` job on the existing
TaskWorker. When no task queue is wired (tests, startup failure) or the job
cannot be enqueued, evaluation runs synchronously so behaviour stays testable.

Why the job carries the payload instead of a reference: ``get_payload`` on
PostgresStorage / HybridStorage returns only the encrypted envelope and
hashes, and plaintext collector retention is off by default, so there is no
reader that can rebuild the decrypted collectors. The job payload is
therefore bounded by ``RISK_TASK_MAX_BYTES``; larger payloads are evaluated
inline instead of bloating Redis / task_queue rows.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any

from server.config import config

logger = logging.getLogger("insiedr.risk.dispatch")

RISK_EVAL_TASK = "risk_eval"
# Scoring writes a risk event; a retry after a worker crash may duplicate it,
# so allow exactly one retry for crash recovery and no more.
RISK_EVAL_MAX_ATTEMPTS = 2
RISK_TASK_MAX_BYTES = int(os.environ.get("INSIEDR_RISK_TASK_MAX_BYTES", str(1024 * 1024)))
ALERT_NOTIFY_THRESHOLD = 40.0

_task_queue = None
_UNSET = object()


def set_task_queue(queue) -> None:
    """Wire the process task queue (called from app startup, None to clear)."""
    global _task_queue
    _task_queue = queue


def get_task_queue():
    return _task_queue


def _job_body(payload: dict[str, Any], tenant_id: str | None) -> str:
    # Underscore keys are storage hints (e.g. _preserve_event_ids), not telemetry.
    clean = {k: v for k, v in payload.items() if not str(k).startswith("_")}
    return json.dumps(
        {"payload_id": str(payload.get("payload_id") or ""), "tenant_id": tenant_id, "payload": clean},
        default=str,
        separators=(",", ":"),
    )


def schedule_risk_evaluation(storage, payload: dict[str, Any], tenant_id: str | None, task_queue=_UNSET) -> str:
    """
    Schedule risk scoring for a freshly persisted payload.

    Returns one of: ``"disabled"`` (detection pipeline off), ``"skipped"``
    (storage scores during replay itself), ``"queued"`` or ``"inline"``.
    Never raises: scoring must not fail ingestion.
    """
    if not config.enable_detection_pipeline:
        return "disabled"
    if getattr(type(storage), "risk_in_replay", False):
        return "skipped"

    queue = _task_queue if task_queue is _UNSET else task_queue
    if queue is not None:
        try:
            body = _job_body(payload, tenant_id)
            if len(body) <= RISK_TASK_MAX_BYTES:
                if queue.enqueue(RISK_EVAL_TASK, json.loads(body), max_attempts=RISK_EVAL_MAX_ATTEMPTS) is not None:
                    return "queued"
                logger.warning("risk_eval enqueue returned None for %s; evaluating inline", payload.get("payload_id"))
            else:
                logger.warning(
                    "risk_eval job for %s is %d bytes (> %d); evaluating inline",
                    payload.get("payload_id"), len(body), RISK_TASK_MAX_BYTES,
                )
        except Exception as exc:
            logger.warning("risk_eval enqueue failed for %s: %s; evaluating inline", payload.get("payload_id"), exc)

    try:
        evaluate_and_notify(storage, payload, tenant_id)
    except Exception as exc:
        logger.warning("Inline risk evaluation failed for %s: %s", payload.get("payload_id"), exc)
    return "inline"


def evaluate_and_notify(storage, payload: dict[str, Any], tenant_id: str | None) -> dict[str, Any]:
    """Run the risk pipeline for one payload and publish SOC notifications."""
    from server.risk.pipeline import process_telemetry_risk

    result = process_telemetry_risk(storage, payload)
    publish_risk_notifications(payload, tenant_id, result)
    return result


def publish_risk_notifications(payload: dict[str, Any], tenant_id: str | None, result: Any) -> None:
    """Publish ``risk.updated`` (always) and ``alert.created`` (high score) on the SOC topic."""
    if not isinstance(result, dict):
        return
    try:
        from server.services.notification_service import notification_service
        from server.security.tenant_scope import DEFAULT_TENANT_ID
    except Exception:  # pragma: no cover - import guard
        return

    tid = tenant_id or payload.get("tenant_id") or DEFAULT_TENANT_ID
    body = {
        "endpoint_id": payload.get("agent_id"),
        "hostname": payload.get("hostname"),
        "risk_score": result.get("risk_score"),
        "risk_level": result.get("risk_level"),
        "payload_id": payload.get("payload_id"),
    }
    try:
        notification_service.publish_notification("risk.updated", tenant_id=tid, payload=body)
        try:
            score = float(result.get("risk_score") or 0.0)
        except (TypeError, ValueError):
            score = 0.0
        if score >= ALERT_NOTIFY_THRESHOLD or result.get("alert_created"):
            notification_service.publish_notification("alert.created", tenant_id=tid, payload=body)
    except Exception as exc:
        logger.debug("Risk notification publish skipped for %s: %s", payload.get("payload_id"), exc)


def make_risk_eval_handler(storage):
    """Build the TaskWorker handler for ``risk_eval`` jobs bound to ``storage``."""

    def handle_risk_eval(job: dict[str, Any]) -> None:
        if not config.enable_detection_pipeline:
            return
        payload = job.get("payload")
        if not isinstance(payload, dict):
            logger.warning("risk_eval job %s has no payload; dropping", job.get("payload_id"))
            return
        evaluate_and_notify(storage, payload, job.get("tenant_id"))

    return handle_risk_eval
