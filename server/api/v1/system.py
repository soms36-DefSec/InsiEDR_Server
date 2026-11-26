"""/api/v1/system/health storage integrity, pipeline lag, and scheduler diagnostics."""
from __future__ import annotations

import shutil
import time
from pathlib import Path
from typing import Any

import anyio
from fastapi import APIRouter, Depends, Request

from server.api.deps import OperatorPrincipal, get_storage, get_task_queue, require_operator
from server.config import config
from server.monitoring.ingestion_metrics import ingestion_metrics
from server.services.query_scheduler import query_scheduler
from server.storage.operations import operations_snapshot
from server.storage.watermark import read_tenant_watermark

router = APIRouter(prefix="/api/v1/system", tags=["SOC System Health v1"])


def _ram_usage_percent() -> float | None:
    try:
        meminfo = Path("/proc/meminfo")
        if meminfo.is_file():
            vals: dict[str, int] = {}
            for line in meminfo.read_text().splitlines():
                parts = line.split(":")
                if len(parts) == 2:
                    num = parts[1].strip().split()[0]
                    vals[parts[0]] = int(num)
            total = vals.get("MemTotal")
            avail = vals.get("MemAvailable", vals.get("MemFree"))
            if total and avail is not None:
                return round(100.0 * (total - avail) / total, 1)
    except Exception:
        pass
    try:
        import psutil  # type: ignore

        return round(float(psutil.virtual_memory().percent), 1)
    except Exception:
        return None


@router.get("/health")
async def system_health(
    request: Request,
    storage=Depends(get_storage),
    task_queue=Depends(get_task_queue),
    operator: OperatorPrincipal = Depends(require_operator("health:read")),
):
    def _gather() -> dict[str, Any]:
        snap: dict[str, Any] = {}
        if storage is not None:
            try:
                snap = operations_snapshot(storage, request.app.state)
            except Exception as exc:
                snap = {"ok": False, "alerts": ["operations_snapshot_failed"], "error": type(exc).__name__}
        else:
            snap = {"ok": False, "alerts": ["storage_unconfigured"]}

        ing = ingestion_metrics.snapshot()
        counters = ing.get("counters", {}) if isinstance(ing, dict) else {}
        gauges = ing.get("gauges", {}) if isinstance(ing, dict) else {}

        db_ok = False
        if storage is not None and hasattr(storage, "ping"):
            try:
                db_ok = bool(storage.ping())
            except Exception:
                db_ok = False

        ch_status = "disabled"
        if storage is not None and getattr(storage, "ch", None) is not None:
            try:
                ch_status = "ok" if storage.ping_analytics() else "unavailable"
            except Exception:
                ch_status = "unavailable"

        redis_status = "disabled"
        try:
            from server.api.cache import api_cache

            if api_cache.l2 is not None:
                redis_status = "ok" if api_cache.l2.is_alive() else "degraded"
        except Exception:
            redis_status = "degraded"

        # Disk & RAM
        disk_info = snap.get("local_disk")
        if not disk_info:
            try:
                usage = shutil.disk_usage(Path(config.dlq_dir).parent if not Path(config.dlq_dir).exists() else Path(config.dlq_dir))
                disk_info = {
                    "used_percent": round(100.0 * usage.used / usage.total, 1),
                    "free_bytes": usage.free,
                }
            except Exception:
                disk_info = {"used_percent": 0.0, "free_bytes": 0}

        # Endpoints online/offline
        ep_counts = {"total": 0, "online": 0, "offline": 0}
        if storage is not None and hasattr(storage, "get_pc_status"):
            try:
                pc = storage.get_pc_status(seconds_since_online=config.agent_online_threshold_seconds)
                ep_counts = {
                    "total": int(pc.get("total_pcs") or 0),
                    "online": int(pc.get("online_pcs") or 0),
                    "offline": int(pc.get("offline_pcs") or 0),
                }
            except Exception:
                pass

        watermark = read_tenant_watermark(storage, operator.tenant_id)
        outbox = snap.get("outbox") or {}
        pending_outbox = sum(v.get("count", 0) for v in outbox.values() if isinstance(v, dict))
        oldest_queued = max(
            [float(v.get("oldest_age_seconds", 0.0)) for v in outbox.values() if isinstance(v, dict)]
            + [float(gauges.get("ingest_queue_oldest_seconds", 0.0))]
        )

        alerts = list(snap.get("alerts") or [])
        if ch_status == "unavailable" and getattr(storage, "telemetry_read_backend", "postgres") == "clickhouse":
            alerts.append("clickhouse_unavailable")
        if ep_counts["offline"] > 0:
            alerts.append("offline_endpoints_gap")

        healthy = db_ok and (ch_status != "unavailable" or getattr(storage, "telemetry_read_backend", "postgres") != "clickhouse") and not any(
            a in alerts for a in ("replication_lag", "local_disk_critical", "clickhouse_unavailable")
        )
        overall_status = "healthy" if (healthy and not alerts) else ("degraded" if db_ok else "critical")

        return {
            "ok": db_ok,
            "status": overall_status,
            "checked_at": time.time(),
            "telemetry_backend": getattr(storage, "telemetry_read_backend", "postgres") if storage is not None else "none",
            "log_ingestion_enabled": config.enable_log_ingestion,
            "detection_pipeline_enabled": config.enable_detection_pipeline,
            "databases": {
                "postgres": {"status": "ok" if db_ok else "unavailable"},
                "clickhouse": {
                    "status": ch_status,
                    **(snap.get("clickhouse") or {}),
                },
                "redis": {"status": redis_status},
            },
            "ingestion": {
                "in_flight": getattr(request.app.state, "ingest_in_flight", 0),
                "committed_events_total": int(counters.get("ingest_committed_events_total", 0)),
                "accepted_events_total": int(counters.get("ingest_accepted_events_total", 0)),
                "duplicate_events_total": int(counters.get("ingest_duplicate_events_total", 0)),
                "rejected_batches_total": int(counters.get("ingest_rejected_batches_total", 0)),
                "sequence_gaps_total": int(counters.get("agent_sequence_gaps_total", 0)),
                "throttled_total": int(counters.get("agent_throttled_total", 0)),
                "oldest_queued_seconds": round(oldest_queued, 2),
                "pending_outbox": pending_outbox,
                "dlq": snap.get("dlq") or {"files": 0, "bytes": 0},
            },
            "resources": {
                "disk_used_percent": disk_info.get("used_percent", 0.0),
                "disk_free_bytes": disk_info.get("free_bytes", 0),
                "ram_used_percent": _ram_usage_percent(),
                "queue_backend": task_queue.__class__.__name__ if task_queue is not None else "none",
            },
            "endpoints": ep_counts,
            "watermark": watermark,
            "query_scheduler": query_scheduler.metrics(),
            "alerts": sorted(set(alerts)),
        }

    return await anyio.to_thread.run_sync(_gather)
