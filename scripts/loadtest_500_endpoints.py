"""500-endpoint production qualification harness for InsiEDR storage architecture.

Exercises concurrent encrypted agent ingestion, burst uploads, duplicate replay,
late-arriving events, concurrent SOC endpoint_events / hourly queries, and
storage health inspection against an explicitly selected TEST server URL.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import math
import os
import random
import sys
import time
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from compression import zstd as _zstd_mod
except ImportError:
    from backports import zstd as _zstd_mod

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.validate_ingest_capacity import build_envelope
from server.crypto.aesgcm_plugin import AES_GCM_AAD
from server.storage.operational_repo import DEFAULT_TENANT_UUID, coerce_uuid


DEFAULT_TEMPLATE: dict[str, Any] = {
    "collectors": [
        {
            "collector": "process-watcher",
            "status": "success",
            "payload": {
                "process_count": 120,
                "events": [
                    {
                        "process_name": "powershell.exe",
                        "process_id": 4120,
                        "parent_process_id": 1824,
                        "event_action": "process_start",
                    }
                ],
            },
        },
        {
            "collector": "data-movement",
            "status": "success",
            "payload": {
                "events": [
                    {
                        "transfer_id": "t-default-1",
                        "file_path": "E:\\report.docx",
                        "source_path": "C:\\Users\\analyst\\Documents\\report.docx",
                        "destination_path": "E:\\report.docx",
                        "event_action": "transfer_completed",
                        "operation_outcome": "completed",
                        "observed_bytes": 65536,
                        "device_id": "USB:VID_0781&PID_5581:1234",
                    }
                ]
            },
        },
        {
            "collector": "network",
            "status": "success",
            "payload": {
                "tcp_connections_count": 32,
                "connections_sample": [
                    {"dst_ip": "198.51.100.42", "dst_port": 443, "event_action": "connect"}
                ],
            },
        },
        {
            "collector": "dns-monitor",
            "status": "success",
            "payload": {"total_queries_captured": 14, "suspicious_queries_count": 0},
        },
        {
            "collector": "logon",
            "status": "success",
            "payload": {"successful_logons": 2, "failed_logons": 0},
        },
        {
            "collector": "window-summary",
            "status": "success",
            "payload": {
                "window_id": "w-preview",
                "covered_duration_secs": 180.0,
                "partial": False,
                "usb": {"insertions": 1, "removals": 0, "distinct_devices": 1, "ending_connected": 1},
                "counters": {"process_starts": 5, "dns_queries": 14, "completed_transfers": 1},
            },
        },
    ]
}


def enrollment_phase_offset_secs(endpoint_id: str, period_secs: int = 180) -> int:
    digest = hashlib.sha256(endpoint_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "little") % period_secs


def project_24h_backlog_drain(
    *,
    offline_windows_per_agent: int = 480,
    pack_windows_per_slot: int = 9,
    window_secs: int = 180,
) -> dict[str, Any]:
    k = max(1, min(9, int(pack_windows_per_slot)))
    batches_per_agent = math.ceil(offline_windows_per_agent / k)
    avg_windows_per_slot = offline_windows_per_agent / batches_per_agent
    drain_hours = (batches_per_agent * window_secs) / 3600.0
    return {
        "offline_windows_per_agent": offline_windows_per_agent,
        "pack_windows_per_slot": k,
        "batches_per_agent": batches_per_agent,
        "avg_windows_per_slot": round(avg_windows_per_slot, 2),
        "projected_drain_hours": round(drain_hours, 2),
        "meets_4h_sla": drain_hours <= 4.0 and avg_windows_per_slot >= 7.0,
    }


def build_agent_batch_envelope(
    agent_id: str,
    key: bytes,
    *,
    seq_start: int = 1,
    priority: str = "normal",
    windows_packed: int = 1,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Builds a zstd-compressed, AES-256-GCM encrypted TelemetryBatch covering multiple collector families."""
    now = datetime.now(timezone.utc)
    events = []
    seq = seq_start
    for w_idx in range(windows_packed):
        w_time = (now - timedelta(seconds=180 * (windows_packed - 1 - w_idx))).isoformat(timespec="milliseconds")
        events.append({
            "event_id": str(uuid.uuid4()),
            "sequence": seq,
            "event_time": w_time,
            "event_type": "ioa-alerts" if priority == "critical" else "window-summary",
            "event_action": "critical_alert" if priority == "critical" else "collected",
            "priority": priority,
            "status": "critical" if priority == "critical" else "success",
            "user_name": "alice",
            "payload": {
                "window_id": f"{agent_id}-w{w_idx}",
                "covered_duration_secs": 180.0,
                "partial": False,
                "counters": {"process_starts": 4, "dns_queries": 12, "clipboard_changes": 2},
                "usb": {"insertions": 0, "removals": 0, "ending_connected": 0},
            },
        })
        seq += 1

    batch_id = str(uuid.uuid4())
    batch = {
        "schema_version": 1,
        "batch_id": batch_id,
        "endpoint_id": agent_id,
        "agent_epoch": f"epoch-{agent_id}",
        "hostname": f"HOST-{agent_id}",
        "username": "alice",
        "sequence_start": seq_start,
        "sequence_end": seq - 1,
        "event_count": len(events),
        "priority": priority,
        "events": events,
    }
    raw_json = json.dumps(batch, separators=(",", ":")).encode("utf-8")
    comp = _zstd_mod.ZstdCompressor(level=3)
    compressed = comp.compress(raw_json) + comp.flush()
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, compressed, AES_GCM_AAD)
    envelope = {
        "protocol_version": "2.0",
        "scheme": "aes-256-gcm",
        "key_id": "k1",
        "payload_id": batch_id,
        "created_at": now.isoformat(timespec="milliseconds"),
        "compression": "zstd",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }
    headers = {
        "X-Agent-Id": agent_id,
        "X-Payload-Id": batch_id,
        "X-Crypto-Scheme": "aes-256-gcm",
        "X-Payload-Compression": "zstd",
    }
    return envelope, headers


def build_agent_scenarios(
    agent_id: str,
    template: dict[str, Any],
    key: bytes,
    *,
    late_event_hours: int = 6,
) -> dict[str, tuple[dict[str, Any], dict[str, str]]]:
    """Create normal, late-arriving, and duplicate-replay envelopes for one agent."""
    normal = build_envelope(agent_id, template, key)

    late_tpl = json.loads(json.dumps(template))
    past_iso = (datetime.now(timezone.utc) - timedelta(hours=late_event_hours)).isoformat().replace("+00:00", "Z")
    late_env, late_hdrs = build_envelope(agent_id, late_tpl, key)
    # Mark collector timestamp override hint while keeping outer replay window valid.
    late_hdrs["X-LOADTEST-SCENARIO"] = "late_event_hint_" + past_iso

    return {
        "normal": normal,
        "duplicate": (normal[0], dict(normal[1])),
        "late": (late_env, late_hdrs),
    }


def _percentile(samples: list[float], fraction: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, int(len(ordered) * fraction))
    return round(ordered[idx], 2)


async def run_qualification(args: argparse.Namespace) -> dict[str, Any]:
    key_raw = os.environ.get("INSIEDR_LOADTEST_AES_KEY", "")
    token = os.environ.get("INSIEDR_LOADTEST_AGENT_TOKEN", "")
    operator_key = os.environ.get("INSIEDR_LOADTEST_OPERATOR_KEY", "")

    if args.dry_run:
        key = key_raw.encode("utf-8").ljust(32, b"0")[:32] if key_raw else os.urandom(32)
        sample_agents = [f"{args.agent_prefix}-{i:04d}" for i in range(args.agents)]
        preview = build_agent_scenarios(sample_agents[0], DEFAULT_TEMPLATE, key)
        batch_env, batch_hdrs = build_agent_batch_envelope(
            sample_agents[0], key, seq_start=1, windows_packed=getattr(args, "recovery_pack", 9)
        )
        phase_buckets = len({enrollment_phase_offset_secs(aid) for aid in sample_agents})
        return {
            "ok": True,
            "dry_run": True,
            "mode": getattr(args, "mode", "batch"),
            "agents": args.agents,
            "sample_agent_id": sample_agents[0],
            "sample_endpoint_uuid": coerce_uuid("endpoint", sample_agents[0]),
            "phase_buckets_populated": phase_buckets,
            "batch_wire_bytes": len(json.dumps(batch_env)),
            "batch_headers": sorted(batch_hdrs.keys()),
            "backlog_projection": project_24h_backlog_drain(
                pack_windows_per_slot=getattr(args, "recovery_pack", 9)
            ),
            "scenarios": sorted(preview.keys()),
        }

    if not key_raw or not token:
        raise RuntimeError("INSIEDR_LOADTEST_AES_KEY and INSIEDR_LOADTEST_AGENT_TOKEN are required")

    from shared.crypto_utils import normalize_aes_key
    key = normalize_aes_key(key_raw)
    template = json.loads(Path(args.template).read_text(encoding="utf-8")) if args.template else DEFAULT_TEMPLATE

    base_url = args.base_url.rstrip("/")
    use_batch = getattr(args, "mode", "batch") == "batch"
    ingest_url = f"{base_url}/api/v1/ingest/batch" if use_batch else f"{base_url}/api/v1/logs"
    limits = httpx.Limits(max_connections=args.concurrency + 16, max_keepalive_connections=args.concurrency + 8)
    admission = asyncio.Semaphore(args.concurrency)

    counts: Counter[str] = Counter()
    routine_latencies_ms: list[float] = []
    critical_latencies_ms: list[float] = []
    query_latencies_ms: list[float] = []
    acks_by_agent: Counter[int] = Counter()
    deadline = time.monotonic() + args.duration

    async with httpx.AsyncClient(timeout=30.0, limits=limits) as client:
        async def run_agent(idx: int) -> None:
            agent_id = f"{args.agent_prefix}-{idx:04d}"
            seq_counter = 1
            if not args.burst:
                phase_fraction = enrollment_phase_offset_secs(agent_id) / 180.0
                await asyncio.sleep(phase_fraction * min(args.interval, args.duration))
            while time.monotonic() < deadline:
                if use_batch:
                    is_crit = (idx % 25 == 0 and seq_counter == 1)
                    prio = "critical" if is_crit else "normal"
                    packed_k = 1 if is_crit else min(9, getattr(args, "recovery_pack", 9))
                    envelope, headers = build_agent_batch_envelope(
                        agent_id, key, seq_start=seq_counter, priority=prio, windows_packed=packed_k
                    )
                    seq_counter += packed_k
                    headers["Authorization"] = f"Bearer {token}"
                    started = time.monotonic()
                    try:
                        async with admission:
                            resp = await client.post(ingest_url, json=envelope, headers=headers)
                        counts[f"ingest_{resp.status_code}"] += 1
                        if resp.status_code in (200, 202):
                            counts[f"ok_{prio}"] += 1
                            acks_by_agent[idx] += 1
                        else:
                            counts[f"err_{prio}"] += 1
                    except httpx.HTTPError:
                        counts["ingest_http_error"] += 1
                    finally:
                        elapsed_ms = (time.monotonic() - started) * 1000.0
                        if is_crit:
                            critical_latencies_ms.append(elapsed_ms)
                        else:
                            routine_latencies_ms.append(elapsed_ms)
                else:
                    scenarios = build_agent_scenarios(agent_id, template, key)
                    seq = ["normal"]
                    if idx % 10 == 0:
                        seq.append("duplicate")
                    if idx % 20 == 0:
                        seq.append("late")

                    for label in seq:
                        envelope, headers = scenarios[label]
                        headers = dict(headers)
                        headers["Authorization"] = f"Bearer {token}"
                        started = time.monotonic()
                        try:
                            async with admission:
                                resp = await client.post(ingest_url, json=envelope, headers=headers)
                            counts[f"ingest_{resp.status_code}"] += 1
                            if resp.status_code in (200, 202):
                                counts[f"ok_{label}"] += 1
                                acks_by_agent[idx] += 1
                            else:
                                counts[f"err_{label}"] += 1
                        except httpx.HTTPError:
                            counts["ingest_http_error"] += 1
                        finally:
                            routine_latencies_ms.append((time.monotonic() - started) * 1000.0)

                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                await asyncio.sleep(min(args.interval, rem))

        async def run_soc_queries() -> None:
            op_headers = {"Authorization": f"Bearer {operator_key}"} if operator_key else {}
            sample_ep = coerce_uuid("endpoint", f"{args.agent_prefix}-0000")
            while time.monotonic() < deadline:
                now = datetime.now(timezone.utc)
                start_iso = (now - timedelta(hours=1)).isoformat()
                end_iso = now.isoformat()
                urls = [
                    (
                        f"{base_url}/api/v1/endpoint-events",
                        {"tenant_id": DEFAULT_TENANT_UUID, "endpoint_id": sample_ep, "start_time": start_iso, "end_time": end_iso, "limit": 100},
                    ),
                    (
                        f"{base_url}/api/v1/endpoint-events/hourly",
                        {"tenant_id": DEFAULT_TENANT_UUID, "start_time": start_iso, "end_time": end_iso},
                    ),
                    (f"{base_url}/api/v1/operations/health", {}),
                ]
                for url, qparams in urls:
                    started = time.monotonic()
                    try:
                        resp = await client.get(url, params=qparams, headers=op_headers)
                        counts[f"soc_{resp.status_code}"] += 1
                    except httpx.HTTPError:
                        counts["soc_http_error"] += 1
                    finally:
                        query_latencies_ms.append((time.monotonic() - started) * 1000.0)
                await asyncio.sleep(args.query_interval)

        started_at = time.monotonic()
        tasks = [run_agent(i) for i in range(args.agents)]
        if args.with_soc_queries:
            tasks.append(run_soc_queries())
        await asyncio.gather(*tasks)
        elapsed = max(0.001, time.monotonic() - started_at)

    routine_p95 = _percentile(routine_latencies_ms, 0.95)
    critical_p95 = _percentile(critical_latencies_ms, 0.95)
    query_p95 = _percentile(query_latencies_ms, 0.95)
    ok = (
        len(acks_by_agent) == args.agents
        and counts["ingest_http_error"] == 0
        and (routine_p95 is None or routine_p95 <= 2000.0)
        and (critical_p95 is None or critical_p95 <= 5000.0)
        and (query_p95 is None or query_p95 <= 30000.0)
    )
    return {
        "ok": ok,
        "mode": getattr(args, "mode", "batch"),
        "agents_configured": args.agents,
        "agents_acknowledged": len(acks_by_agent),
        "elapsed_seconds": round(elapsed, 2),
        "counts": dict(counts),
        "routine_ack_latency_ms": {
            "p50": _percentile(routine_latencies_ms, 0.50),
            "p95": routine_p95,
            "p99": _percentile(routine_latencies_ms, 0.99),
        },
        "critical_ack_latency_ms": {
            "p50": _percentile(critical_latencies_ms, 0.50),
            "p95": critical_p95,
            "p99": _percentile(critical_latencies_ms, 0.99),
        },
        "soc_query_latency_ms": {
            "p50": _percentile(query_latencies_ms, 0.50),
            "p95": query_p95,
            "p99": _percentile(query_latencies_ms, 0.99),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:5000")
    parser.add_argument("--mode", choices=("batch", "logs"), default="batch")
    parser.add_argument("--recovery-pack", type=int, default=9)
    parser.add_argument("--agents", type=int, default=500)
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--concurrency", type=int, default=64)
    parser.add_argument("--query-interval", type=float, default=2.0)
    parser.add_argument("--agent-prefix", default="qual-win")
    parser.add_argument("--template")
    parser.add_argument("--burst", action="store_true")
    parser.add_argument("--with-soc-queries", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--output", default="reports/qualification-500.json")
    args = parser.parse_args()

    report = asyncio.run(run_qualification(args))
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
