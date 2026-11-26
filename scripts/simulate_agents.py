"""Open-loop 500–1,000 endpoint fleet load simulator for /api/v1/ingest/batch.

Each simulated endpoint decouples open-loop event generation from bounded-inflight
zstd batch transport via an independent per-endpoint spool deque, allowing realistic
testing of fair scheduling, noisy-neighbor isolation, backpressure (429 Retry-After),
and offline spool recovery.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
import time
from typing import Any
from unittest.mock import Mock
import uuid

import httpx

try:
    from compression import zstd as _zstd_mod
except ImportError:
    from backports import zstd as _zstd_mod

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@dataclass(frozen=True)
class EndpointProfile:
    name: str
    count: int
    eps: float
    critical_ratio: float = 0.01


DEFAULT_PROFILES = (
    EndpointProfile("office", count=300, eps=3.0, critical_ratio=0.005),
    EndpointProfile("dev", count=100, eps=10.0, critical_ratio=0.01),
    EndpointProfile("admin", count=50, eps=5.0, critical_ratio=0.02),
    EndpointProfile("low", count=40, eps=1.0, critical_ratio=0.005),
    EndpointProfile("high", count=10, eps=30.0, critical_ratio=0.03),
)


@dataclass
class AgentState:
    endpoint_id: str
    profile: EndpointProfile
    epoch: str = field(default_factory=lambda: str(uuid.uuid4()))
    token: str | None = None
    next_seq: int = 1
    spool: deque[dict[str, Any]] = field(default_factory=deque)
    generated_events: int = 0
    accepted_events: int = 0
    duplicate_events: int = 0
    throttled_responses: int = 0
    rejected_batches: int = 0
    peak_spool: int = 0


def _zstd_compress(raw: bytes, level: int = 3) -> bytes:
    comp = _zstd_mod.ZstdCompressor(level=level)
    return comp.compress(raw) + comp.flush()


def _percentile(samples: list[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, max(0, int(len(ordered) * pct)))
    return round(ordered[idx] * 1000.0, 2)


def build_fleet(scale: float = 1.0, profiles: tuple[EndpointProfile, ...] = DEFAULT_PROFILES) -> list[AgentState]:
    fleet: list[AgentState] = []
    for prof in profiles:
        n = max(1, int(round(prof.count * scale)))
        for idx in range(n):
            ep_id = f"sim-{prof.name}-{idx + 1:04d}"
            fleet.append(AgentState(endpoint_id=ep_id, profile=prof))
    return fleet


def _make_batch_from_events(agent: AgentState, events: list[dict[str, Any]], priority: str) -> dict[str, Any]:
    seqs = [int(ev["sequence"]) for ev in events]
    return {
        "schema_version": 1,
        "batch_id": str(uuid.uuid4()),
        "endpoint_id": agent.endpoint_id,
        "agent_epoch": agent.epoch,
        "hostname": f"HOST-{agent.endpoint_id.upper()}",
        "username": f"user-{agent.profile.name}",
        "sequence_start": min(seqs),
        "sequence_end": max(seqs),
        "event_count": len(events),
        "priority": priority,
        "events": events,
    }


def _generate_event(agent: AgentState, rng: random.Random) -> dict[str, Any]:
    seq = agent.next_seq
    agent.next_seq += 1
    is_crit = rng.random() < agent.profile.critical_ratio
    etype = "process" if (seq % 3 == 0) else "file" if (seq % 3 == 1) else "network"
    return {
        "event_id": str(uuid.uuid4()),
        "sequence": seq,
        "event_time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "event_type": etype,
        "event_action": "ioa_alert" if is_crit else "telemetry_sample",
        "priority": "critical" if is_crit else "normal",
        "user_name": f"user-{agent.profile.name}",
        "process_name": "powershell.exe" if is_crit else "explorer.exe",
        "payload": {
            "seq": seq,
            "profile": agent.profile.name,
            "ioa_triggered": is_crit,
            "bytes": rng.randint(128, 4096),
        },
    }


async def _run_agent(
    agent: AgentState,
    client: httpx.AsyncClient,
    *,
    duration_seconds: float,
    max_events: int,
    flush_interval: float,
    aes_key: bytes | None,
    zstd_level: int,
    latencies_s: list[float],
    status_counts: Counter[int],
    stop_generate_at: float,
) -> None:
    rng = random.Random(hash(agent.endpoint_id))
    # Stagger agent startup uniformly across one flush interval to prevent thundering herds.
    await asyncio.sleep(rng.uniform(0.0, flush_interval))

    interval = 1.0 / max(0.1, agent.profile.eps)
    last_gen = time.monotonic()
    backoff_until = 0.0
    retry_attempts = 0

    while time.monotonic() < stop_generate_at or agent.spool:
        now = time.monotonic()
        if now < stop_generate_at:
            due = int((now - last_gen) / interval)
            if due > 0:
                due = min(due, max_events)
                for _ in range(due):
                    agent.spool.append(_generate_event(agent, rng))
                    agent.generated_events += 1
                last_gen += due * interval
                agent.peak_spool = max(agent.peak_spool, len(agent.spool))

        if agent.spool and now >= backoff_until:
            drained_crit = [ev for _, ev in zip(range(max_events), list(agent.spool)) if ev["priority"] == "critical"]
            if drained_crit:
                batch_events = []
                remaining = deque()
                for ev in agent.spool:
                    if ev["priority"] == "critical" and len(batch_events) < 250:
                        batch_events.append(ev)
                    else:
                        remaining.append(ev)
                agent.spool = remaining
                priority = "critical"
            else:
                batch_events = [agent.spool.popleft() for _ in range(min(max_events, len(agent.spool)))]
                priority = "normal"

            batch_obj = _make_batch_from_events(agent, batch_events, priority)
            headers: dict[str, str] = {"X-Agent-ID": agent.endpoint_id}
            if agent.token:
                headers["Authorization"] = f"Bearer {agent.token}"

            raw_json = json.dumps(batch_obj, separators=(",", ":")).encode("utf-8")
            compressed = _zstd_compress(raw_json, level=zstd_level)
            if aes_key is not None:
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                from server.crypto.aesgcm_plugin import AES_GCM_AAD

                nonce = os.urandom(12)
                ciphertext = AESGCM(aes_key).encrypt(nonce, compressed, AES_GCM_AAD)
                body = json.dumps({
                    "protocol_version": "2.0",
                    "scheme": "aes-256-gcm",
                    "key_id": "v1",
                    "payload_id": batch_obj["batch_id"],
                    "compression": "zstd",
                    "nonce": base64.b64encode(nonce).decode(),
                    "ciphertext": base64.b64encode(ciphertext).decode(),
                }).encode("utf-8")
                headers["Content-Type"] = "application/json"
            else:
                body = compressed
                headers["Content-Type"] = "application/json"
                headers["Content-Encoding"] = "zstd"

            # Re-stage at front if delivery fails / is throttled so no events are lost.
            t0 = time.monotonic()
            try:
                resp = await client.post("/api/v1/ingest/batch", content=body, headers=headers)
                latencies_s.append(time.monotonic() - t0)
                status_counts[resp.status_code] += 1

                if resp.status_code == 202:
                    data = resp.json()
                    if data.get("status") == "durably_accepted" and data.get("batch_id") == batch_obj["batch_id"]:
                        if data.get("duplicate"):
                            agent.duplicate_events += len(batch_events)
                        else:
                            agent.accepted_events += len(batch_events)
                        retry_attempts = 0
                        continue
                elif resp.status_code == 429:
                    agent.throttled_responses += 1
                    retry_ms = int(resp.json().get("retry_after_ms", 1000))
                    backoff_until = time.monotonic() + (retry_ms / 1000.0) + rng.uniform(0.05, 0.3)
                    for ev in reversed(batch_events):
                        agent.spool.appendleft(ev)
                    continue
                elif resp.status_code in (400, 409, 413, 415, 422):
                    agent.rejected_batches += 1
                    continue
            except Exception:
                status_counts[0] += 1

            retry_attempts += 1
            delay = min(10.0, 0.25 * (2 ** min(retry_attempts, 5))) * rng.uniform(0.8, 1.2)
            backoff_until = time.monotonic() + delay
            for ev in reversed(batch_events):
                agent.spool.appendleft(ev)
        else:
            await asyncio.sleep(min(flush_interval / 4.0, 0.25))


async def run_simulation(args: argparse.Namespace) -> dict[str, Any]:
    fleet = build_fleet(scale=args.scale)
    latencies_s: list[float] = []
    status_counts: Counter[int] = Counter()

    aes_key: bytes | None = None
    if args.aes_key:
        aes_key = base64.b64decode(args.aes_key)

    async def _execute(client: httpx.AsyncClient, enroll_token: str | None) -> None:
        if enroll_token:
            for agent in fleet:
                reg = await client.post(
                    "/api/v1/agent/register",
                    json={"endpoint_id": agent.endpoint_id, "hostname": agent.endpoint_id, "agent_epoch": agent.epoch},
                    headers={"X-Enrollment-Token": enroll_token},
                )
                if reg.status_code == 200:
                    agent.token = reg.json().get("agent_token")

        stop_generate_at = time.monotonic() + args.duration
        await asyncio.gather(
            *[
                _run_agent(
                    agent,
                    client,
                    duration_seconds=args.duration,
                    max_events=args.max_events,
                    flush_interval=args.flush_interval,
                    aes_key=aes_key,
                    zstd_level=args.zstd_level,
                    latencies_s=latencies_s,
                    status_counts=status_counts,
                    stop_generate_at=stop_generate_at,
                )
                for agent in fleet
            ]
        )

    started = time.monotonic()
    if args.mode == "local-smoke":
        os.environ["INSIEDR_REQUIRE_HTTPS"] = "false"
        os.environ["INSIEDR_AUTH_ENFORCED"] = "false"
        os.environ["INSIEDR_AGENT_AUTH_ENFORCED"] = "true"
        os.environ["INSIEDR_ENROLLMENT_TOKEN"] = "sim-enroll-token"
        os.environ.pop("INSIEDR_AGENT_TOKENS", None)
        os.environ.pop("INSIEDR_AGENT_BEARER_TOKEN", None)
        os.environ.pop("INSIEDR_AGENT_INGRESS_HOST", None)

        from types import SimpleNamespace
        from server.app import create_app
        from server.ingestion.admission import AdmissionController
        from server.storage.ingest_journal import IngestJournal
        from server.storage.postgres_storage import PostgresStorage
        from server.storage.ram_telemetry import RAMTelemetryStorage
        from server.storage.telemetry_archive import PostgresArchive
        from tests.test_ram_telemetry import PG, Source

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = str(tmp / "pg.sqlite3")
            factory = lambda: sqlite3.connect(db_path, check_same_thread=False)
            pg = PostgresStorage(connection_factory=factory)
            with pg.connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    "CREATE TABLE IF NOT EXISTS agents (agent_id TEXT PRIMARY KEY, hostname TEXT, "
                    "username_last_seen TEXT, os_system TEXT, os_release TEXT, os_version TEXT, "
                    "os_machine TEXT, first_seen_at TIMESTAMP, last_seen_at TIMESTAMP, "
                    "last_payload_id TEXT, status TEXT, agent_version TEXT)"
                )
                cur.execute(
                    "CREATE TABLE IF NOT EXISTS agent_credentials (agent_id TEXT PRIMARY KEY, "
                    "token_hash TEXT UNIQUE NOT NULL, hostname TEXT, agent_epoch TEXT, "
                    "policy_group TEXT NOT NULL DEFAULT 'default', revoked BOOLEAN NOT NULL DEFAULT FALSE, "
                    "enrolled_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                    "rotated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)"
                )
                conn.commit()
            ch_mock = Mock()
            archive_pg = PG(str(tmp / "archive.sqlite3"))
            archive = PostgresArchive(archive_pg, chunk_rows=64, chunk_bytes=262144)
            archive.ensure_schema()
            journal = IngestJournal(tmp / "journal", os.urandom(32), reserve_bytes=0, group_seconds=0.005)
            legacy = SimpleNamespace(
                pg=pg, ch=ch_mock, fleet=pg.fleet, get_payload=lambda _pid: None, close=Mock(),
                register_agent_credential=pg.register_agent_credential,
                resolve_agent_credential=pg.resolve_agent_credential,
                upsert_heartbeat=Mock(), get_pending_tasks=Mock(return_value=[]), list_agents=Mock(return_value=[]),
            )
            ram = RAMTelemetryStorage(legacy, journal, Source(), archive, start=False)
            app = create_app(storage=ram, apply_migrations=False)
            app.state.admission_controller = AdmissionController()
            try:
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="http://insiedr-smoke.local",
                    timeout=15.0,
                ) as client:
                    await _execute(client, os.environ["INSIEDR_ENROLLMENT_TOKEN"])
            finally:
                ram.close()
                journal.close()
                archive_pg.db.close()
    else:
        limits = httpx.Limits(max_connections=max(64, len(fleet) + 16), max_keepalive_connections=min(512, len(fleet)))
        async with httpx.AsyncClient(
            base_url=args.url.rstrip("/"),
            timeout=15.0,
            limits=limits,
            verify=not args.insecure,
        ) as client:
            for agent in fleet:
                agent.token = args.agent_token
            await _execute(client, args.enrollment_token)

    elapsed = max(0.001, time.monotonic() - started)
    total_gen = sum(a.generated_events for a in fleet)
    total_acc = sum(a.accepted_events for a in fleet)
    return {
        "mode": args.mode,
        "endpoints": len(fleet),
        "elapsed_seconds": round(elapsed, 2),
        "generated_events": total_gen,
        "accepted_events": total_acc,
        "duplicate_events": sum(a.duplicate_events for a in fleet),
        "throttled_responses": sum(a.throttled_responses for a in fleet),
        "rejected_batches": sum(a.rejected_batches for a in fleet),
        "remaining_spool_events": sum(len(a.spool) for a in fleet),
        "peak_agent_spool": max((a.peak_spool for a in fleet), default=0),
        "achieved_eps": round(total_acc / elapsed, 1),
        "ack_latency_ms": {
            "p50": _percentile(latencies_s, 0.50),
            "p95": _percentile(latencies_s, 0.95),
            "p99": _percentile(latencies_s, 0.99),
        },
        "http_status_counts": dict(status_counts),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Open-loop InsiEDR fleet ingestion simulator")
    parser.add_argument("--mode", choices=("http", "local-smoke"), default="local-smoke")
    parser.add_argument("--url", default="http://127.0.0.1:5000")
    parser.add_argument("--scale", type=float, default=0.05, help="Fleet scale factor (1.0 = 500 endpoints)")
    parser.add_argument("--duration", type=float, default=3.0, help="Generation duration in seconds")
    parser.add_argument("--max-events", type=int, default=500)
    parser.add_argument("--flush-interval", type=float, default=0.5)
    parser.add_argument("--zstd-level", type=int, default=3)
    parser.add_argument("--agent-token", default=None)
    parser.add_argument("--enrollment-token", default=None)
    parser.add_argument("--aes-key", default=None, help="Optional base64 32-byte AES key for WireEnvelope wrapping")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    summary = asyncio.run(run_simulation(args))
    print(json.dumps(summary, indent=2))
    return 0 if summary["remaining_spool_events"] == 0 and summary["accepted_events"] > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
