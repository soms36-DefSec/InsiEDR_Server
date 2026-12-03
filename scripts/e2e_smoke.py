"""End-to-end check of receive -> store -> display -> export, against a THROWAWAY server.

It registers test agents and writes test telemetry, so never point it at a server with real data.
Run inside the backend image (it uses the server's own protobuf codec):

    python scripts/e2e_smoke.py --base http://127.0.0.1:5000 --i-know-this-writes-test-data

Needs INSIEDR_AES_KEY, INSIEDR_ENROLLMENT_TOKEN and INSIEDR_OPERATOR_API_KEY in the environment.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.crypto.aesgcm_plugin import AES_GCM_AAD  # noqa: E402
from server.ingestion.models import TelemetryBatch  # noqa: E402
from server.proto import telemetry_pb2  # noqa: E402
from server.proto.codec import telemetry_batch_model_to_proto_bytes  # noqa: E402

try:
    from compression import zstd
except ImportError:
    from backports import zstd

results: list[bool] = []


def check(name: str, ok: bool, detail: object = "") -> bool:
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}{'' if ok else f'  -> {str(detail)[:300]}'}", flush=True)
    return bool(ok)


def iso(value: datetime) -> str:
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_batch(agent: str, epoch: str, seq: int, when: datetime, marker: str) -> dict:
    """The current agent's 180 s window summary, with a piggybacked heartbeat."""
    return {
        "schema_version": 1, "batch_id": str(uuid.uuid4()), "endpoint_id": agent, "agent_epoch": epoch,
        "hostname": f"{agent}-HOST", "username": "e2e.user", "sequence_start": seq, "sequence_end": seq,
        "event_count": 1, "priority": "normal",
        "events": [{
            "event_id": str(uuid.uuid4()), "sequence": seq, "event_time": iso(when), "event_type": "window-summary",
            "event_action": "sealed", "status": "success",
            "payload": {"window_id": f"w-{seq}", "e2e_marker": marker, "usb": {"insertions": 1},
                        "latched_flags": {"usb_active": True}, "counters": {"dns_queries": 12}},
        }],
        "heartbeat": {"hostname": f"{agent}-HOST", "ip_address": "10.9.9.9", "agent_version": "2.0.0",
                      "status": "healthy", "config_version": "v1.0"},
    }


def wire(batch: dict, aes_key: bytes) -> bytes:
    plain = zstd.compress(telemetry_batch_model_to_proto_bytes(TelemetryBatch(**batch)))
    nonce = os.urandom(12)
    return telemetry_pb2.WireEnvelopeProto(
        protocol_version="2.0", scheme="aes-256-gcm", key_id="default", payload_id=batch["batch_id"],
        created_at=iso(datetime.now(timezone.utc)), nonce=nonce,
        ciphertext=AESGCM(aes_key).encrypt(nonce, plain, AES_GCM_AAD),
        compression="zstd", content_format="protobuf",
    ).SerializeToString()


def wait_for(fn, seconds: float, every: float = 1.0):
    deadline = time.monotonic() + seconds
    value = fn()
    while not value and time.monotonic() < deadline:
        time.sleep(every)
        value = fn()
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:5000")
    parser.add_argument("--agents", type=int, default=5)
    parser.add_argument("--i-know-this-writes-test-data", action="store_true", required=True)
    args = parser.parse_args()

    aes_key = bytes.fromhex(os.environ["INSIEDR_AES_KEY"])
    http = httpx.Client(base_url=args.base, timeout=30)
    run, epoch, now = uuid.uuid4().hex[:8], uuid.uuid4().hex, datetime.now(timezone.utc)
    marker = f"marker{run}"

    # ---- sign-in
    check("anonymous API request is refused", http.get("/api/agents").status_code == 401)
    r = http.post("/api/auth/session", json={"username": "admin", "operator_key": os.environ["INSIEDR_OPERATOR_API_KEY"]})
    if not check("admin signs in", r.status_code == 200, r.text):
        return 1

    # ---- receive
    agents, tokens = [f"E2E-{run}-{i}" for i in range(args.agents)], {}
    for agent in agents:
        r = http.post("/api/v1/agent/register", headers={"X-Enrollment-Token": os.environ["INSIEDR_ENROLLMENT_TOKEN"]},
                      json={"endpoint_id": agent, "hostname": f"{agent}-HOST", "agent_epoch": epoch})
        tokens[agent] = r.json().get("agent_token") if r.status_code == 200 else None
    check("every agent enrolls", all(tokens.values()), r.text)

    sealed: dict[str, bytes] = {}  # like the agent's spool: a retry resends the same encrypted bytes

    def send(batch: dict, token: str | None):
        body = sealed.setdefault(batch["batch_id"], wire(batch, aes_key))
        return http.post("/api/v1/ingest/batch", content=body, headers={
            "Content-Type": "application/x-protobuf", "X-CRYPTO-SCHEME": "aes-256-gcm", "X-KEY-ID": "default",
            "X-AGENT-ID": batch["endpoint_id"], **({"Authorization": f"Bearer {token}"} if token else {})})

    first = make_batch(agents[0], epoch, 1, now, marker)
    check("a wrong agent token is refused", send(first, "not-a-token").status_code == 401)
    started, sent = time.monotonic(), 0
    for agent in agents:
        for seq in range(1, 11):
            when = now - timedelta(minutes=3 * (10 - seq))
            batch = first if (agent, seq) == (agents[0], 1) else make_batch(agent, epoch, seq, when, marker)
            r = send(batch, tokens[agent])
            sent += r.status_code == 202
    expected = len(agents) * 10
    check(f"{expected} encrypted protobuf batches accepted", sent == expected, r.text)
    print(f"      average {1000 * (time.monotonic() - started) / expected:.0f} ms per batch")
    r = send(first, tokens[agents[0]])
    check("resending a batch is safe", r.status_code == 202 and r.json().get("duplicate") is True, r.text)
    sealed.pop(first["batch_id"])
    check("a reused batch id with other bytes is refused", send(first, tokens[agents[0]]).status_code == 409)

    # ---- display
    body = {"time_range": {"start": iso(now - timedelta(hours=1)), "end": iso(now + timedelta(minutes=2))},
            "limit": 200, "filters": {"hostname": run}}

    def search(**extra):
        return http.post("/api/v1/events/search", json={**body, **extra})

    r = search()
    items = r.json().get("items", []) if r.status_code == 200 else []
    check("log search shows each event once", len(items) == expected, f"{r.status_code} {len(items)} {r.text[:200]}")
    if items:
        check("rows carry user, host and type", items[0]["user_name"] == "e2e.user" and run in items[0]["hostname"]
              and items[0]["event_type"] == "window-summary", items[0])
        r = http.get(f"/api/v1/events/{items[0]['event_id']}")
        check("event details show the payload", r.status_code == 200 and marker in r.text, r.text)
    agg = {k: v for k, v in body.items() if k != "limit"}
    r = http.post("/api/v1/events/histogram", json=agg)
    check("histogram counts every event", r.status_code == 200 and r.json()["total_events"] == expected, r.text)
    r = http.post("/api/v1/events/facets", json=agg)
    check("facets load", r.status_code == 200, r.text)
    r = http.get("/api/v1/events/tail", params={"after_seq": 0, "limit": 50})
    check("live tail returns rows", r.status_code == 200 and len(r.json()["items"]) > 0, r.text)
    r = http.get("/api/v1/system/health")
    online = r.json().get("endpoints", {}).get("online", 0) if r.status_code == 200 else 0
    check("health page counts the PCs online", online >= len(agents), r.text)
    print(f"      health status: {r.json().get('status') if r.status_code == 200 else r.status_code}")
    r = http.get("/api/v1/endpoints")
    check("endpoint list loads", r.status_code == 200 and run in r.text, r.text)
    for path in ("/api/v1/alerts", "/api/v1/models/active", "/api/auth/users"):
        r = http.get(path)
        check(f"GET {path}", r.status_code == 200, r.text)
    view = {"view_name": f"e2e {run}", "filters": {}, "columns": [], "sort_config": {}, "time_config": {}, "is_shared": True}
    r = http.post("/api/v1/saved-views", json=view)
    check("saved view is created", r.status_code in (200, 201), r.text)
    r = http.get("/api/v1/saved-views")
    check("saved views are listed", r.status_code == 200 and run in r.text, r.text)

    # ---- accounts
    viewer = f"e2e-{run}"
    password = "E2e-Only-" + uuid.uuid4().hex[:8]
    r = http.post("/api/auth/users", json={"username": viewer, "email": "e2e@example.com", "role": "soc_viewer", "password": password})
    check("account is created", r.status_code == 201, r.text)
    with httpx.Client(base_url=args.base, timeout=30) as other:
        r = other.post("/api/auth/session", json={"username": viewer, "operator_key": password})
        check("viewer signs in", r.status_code == 200, r.text)
        check("viewer can read logs", other.post("/api/v1/events/search", json=body).status_code == 200)
        check("viewer cannot isolate a PC", other.post(f"/api/agents/{agents[0]}/isolate", json={}).status_code == 403)
    check("account is deleted", http.delete(f"/api/auth/users/{viewer}").status_code == 200)

    # ---- export
    for fmt in ("csv", "ndjson", "xlsx"):
        r = http.post("/api/v1/exports", json={"format": fmt, "search": body, "max_rows": 10000, "include_payload": True})
        if not check(f"{fmt} export starts", r.status_code in (200, 201, 202), r.text):
            continue
        export_id = r.json()["export_id"]

        def finished():
            job = http.get(f"/api/v1/exports/{export_id}").json()
            return job if job.get("status") in ("completed", "failed") else None

        job = wait_for(finished, 60) or {}
        if check(f"{fmt} export completes with every row", job.get("status") == "completed" and job.get("row_count") == expected, job):
            data = http.get(job["download_url"]).content
            check(f"{fmt} file has readable payloads", len(data) > 500 and (fmt == "xlsx" or marker.encode() in data), data[:200])
    csv.field_size_limit(50_000_000)
    r = http.get("/api/v1/export/training-dataset.csv", params={"days": 2})
    rows = [row for row in csv.DictReader(io.StringIO(r.text)) if run in (row.get("hostname") or "")] if r.status_code == 200 else []
    check("ML training CSV has readable raw logs", len(rows) == expected and all(marker in row["raw_logs"] for row in rows),
          f"{r.status_code} rows={len(rows)} {rows[:1]}")
    r = http.get("/api/v1/export/training-dataset.json", params={"days": 2})
    lines = [json.loads(line) for line in r.text.splitlines() if run in line] if r.status_code == 200 else []
    check("ML training JSONL loads", len(lines) == expected, f"{r.status_code} {len(lines)}")
    r = http.get("/api/v1/export/features.csv")
    check("ML features CSV loads", r.status_code == 200, r.text)

    # ---- ClickHouse copy
    def replicated():
        health = http.get("/api/v1/system/health").json()
        return health["databases"]["clickhouse"]["status"] == "ok" and health["ingestion"]["pending_outbox"] == 0

    check("ClickHouse is up and replication catches up", wait_for(replicated, 90, 3), http.get("/api/v1/system/health").text)
    failed = results.count(False)
    print(f"\n{len(results) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
