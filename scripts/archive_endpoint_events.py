"""Export bounded endpoint_events batches to compressed, SHA-256 verified archives."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.config import config
from server.storage.clickhouse_storage import ClickHouseStorage
from server.storage.operational_repo import DEFAULT_TENANT_UUID, OperationalRepository, coerce_uuid
from server.storage.postgres_storage import PostgresStorage


def _win_fs_path(path: str | Path) -> Path:
    """Resolve extended-length paths on Windows when paths approach MAX_PATH."""
    p = Path(path)
    if os.name == "nt":
        raw = os.path.abspath(os.fspath(p))
        if not raw.startswith("\\\\?\\") and len(raw) >= 240:
            if raw.startswith("\\\\"):
                return Path("\\\\?\\UNC\\" + raw[2:])
            return Path("\\\\?\\" + raw)
    return p


def _iso(val: Any) -> str:
    if isinstance(val, datetime):
        dt = val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return str(val or "")


def write_verified_archive_batch(
    rows: list[dict[str, Any]],
    *,
    archive_dir: str | Path,
    tenant_id: str = DEFAULT_TENANT_UUID,
    batch_id: str | None = None,
) -> dict[str, Any]:
    """Compress rows as deterministic gzipped NDJSON, write atomically, and verify via readback."""
    if not rows:
        raise ValueError("Cannot archive an empty batch")

    ten_uuid = coerce_uuid("tenant", tenant_id)
    bid = batch_id or f"ee-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    lines = [
        json.dumps(
            {k: (_iso(v) if isinstance(v, datetime) else (str(v) if isinstance(v, uuid.UUID) else v)) for k, v in row.items()},
            sort_keys=True,
            separators=(",", ":"),
        )
        for row in rows
    ]
    raw_bytes = ("\n".join(lines) + "\n").encode("utf-8")
    compressed = gzip.compress(raw_bytes, compresslevel=6, mtime=0)
    sha256 = hashlib.sha256(compressed).hexdigest()

    dest_dir = Path(archive_dir) / ten_uuid
    fs_dest_dir = _win_fs_path(dest_dir)
    fs_dest_dir.mkdir(parents=True, exist_ok=True)
    dest_path = dest_dir / f"{bid}.ndjson.gz"
    fs_dest_path = _win_fs_path(dest_path)
    fs_tmp_path = _win_fs_path(dest_dir / f".{bid}.ndjson.gz.tmp")

    with open(fs_tmp_path, "wb") as fh:
        fh.write(compressed)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(fs_tmp_path, fs_dest_path)

    # Read back and verify checksum, decompression integrity, and exact row count.
    readback_compressed = fs_dest_path.read_bytes()
    if hashlib.sha256(readback_compressed).hexdigest() != sha256:
        raise RuntimeError(f"Archive checksum verification failed for {dest_path}")
    decompressed = gzip.decompress(readback_compressed)
    if len(decompressed) != len(raw_bytes):
        raise RuntimeError(f"Archive size verification failed for {dest_path}")
    restored_lines = [line for line in decompressed.decode("utf-8").splitlines() if line]
    if len(restored_lines) != len(rows):
        raise RuntimeError(f"Archive row count mismatch for {dest_path}")

    times = [_iso(r["event_time"]) for r in rows]
    return {
        "batch_id": bid,
        "tenant_id": ten_uuid,
        "window_start": min(times),
        "window_end": max(times),
        "object_path": str(dest_path),
        "sha256": sha256,
        "event_count": len(rows),
        "compressed_bytes": len(compressed),
        "raw_bytes": len(raw_bytes),
        "verified": True,
        "retention_eligible": True,
    }


def verify_and_restore_archive(archive_path: str | Path, expected_sha256: str | None = None) -> list[dict[str, Any]]:
    """Verify checksum and restore archived NDJSON events."""
    path = _win_fs_path(archive_path)
    data = path.read_bytes()
    actual_sha = hashlib.sha256(data).hexdigest()
    if expected_sha256 and actual_sha != expected_sha256:
        raise RuntimeError(f"Checksum mismatch for {path}: expected {expected_sha256}, got {actual_sha}")
    raw = gzip.decompress(data).decode("utf-8")
    return [json.loads(line) for line in raw.splitlines() if line]


def archive_hot_endpoint_events(
    *,
    ch_storage: ClickHouseStorage,
    ops_repo: OperationalRepository,
    archive_dir: str | Path,
    hot_days: int = 7,
    batch_rows: int = 10000,
    tenant_id: str = DEFAULT_TENANT_UUID,
) -> dict[str, Any]:
    """Export expired hot-tier endpoint_events batches, verify checksums, and commit PG manifests."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=hot_days)
    ten_uuid = coerce_uuid("tenant", tenant_id)
    exported_batches = 0
    exported_events = 0
    cursor_time: Any = None
    cursor_id: str | None = None

    while True:
        clauses = ["tenant_id = toUUID(%(tenant_id)s)", "event_time < %(cutoff)s"]
        params: dict[str, Any] = {
            "tenant_id": ten_uuid,
            "cutoff": cutoff,
            "limit": int(batch_rows),
        }
        if cursor_time is not None and cursor_id is not None:
            clauses.append("(event_time > %(ctime)s OR (event_time = %(ctime)s AND event_id > toUUID(%(cid)s)))")
            params["ctime"] = cursor_time
            params["cid"] = cursor_id

        sql = (
            "SELECT tenant_id, endpoint_id, event_id, event_time, ingest_time, "
            "event_type, event_action, severity, user_name, process_name, process_id, "
            "parent_process_id, process_guid, file_path, file_hash_sha256, "
            "toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip, dst_port, "
            "device_id, correlation_id, schema_version, payload_json "
            "FROM endpoint_events WHERE " + " AND ".join(clauses) + " "
            "ORDER BY event_time ASC, event_id ASC LIMIT %(limit)s"
        )
        res = ch_storage._query(sql, params)
        raw_rows = getattr(res, "result_rows", []) or []
        if not raw_rows:
            break

        cols = list(res.column_names)
        rows = [dict(zip(cols, r)) for r in raw_rows]
        manifest = write_verified_archive_batch(rows, archive_dir=archive_dir, tenant_id=ten_uuid)
        ops_repo.record_archive_manifest(**manifest)
        exported_batches += 1
        exported_events += len(rows)

        last = rows[-1]
        cursor_time = last["event_time"]
        cursor_id = str(last["event_id"])
        if len(rows) < batch_rows:
            break

    return {
        "ok": True,
        "tenant_id": ten_uuid,
        "cutoff": _iso(cutoff),
        "batches": exported_batches,
        "events": exported_events,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive-dir", default="data/archives")
    parser.add_argument("--hot-days", type=int, default=7)
    parser.add_argument("--batch-rows", type=int, default=10000)
    parser.add_argument("--tenant-id", default=DEFAULT_TENANT_UUID)
    parser.add_argument("--verify-file", help="Verify and count events in an existing archive file")
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()

    if args.verify_file:
        restored = verify_and_restore_archive(args.verify_file, args.expected_sha256)
        print(json.dumps({"ok": True, "file": args.verify_file, "restored_events": len(restored)}))
        return 0

    pg = PostgresStorage(config.database_dsn, minconn=1, maxconn=2)
    ch = ClickHouseStorage(
        host=config.clickhouse_host,
        port=config.clickhouse_port,
        username=config.clickhouse_user,
        password=config.clickhouse_password,
        database=config.clickhouse_db,
        secure=config.clickhouse_secure,
        ca_cert=config.clickhouse_ca_cert,
        dlq_enabled=False,
    )
    try:
        if not ch.is_connected():
            print(json.dumps({"ok": False, "error": "ClickHouse unavailable"}))
            return 1
        ops = OperationalRepository(pg)
        result = archive_hot_endpoint_events(
            ch_storage=ch,
            ops_repo=ops,
            archive_dir=args.archive_dir,
            hot_days=args.hot_days,
            batch_rows=args.batch_rows,
            tenant_id=args.tenant_id,
        )
        print(json.dumps(result))
        return 0
    finally:
        ch.close()
        pg.close()


if __name__ == "__main__":
    raise SystemExit(main())
