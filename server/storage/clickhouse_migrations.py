"""Idempotent SQL migration runner for ClickHouse endpoint_events schemas."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from server.storage.migration_runner import split_sql_statements

DEFAULT_CH_MIGRATIONS_DIR = Path(__file__).resolve().parent / "clickhouse_migrations"
#: Migrations for the opt-in endpoint_events schema; applied only when INSIEDR_CH_ENDPOINT_EVENTS_ENABLED is set.
ENDPOINT_EVENTS_MIGRATIONS = frozenset({"001_endpoint_events.sql", "002_events_hourly_mv.sql"})
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
#: ``-- insiedr:settings name=value[, name=value]`` in a migration file: query settings for every statement in it
#: (for example ``materialize_ttl_after_modify=0`` so MODIFY TTL never rewrites existing parts on the HDD).
_SETTINGS_RE = re.compile(r"^\s*--\s*insiedr:settings\s+(.+?)\s*$", re.MULTILINE)
_SETTING_ITEM_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]{0,63})\s*=\s*([A-Za-z0-9_.'-]{1,64})$")


def migration_settings(sql_text: str) -> dict[str, str]:
    """Collect ``-- insiedr:settings`` directives (validated names and simple values only)."""
    settings: dict[str, str] = {}
    for line in _SETTINGS_RE.findall(sql_text):
        for item in line.split(","):
            item = item.strip()
            if not item:
                continue
            match = _SETTING_ITEM_RE.fullmatch(item)
            if not match:
                raise ValueError(f"Invalid ClickHouse migration setting: {item!r}")
            settings[match.group(1)] = match.group(2).strip("'")
    return settings


def validate_identifier(name: str) -> str:
    cleaned = (name or "").strip()
    if not _IDENT_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid ClickHouse identifier: {name!r}")
    return cleaned


def _strip_line_comments(sql_text: str) -> str:
    return "\n".join(
        line for line in sql_text.splitlines() if not line.lstrip().startswith("--")
    )


def apply_clickhouse_migrations(
    client: Any,
    database: str = "insiedr_analytics",
    migrations_dir: str | Path = DEFAULT_CH_MIGRATIONS_DIR,
    *,
    dry_run: bool = False,
    skip: frozenset[str] | set[str] | None = None,
) -> list[str]:
    """Apply pending *.sql migrations to ClickHouse in deterministic filename order.

    Files named in ``skip`` are left pending (not recorded), so they apply on a later run without the skip.
    """
    db_name = validate_identifier(database)
    dirp = Path(migrations_dir)
    if not dirp.exists() or not dirp.is_dir():
        return []

    files = sorted(
        p for p in dirp.iterdir() if p.is_file() and p.suffix == ".sql" and p.name not in (skip or ())
    )
    if not files:
        return []

    if dry_run:
        return [p.name for p in files]

    client.command(f"CREATE DATABASE IF NOT EXISTS {db_name}")
    client.command(f"USE {db_name}")
    client.command(
        """
        CREATE TABLE IF NOT EXISTS ch_schema_migrations (
            name String,
            checksum String,
            applied_at DateTime64(3, 'UTC')
        )
        ENGINE = ReplacingMergeTree(applied_at)
        ORDER BY name
        """
    )

    applied_rows = client.query(f"SELECT DISTINCT name FROM {db_name}.ch_schema_migrations")
    applied = {str(row[0]) for row in getattr(applied_rows, "result_rows", []) or []}

    newly_applied: list[str] = []
    for path in files:
        if path.name in applied:
            continue
        raw_sql = path.read_text(encoding="utf-8")
        settings = migration_settings(raw_sql)
        cleaned_sql = _strip_line_comments(raw_sql)
        statements = [stmt.strip() for stmt in split_sql_statements(cleaned_sql) if stmt.strip()]
        for stmt in statements:
            upper = stmt.upper()
            if upper.startswith(("USE ", "CREATE DATABASE ")):
                continue
            if settings:
                client.command(stmt, settings=settings)
            else:
                client.command(stmt)

        checksum = hashlib.sha256(raw_sql.encode("utf-8")).hexdigest()
        now_utc = datetime.now(timezone.utc)
        client.insert(
            table="ch_schema_migrations",
            data=[[path.name, checksum, now_utc]],
            column_names=["name", "checksum", "applied_at"],
        )
        applied.add(path.name)
        newly_applied.append(path.name)

    return newly_applied


def verify_clickhouse_objects(client: Any, database: str = "insiedr_analytics") -> dict[str, bool]:
    """Verify expected endpoint_events, events_hourly, and mv_events_hourly objects exist."""
    db_name = validate_identifier(database)
    res = client.query(
        "SELECT name, engine FROM system.tables WHERE database = %(db)s",
        parameters={"db": db_name},
    )
    rows = {str(r[0]): str(r[1]) for r in getattr(res, "result_rows", []) or []}
    return {
        "endpoint_events": rows.get("endpoint_events") == "MergeTree",
        "events_hourly": rows.get("events_hourly") == "SummingMergeTree",
        "mv_events_hourly": rows.get("mv_events_hourly") == "MaterializedView",
    }
