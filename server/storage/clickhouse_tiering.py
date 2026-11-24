"""Explicit DDL for the installed hot-local, cold-S3 storage policy."""
import re

POLICY = "telemetry_sds"
HOT_DAYS = 7
TABLE_RULES = {
    "collector_events_v2": ("collector_collected_at", 90),
    "raw_payloads": ("received_at", 30),
    "collector_results": ("collector_collected_at", 90),
    "normalized_features": ("feature_timestamp", 90),
    "telemetry_events": ("timestamp", 90),
    "process_events": ("timestamp", 90),
    "network_events": ("timestamp", 90),
    "server_telemetry_v3": ("received_at", None),
}


def ttl_clause(definition):
    match = re.search(r"\bTTL\s+(.+?)(?:\s+SETTINGS\b|\s*$)", definition, re.I | re.S)
    return re.sub(r"\s+", "", match[1]).lower() if match else None


def move_ttl(column):
    return f"toDateTime({column}) + toIntervalDay({HOT_DAYS}) TO VOLUME 'cold'"


def has_safe_ttl(definition):
    return ttl_clause(definition) in (None, ttl_clause(f"TTL {move_ttl('received_at')}"))


def configure_tiering(client):
    """Validate all existing rules before applying the repeatable, explicit DDL."""
    policy = client.query(
        "SELECT volume_name FROM system.storage_policies "
        "WHERE policy_name='telemetry_sds' ORDER BY volume_priority"
    ).result_rows
    if policy != [("default",), ("cold",)]:
        raise RuntimeError("Install the telemetry_sds ClickHouse storage policy before tiering")

    rows = client.query(
        "SELECT name,storage_policy,create_table_query FROM system.tables WHERE database=currentDatabase()"
    ).result_rows
    pending = []
    for table, current, definition in rows:
        if table not in TABLE_RULES:
            continue
        column, retention = TABLE_RULES[table]
        deletion = f"toDateTime({column}) + toIntervalDay({retention})" if retention else None
        target = move_ttl(column) + (f", {deletion} DELETE" if deletion else "")
        existing = ttl_clause(definition)
        original = (None,) if deletion is None else (
            ttl_clause(f"TTL {deletion}"), ttl_clause(f"TTL {deletion} DELETE"),
        )
        if current not in ("default", POLICY) or existing not in (*original, ttl_clause(f"TTL {target}")):
            raise RuntimeError(f"Refusing to replace a custom policy or TTL on {table}")
        pending.append((table, current, existing, target))
    if not pending:
        raise RuntimeError("No supported telemetry tables found")
    for table, current, existing, target in pending:
        if current != POLICY:
            client.command(f"ALTER TABLE {table} MODIFY SETTING storage_policy='{POLICY}'")
        if existing != ttl_clause(f"TTL {target}"):
            client.command(f"ALTER TABLE {table} MODIFY TTL {target}",
                           settings={"materialize_ttl_after_modify": 0})
    return [table for table, _, _, _ in pending]
