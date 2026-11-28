"""Unified retention policy (audit E4): the one place retention periods are defined.

Every consumer reads this block: the PostgreSQL maintenance worker (``server/storage/maintenance.py``), the
ClickHouse TTL statements (``clickhouse_ttl_statements``, mirrored by ClickHouse migration 004 and re-applied with
``scripts/apply_retention_ttls.py`` after a change), the cold-tier DDL (``clickhouse_tiering.TABLE_RULES``) and the
dashboard's storage health page (``GET /api/v1/system/health`` -> ``retention``).

| Data                              | Hot PostgreSQL | Hot ClickHouse | Cold (MinIO, E5)  | Delete             |
|-----------------------------------|----------------|----------------|-------------------|--------------------|
| Raw encrypted payloads            | 14 days        | 30 days        | 90 days           | after 90 days      |
| Collector events / telemetry      | 30 days        | 90 days        | 1 year            | after 1 year       |
|   ``collector_results.payload_json`` | 14 days (then NULL; projected columns stay) |   |                 |                    |
| Risk events, critical alerts      | 180 days (365 for critical) in both          | 3 years, immutable | after 3 years |
| Model V3 daily scores             | 1 year         | n/a            | 3 years (Parquet) | after 3 years      |
| Command audit log                 | 1 year         | n/a            | 3 years, immutable| never automatic    |

The cold tier (E5, MinIO) is **not active**: until it is, data is deleted when its hot period ends, and the cold
and "delete after" columns are the target policy only.

Environment overrides (whole days, minimum 1). ``INSIEDR_PAYLOAD_RETENTION_DAYS`` and
``INSIEDR_FEATURE_RETENTION_DAYS`` keep working as aliases for the raw-payload and feature periods.
"""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from typing import Any

#: Weekly PostgreSQL partitions are dropped only once their whole week has expired, so a row can live up to
#: 7 days past its period. ClickHouse uses monthly partitions with ``ttl_only_drop_parts``: up to about a month.
PG_PARTITION_SLACK_DAYS = 7
CH_PARTITION_SLACK_DAYS = 31


def _days(names: tuple[str, ...], default: int) -> int:
    for name in names:
        raw = os.environ.get(name)
        if raw is None or not raw.strip():
            continue
        try:
            return max(int(raw), 1)
        except ValueError:
            continue
    return default


@dataclass(frozen=True)
class RetentionPolicy:
    # PostgreSQL hot store.
    raw_payloads_pg_days: int = 14
    telemetry_pg_days: int = 30
    payload_json_pg_days: int = 14
    features_pg_days: int = 30
    risk_events_days: int = 180
    critical_risk_days: int = 365
    model_scores_days: int = 365
    command_audit_days: int = 365
    # ClickHouse hot store.
    raw_payloads_ch_days: int = 30
    telemetry_ch_days: int = 90
    features_ch_days: int = 90
    # Cold tier targets (E5, not active).
    cold_tier_active: bool = False
    raw_payloads_cold_days: int = 90
    telemetry_cold_days: int = 365
    alerts_cold_days: int = 3 * 365
    model_scores_cold_days: int = 3 * 365
    command_audit_cold_days: int = 3 * 365
    #: BRIN on event_time is added to collector_results partitions whose week ended this long ago.
    brin_after_days: int = 7
    sources: dict = field(default_factory=dict, compare=False)

    @classmethod
    def from_env(cls) -> 'RetentionPolicy':
        values = dict(
            raw_payloads_pg_days=_days(('INSIEDR_RETENTION_RAW_PAYLOADS_PG_DAYS', 'INSIEDR_PAYLOAD_RETENTION_DAYS'), 14),
            telemetry_pg_days=_days(('INSIEDR_RETENTION_TELEMETRY_PG_DAYS',), 30),
            payload_json_pg_days=_days(('INSIEDR_RETENTION_PAYLOAD_JSON_PG_DAYS',), 14),
            features_pg_days=_days(('INSIEDR_RETENTION_FEATURES_PG_DAYS', 'INSIEDR_FEATURE_RETENTION_DAYS'), 30),
            risk_events_days=_days(('INSIEDR_RETENTION_RISK_EVENTS_DAYS',), 180),
            critical_risk_days=_days(('INSIEDR_RETENTION_CRITICAL_RISK_DAYS',), 365),
            model_scores_days=_days(('INSIEDR_RETENTION_MODEL_SCORES_DAYS',), 365),
            raw_payloads_ch_days=_days(('INSIEDR_RETENTION_RAW_PAYLOADS_CH_DAYS',), 30),
            telemetry_ch_days=_days(('INSIEDR_RETENTION_TELEMETRY_CH_DAYS',), 90),
            features_ch_days=_days(('INSIEDR_RETENTION_FEATURES_CH_DAYS',), 90),
        )
        # payload_json never outlives its row, and critical alerts never expire before ordinary ones.
        values['payload_json_pg_days'] = min(values['payload_json_pg_days'], values['telemetry_pg_days'])
        values['critical_risk_days'] = max(values['critical_risk_days'], values['risk_events_days'])
        defaults = cls()
        sources = {k: ('default' if v == getattr(defaults, k) else 'env') for k, v in values.items()}
        return cls(**values, sources=sources)

    # ------------------------------------------------------------------ PostgreSQL
    def pg_partitioned(self) -> dict[str, tuple[str, int]]:
        """Partitioned parent -> (partition key column, days). Retention drops whole partitions only."""
        return {
            'raw_payloads': ('received_at', self.raw_payloads_pg_days),
            'collector_results': ('collector_collected_at', self.telemetry_pg_days),
        }

    def pg_row_tables(self) -> list[tuple[str, str, int, str | None]]:
        """Unpartitioned tables trimmed with bounded DELETE batches: (table, column, days, extra predicate).

        The command audit log is deliberately absent: it is never deleted automatically.
        """
        return [
            ('risk_events', 'created_at', self.risk_events_days, "COALESCE(lower(risk_level), '') <> 'critical'"),
            ('risk_events', 'created_at', self.critical_risk_days, None),
            ('anomalies', 'created_at', self.risk_events_days, "COALESCE(lower(severity), '') <> 'critical'"),
            ('anomalies', 'created_at', self.critical_risk_days, None),
            ('model_outputs', 'created_at', self.risk_events_days, None),
            ('normalized_features', 'created_at', self.features_pg_days, None),
            ('endpoint_daily_model_scores', 'review_date', self.model_scores_days, None),
        ]

    # ------------------------------------------------------------------ ClickHouse
    def clickhouse_ttls(self) -> dict[str, str]:
        """ClickHouse table -> TTL expression (without the ``TTL`` keyword)."""
        def plain(column: str, days: int) -> str:
            return f'toDateTime({column}) + toIntervalDay({days})'

        def tiered(level: str) -> str:
            # Two DELETE rules: everything after the critical period, ordinary rows after the normal period.
            return (f"toDateTime(created_at) + toIntervalDay({self.critical_risk_days}), "
                    f"toDateTime(created_at) + toIntervalDay({self.risk_events_days}) "
                    f"WHERE {level} != 'critical'")

        return {
            'raw_payloads': plain('received_at', self.raw_payloads_ch_days),
            'collector_results': plain('collector_collected_at', self.telemetry_ch_days),
            'collector_events_v2': plain('collector_collected_at', self.telemetry_ch_days),
            'telemetry_events': plain('timestamp', self.telemetry_ch_days),
            'process_events': plain('timestamp', self.telemetry_ch_days),
            'network_events': plain('timestamp', self.telemetry_ch_days),
            'normalized_features': plain('feature_timestamp', self.features_ch_days),
            'telemetry_events_hourly': f'hour + toIntervalDay({self.telemetry_ch_days})',
            'model_outputs': plain('created_at', self.risk_events_days),
            'risk_events': tiered('risk_level'),
            'anomalies': tiered('severity'),
        }

    #: Tables whose expired monthly partitions are dropped whole (no TTL rewrite merges on the HDD). risk_events and
    #: anomalies keep row-level TTL because of their per-level WHERE rule; they are small.
    CH_DROP_PARTS_TABLES = ('raw_payloads', 'collector_results', 'collector_events_v2', 'telemetry_events',
                            'process_events', 'network_events', 'normalized_features', 'model_outputs',
                            'telemetry_events_hourly')

    def tiering_rules(self) -> dict[str, tuple[str, int | None]]:
        """Rules for ``clickhouse_tiering`` (table -> (time column, delete days))."""
        return {
            'collector_events_v2': ('collector_collected_at', self.telemetry_ch_days),
            'raw_payloads': ('received_at', self.raw_payloads_ch_days),
            'collector_results': ('collector_collected_at', self.telemetry_ch_days),
            'normalized_features': ('feature_timestamp', self.features_ch_days),
            'telemetry_events': ('timestamp', self.telemetry_ch_days),
            'process_events': ('timestamp', self.telemetry_ch_days),
            'network_events': ('timestamp', self.telemetry_ch_days),
            'server_telemetry_v3': ('received_at', None),
        }

    # ------------------------------------------------------------------ dashboard
    def describe(self) -> dict[str, Any]:
        """Rows for the storage health page, in the order of the audit's E4 table."""
        cold = None if self.cold_tier_active else 'not active (E5)'
        return {
            'cold_tier': {'active': self.cold_tier_active,
                          'note': 'MinIO cold tier (E5) is not deployed: data is deleted when its hot period ends.'},
            'partition_slack_days': {'postgres': PG_PARTITION_SLACK_DAYS, 'clickhouse': CH_PARTITION_SLACK_DAYS},
            'rows': [
                {'key': 'raw_payloads', 'data': 'Raw encrypted payloads',
                 'postgres_days': self.raw_payloads_pg_days, 'clickhouse_days': self.raw_payloads_ch_days,
                 'cold_days': self.raw_payloads_cold_days, 'cold_status': cold,
                 'delete': f'after {self.raw_payloads_cold_days} days (target)'},
                {'key': 'telemetry', 'data': 'Collector events / telemetry',
                 'postgres_days': self.telemetry_pg_days, 'clickhouse_days': self.telemetry_ch_days,
                 'cold_days': self.telemetry_cold_days, 'cold_status': cold,
                 'delete': f'after {self.telemetry_cold_days} days (target)',
                 'note': f'payload_json kept {self.payload_json_pg_days} days in PostgreSQL'},
                {'key': 'risk_events', 'data': 'Risk events, critical alerts',
                 'postgres_days': self.risk_events_days, 'clickhouse_days': self.risk_events_days,
                 'critical_days': self.critical_risk_days,
                 'cold_days': self.alerts_cold_days, 'cold_status': cold,
                 'delete': f'after {self.alerts_cold_days} days (target)'},
                {'key': 'model_scores', 'data': 'Model V3 daily scores',
                 'postgres_days': self.model_scores_days, 'clickhouse_days': None,
                 'cold_days': self.model_scores_cold_days, 'cold_status': cold,
                 'delete': f'after {self.model_scores_cold_days} days (target)'},
                {'key': 'command_audit', 'data': 'Command audit log',
                 'postgres_days': self.command_audit_days, 'clickhouse_days': None,
                 'cold_days': self.command_audit_cold_days, 'cold_status': cold,
                 'delete': 'never automatic'},
            ],
            'settings': {k: v for k, v in asdict(self).items() if k != 'sources'},
            'sources': dict(self.sources),
        }


def clickhouse_ttl_statements(policy: RetentionPolicy | None = None) -> list[str]:
    """ALTER statements that bring every ClickHouse table to the policy (metadata-only with the runner's
    ``materialize_ttl_after_modify = 0``; existing parts pick the TTL up at their next merge)."""
    policy = policy or RetentionPolicy()
    statements = [f'ALTER TABLE {table} MODIFY TTL {expr}' for table, expr in policy.clickhouse_ttls().items()]
    statements += [f'ALTER TABLE {table} MODIFY SETTING ttl_only_drop_parts = 1'
                   for table in RetentionPolicy.CH_DROP_PARTS_TABLES]
    return statements


def current_policy() -> RetentionPolicy:
    return RetentionPolicy.from_env()
