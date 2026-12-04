"""
server/storage/clickhouse_storage.py
------------------------------------
ClickHouse High-Performance Columnar Storage Engine for InsiEDR Telemetry.

Architecture & Design:
======================
ClickHouse acts as the high-throughput OLAP layer for:
  - Raw agent payloads, envelopes, and tamper telemetry.
  - Granular collector execution results and source-quality labels.
  - Normalized numerical and categorical feature vectors.
  - Model outputs, detector inferences, and reason summaries.
  - Correlated risk events, anomaly alerts, and behavioral scores.

Security & Hardening:
---------------------
  - TLS / HTTPS secure connection support with certificate verification.
  - Query memory limits (`max_memory_usage=2GB`) and execution timeouts (`30s`)
    to prevent denial-of-service from runaway analytical queries.
  - Query parameter binding strictly enforced (zero string concatenation).
  - Dead-Letter Queue (DLQ) disk spooling via `ClickHouseBatcher`.
"""
from __future__ import annotations

import json
import logging
import os
import hashlib
import threading
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from server.config import config
from server.storage.clickhouse_batcher import ClickHouseBatcher

logger = logging.getLogger("insiedr.storage.clickhouse")

SCHEMA_FILE = Path(__file__).resolve().parent / "clickhouse_schema.sql"


def _format_dt(val: Any) -> Optional[datetime]:
    """Parse string or timestamp to UTC datetime for ClickHouse DateTime64."""
    if val is None:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if isinstance(val, (int, float)):
        return datetime.fromtimestamp(val, tz=timezone.utc)
    if isinstance(val, str):
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None
    return None


def _json_str(val: Any) -> str:
    """Serialize value to compact JSON string."""
    if val is None:
        return "{}"
    if isinstance(val, str):
        return val
    try:
        return json.dumps(val, default=str, separators=(",", ":"))
    except Exception:
        return "{}"


#: DateTime columns of rows that arrive through the outbox as JSON (strings), per target table.
_OUTBOX_DATETIME_COLUMNS = {
    'risk_events': ('created_at',),
    'model_outputs': ('created_at',),
    'anomalies': ('created_at', 'acknowledged_at'),
}


def _replicated_row(table: str, value: Dict[str, Any]) -> Dict[str, Any]:
    """Turn a JSON outbox row back into insertable values (ISO strings -> datetimes, JSON objects -> strings)."""
    columns = _OUTBOX_DATETIME_COLUMNS.get(table)
    if not columns:
        return value
    row = dict(value)
    for column in columns:
        if column in row and row[column] is not None:
            parsed = _format_dt(row[column])
            if parsed is None:
                raise ValueError(f'Outbox {table}.{column} is not a timestamp')
            row[column] = parsed
    for column in ('correlated_signals_json', 'feature_contributions_json', 'detectors_json', 'top_features_json'):
        if column in row and not isinstance(row[column], str):
            row[column] = _json_str(row[column])
    return row


class ClickHouseStorage:
    """
    Dedicated ClickHouse storage engine for high-volume logs,
    telemetry, features, and model detection events.
    """

    collector_schema_version: int = 1

    def __init__(
        self,
        host: str | None = None,
        port: int | None = None,
        username: str | None = None,
        password: str | None = None,
        database: str = "insiedr_analytics",
        batch_size: int = 500,
        flush_interval: float = 1.0,
        batch_bytes: int | None = None,
        max_buffer_bytes: int | None = None,
        max_buffer_rows: int | None = None,
        secure: bool = False,
        verify: bool = True,
        ca_cert: str | None = None,
        query_timeout: int = 30,
        max_memory_usage: int = 2000000000,
        dlq_enabled: bool = True,
        dlq_dir: str | Path = "data/dlq",
        client: Any = None,
        collector_schema_version: int | None = None,
    ) -> None:
        self.host = host or os.environ.get("CLICKHOUSE_HOST", "localhost")
        self.port = port or int(os.environ.get("CLICKHOUSE_PORT", "8123"))
        self.username = username or os.environ.get("CLICKHOUSE_USER", "default")
        self.password = password or os.environ.get("CLICKHOUSE_PASSWORD", "")
        self.database = database or os.environ.get("CLICKHOUSE_DB", "insiedr_analytics")
        self.secure = secure or (os.environ.get("CLICKHOUSE_SECURE", "false").lower() in ("1", "true", "yes"))
        self.verify = verify
        self.ca_cert = ca_cert or os.environ.get("CLICKHOUSE_CA_CERT")
        self.query_timeout = query_timeout
        self.max_memory_usage = max_memory_usage
        self.collector_schema_version = (int(os.environ.get('INSIEDR_CH_COLLECTOR_SCHEMA_VERSION', '1'))
                                         if collector_schema_version is None else collector_schema_version)
        if self.collector_schema_version not in (1, 2):
            raise ValueError('ClickHouse collector schema version must be 1 or 2')

        self._client = client
        self._is_connected = False
        self._client_lock = threading.RLock()
        self._last_ping_time = 0.0
        self._last_ping_status = False

        if client is not None:
            self._is_connected = True
        else:
            self._init_connection()

        # Initialize asynchronous micro-batcher with Dead-Letter Queue (DLQ)
        batcher_batch_bytes = batch_bytes
        if batcher_batch_bytes is None:
            env_batch_bytes = os.environ.get("INSIEDR_CH_BATCH_MAX_BYTES")
            if env_batch_bytes:
                try:
                    batcher_batch_bytes = int(env_batch_bytes)
                except ValueError:
                    batcher_batch_bytes = None

        batcher_max_buffer_bytes = max_buffer_bytes
        if batcher_max_buffer_bytes is None:
            env_buf_bytes = os.environ.get("INSIEDR_CH_BATCH_MAX_BUFFER_BYTES")
            if env_buf_bytes:
                try:
                    batcher_max_buffer_bytes = int(env_buf_bytes)
                except ValueError:
                    batcher_max_buffer_bytes = None

        batcher_max_buffer_rows = max_buffer_rows
        if batcher_max_buffer_rows is None:
            env_buf_rows = os.environ.get("INSIEDR_CH_BATCH_MAX_BUFFER_ROWS")
            if env_buf_rows:
                try:
                    batcher_max_buffer_rows = int(env_buf_rows)
                except ValueError:
                    batcher_max_buffer_rows = None

        self.batcher = ClickHouseBatcher(
            insert_fn=self._raw_batch_insert,
            batch_size=batch_size,
            batch_bytes=batcher_batch_bytes,
            flush_interval=flush_interval,
            max_buffer_bytes=batcher_max_buffer_bytes,
            max_buffer_rows=batcher_max_buffer_rows,
            dlq_enabled=dlq_enabled,
            dlq_dir=dlq_dir,
        )
        if self._is_connected:
            self.batcher.start()

    def _init_connection(self) -> None:
        try:
            import clickhouse_connect
            kwargs: Dict[str, Any] = {
                "host": self.host,
                "port": self.port,
                "username": self.username,
                "password": self.password,
                "database": self.database,
                "connect_timeout": 3,
                "send_receive_timeout": self.query_timeout,
            }
            if self.secure:
                kwargs["secure"] = True
                kwargs["verify"] = self.verify
                if self.ca_cert:
                    kwargs["ca_cert"] = self.ca_cert

            try:
                self._client = clickhouse_connect.get_client(**kwargs)
            except Exception as conn_err:
                err_str = str(conn_err).lower()
                if "does not exist" in err_str or "unknown database" in err_str or "database" in err_str:
                    logger.info("ClickHouse database '%s' not found. Connecting via 'default' to bootstrap...", self.database)
                    boot_kwargs = dict(kwargs)
                    boot_kwargs["database"] = "default"
                    boot_client = clickhouse_connect.get_client(**boot_kwargs)
                    boot_client.command(f"CREATE DATABASE IF NOT EXISTS {self.database}")
                    boot_client.close()
                    self._client = clickhouse_connect.get_client(**kwargs)
                else:
                    raise conn_err

            self._client.command("SELECT 1")
            self._is_connected = True
            logger.info("Connected to ClickHouse database '%s' at %s:%s (secure=%s)",
                        self.database, self.host, self.port, self.secure)
        except Exception as exc:
            self._is_connected = False
            self._client = None
            logger.warning("ClickHouse connection failed (%s). Operating in disabled/fallback mode.", exc)

    def is_connected(self) -> bool:
        return self._is_connected and self._client is not None

    def ping(self) -> bool:
        """Check ClickHouse connectivity with an active SELECT 1 command, reconnecting if disconnected.
        Throttles redundant probe queries within 3.0s and uses bounded lock acquisition to prevent
        health check timeouts when analytics queries or micro-batches are running.
        """
        now = time.monotonic()
        if self._is_connected and (now - getattr(self, "_last_ping_time", 0.0) < 3.0):
            return getattr(self, "_last_ping_status", True)

        if not (self._is_connected and self._client is not None):
            self._init_connection()
        if not (self._is_connected and self._client is not None):
            self._last_ping_time = now
            self._last_ping_status = False
            return False

        # Attempt to acquire lock with 1.0s timeout: if another thread is currently querying ClickHouse,
        # it proves ClickHouse is active and connected without blocking the health probe.
        acquired = self._client_lock.acquire(timeout=1.0)
        if not acquired:
            return self._is_connected

        try:
            self._client.command("SELECT 1")
            self._is_connected = True
            self._last_ping_time = now
            self._last_ping_status = True
            return True
        except Exception as exc:
            logger.warning("ClickHouse ping probe failed: %s", exc)
            self._is_connected = False
            self._last_ping_time = now
            self._last_ping_status = False
            return False
        finally:
            self._client_lock.release()

    def _query(
        self,
        query: str,
        parameters: Optional[Dict[str, Any]] = None,
        settings: Optional[Dict[str, Any]] = None,
        *,
        query_id: str | None = None,
    ) -> Any:
        """Execute a parameterized query with server-side memory & execution time quotas."""
        effective_settings = {
            "max_execution_time": self.query_timeout,
            "timeout_before_checking_execution_speed": 0,
            "max_memory_usage": self.max_memory_usage,
            "max_bytes_before_external_group_by": 0,
            "max_bytes_before_external_sort": 0,
        }
        if settings:
            effective_settings.update(settings)
        if query_id:
            effective_settings["query_id"] = query_id
        if self.collector_schema_version == 2:
            # Route older count/export APIs through the same deduplicated source.
            # This only rewrites a fixed internal table token, never parameters.
            query = re.sub(r'\bFROM collector_results\b', 'FROM collector_events_v2 FINAL', query)
        try:
            # Do not let reads queue indefinitely behind inserts on this client.
            if not self._client_lock.acquire(timeout=0.25):
                from server.api.errors import AnalyticsUnavailableError
                raise AnalyticsUnavailableError('Analytics connection is busy')
            try:
                res = self._client.query(query, parameters=parameters, settings=effective_settings)
            finally:
                self._client_lock.release()
            self._last_ping_time = time.monotonic()
            self._last_ping_status = True
            return res
        except Exception as exc:
            logger.error("ClickHouse query error: %s\nQuery: %s", exc, query[:500])
            err_msg = str(exc).lower()
            if "connection" in err_msg or "refused" in err_msg or "closed" in err_msg or "broken pipe" in err_msg:
                self._is_connected = False
                self._last_ping_status = False
            if "s3_error" in err_msg or "aws_error" in err_msg:
                from server.storage.archive_objects import ArchiveUnavailable
                raise ArchiveUnavailable("ClickHouse SDS tier unavailable") from exc
            raise

    def kill_query(self, query_id: str) -> None:
        """Propagate request cancellation to an in-flight ClickHouse query."""
        if not query_id or not self.is_connected():
            return
        try:
            self._client.command(
                "KILL QUERY WHERE query_id = %(qid)s ASYNC",
                parameters={"qid": str(query_id)},
            )
        except Exception as exc:
            logger.debug("ClickHouse KILL QUERY notice for %s: %s", query_id, exc)

    def ensure_schema(self) -> None:
        """Create ClickHouse database and telemetry tables if not already present."""
        if not self.is_connected():
            self._init_connection()
            if not self.is_connected():
                return
        try:
            self._client.command(f"CREATE DATABASE IF NOT EXISTS {self.database}")
            if SCHEMA_FILE.is_file():
                sql_content = SCHEMA_FILE.read_text(encoding="utf-8")
                # The schema file uses SQL line comments and semicolon-delimited
                # statements. Remove comments before dispatching each command.
                schema_sql = "\n".join(
                    line for line in sql_content.splitlines()
                    if not line.lstrip().startswith("--")
                )
                statements = [stmt.strip() for stmt in schema_sql.split(";") if stmt.strip()]
                self._client.command(f"USE {self.database}")
                for stmt in statements:
                    if stmt.upper().startswith(("USE ", "CREATE DATABASE ")):
                        continue
                    self._client.command(stmt)
                # Existing tables retain old columns after CREATE IF NOT EXISTS.
                # Blank defaults distinguish historical rows with no agent attestation.
                for table in ('collector_results', 'collector_events_v2'):
                    self._client.command(
                        f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS agent_quality_json String DEFAULT ''")
                    self._client.command(
                        f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS feature_quality_json String DEFAULT ''")
                    self._client.command(
                        f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS ingest_seq UInt64 DEFAULT 0")
                    self._client.command(
                        f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS tenant_id LowCardinality(String) DEFAULT '6b92290b-4bb1-5b8d-835b-606fb4e55a40'")
                for col_ddl in (
                    "ingest_time DateTime64(3, 'UTC') DEFAULT now64(3)",
                    "ingest_seq UInt64 DEFAULT 0",
                    "event_action LowCardinality(String) DEFAULT ''",
                    "severity UInt8 DEFAULT 10",
                    "process_name String DEFAULT ''",
                    "file_path String DEFAULT ''",
                    "dest_ip String DEFAULT ''",
                    "file_hash String DEFAULT ''",
                    "process_guid String DEFAULT ''",
                    "usb_device_id String DEFAULT ''",
                    "correlation_id String DEFAULT ''",
                ):
                    self._client.command(f"ALTER TABLE telemetry_events ADD COLUMN IF NOT EXISTS {col_ddl}")
                for tbl in ('process_events', 'network_events'):
                    self._client.command(f"ALTER TABLE {tbl} ADD COLUMN IF NOT EXISTS ingest_seq UInt64 DEFAULT 0")
                # CREATE IF NOT EXISTS does not update settings on existing tables.
                # Bounded block dedup complements, but does not replace, read dedup.
                for table in ('raw_payloads', 'collector_results', 'collector_events_v2', 'normalized_features',
                              'risk_events', 'model_outputs', 'anomalies',
                              'telemetry_events', 'process_events', 'network_events'):
                    self._client.command(
                        f'ALTER TABLE {table} MODIFY SETTING non_replicated_deduplication_window = 10000')
                # Numbered migrations (003+: telemetry_events projection, codecs and hourly rollup, audit L2/E3)
                # always run; the endpoint_events ones stay opt-in.
                from server.storage.clickhouse_migrations import (
                    ENDPOINT_EVENTS_MIGRATIONS,
                    apply_clickhouse_migrations,
                )
                ee_enabled = os.environ.get("INSIEDR_CH_ENDPOINT_EVENTS_ENABLED", "false").lower() in ("1", "true", "yes")
                applied = apply_clickhouse_migrations(
                    self._client, database=self.database,
                    skip=None if ee_enabled else ENDPOINT_EVENTS_MIGRATIONS,
                )
                if applied:
                    logger.info("Applied ClickHouse migrations: %s", ", ".join(applied))
                logger.info("ClickHouse schema verified and up to date in '%s'.", self.database)

                # Automatic backfill of historical collector_results into telemetry_events
                enable_backfill = os.environ.get("INSIEDR_ENABLE_STARTUP_BACKFILL", "false").lower() in ("1", "true", "yes")
                if enable_backfill:
                    try:
                        tel_count_res = self._client.query("SELECT count() FROM telemetry_events")
                        tel_count = tel_count_res.result_rows[0][0] if tel_count_res and tel_count_res.result_rows else 0
                        cr_count_res = self._client.query("SELECT count() FROM collector_results")
                        cr_count = cr_count_res.result_rows[0][0] if cr_count_res and cr_count_res.result_rows else 0

                        if cr_count > 0 and tel_count < min(cr_count, 100):
                            logger.info("Backfilling %d historical collector records into telemetry_events...", cr_count)
                            backfill_sql = (
                                "INSERT INTO telemetry_events ("
                                "event_id, payload_id, agent_id, collector_name, timestamp, hostname, username, status, summary_preview, raw_payload_json, tenant_id"
                                ") "
                                "SELECT "
                                "id AS event_id, "
                                "payload_id, "
                                "agent_id, "
                                "collector AS collector_name, "
                                "collector_collected_at AS timestamp, "
                                "hostname, "
                                "'' AS username, "
                                "status, "
                                "substring(payload_json, 1, 150) AS summary_preview, "
                                "payload_json AS raw_payload_json, "
                                "'default' AS tenant_id "
                                "FROM collector_results"
                            )
                            self._client.command(backfill_sql)
                            logger.info("Successfully backfilled historical telemetry_events.")
                    except Exception as bf_exc:
                        logger.warning("Historical telemetry_events backfill skipped or failed: %s", bf_exc)
        except Exception as exc:
            logger.error("Failed ensuring ClickHouse schema: %s", exc)

    def _raw_batch_insert(self, table: str, rows: List[Dict[str, Any]]) -> None:
        """Low-level batch insert execution via clickhouse-connect."""
        if not rows:
            return
        if not self.is_connected():
            raise RuntimeError('ClickHouse is unavailable; batch has not been persisted')

        column_names = list(rows[0].keys())
        data_matrix = []
        for row in rows:
            data_matrix.append([row.get(col) for col in column_names])

        # Stable content gives identical blocks the same retry token. This only
        # deduplicates while the server retains its block log; readers must still
        # tolerate at-least-once delivery after longer outages or regrouping.
        token = hashlib.sha256(_json_str([table, rows]).encode()).hexdigest()
        with self._client_lock:
            self._client.insert(
                table=table, data=data_matrix, column_names=column_names,
                settings={'async_insert': 0, 'insert_deduplicate': 1,
                          'insert_deduplication_token': token},
            )

    def replicate_outbox_batch(self, records, *, before_insert=lambda: None,
                               max_bytes=8 * 1024 * 1024):
        """Insert an isolated, bounded batch synchronously, without buffer/DLQ admission."""
        storage = self
        max_rows = self.batcher.batch_size
        buffers, sizes = {}, {}

        class Sink:
            def flush(self, table):
                rows = buffers.get(table, [])
                if rows:
                    before_insert()
                    storage._raw_batch_insert(table, rows)
                    buffers[table], sizes[table] = [], 0

            def add(self, table, row):
                size = ClickHouseBatcher._estimate_row_bytes(row)
                if size > max_bytes:
                    raise ValueError('One ClickHouse row exceeds replication byte limit')
                # Bound the aggregate serialized buffers, not just each table.
                if sum(sizes.values()) + size > max_bytes:
                    for name in list(buffers):
                        self.flush(name)
                buffers.setdefault(table, []).append(row)
                sizes[table] = sizes.get(table, 0) + size
                if len(buffers[table]) >= max_rows:
                    self.flush(table)

            def add_many(self, table, rows):
                for row in rows:
                    self.add(table, row)

        sink = Sink()
        allowed = {
            'collector_results', 'collector_events_v2', 'normalized_features',
            'risk_events', 'model_outputs', 'anomalies',
            'telemetry_events', 'process_events', 'network_events', 'endpoint_events',
        }
        for record in records:
            before_insert()
            value = record['record_json']
            if not isinstance(value, dict):
                raise ValueError('Outbox record must be an object')
            if record['target_table'] == 'raw_payloads':
                payload = value.get('payload') or {}
                envelope = value.get('envelope') or {}
                if payload.get('_plaintext_stripped'):
                    # The outbox producer retained collector identity/status, not
                    # plaintext bodies. Replicate those observations instead of
                    # acknowledging an outbox row without inserting any events.
                    import copy
                    payload = copy.deepcopy(payload)
                    for collector in payload.get('collectors', []):
                        collector['payload'] = {}
                        collector.pop('features', None)
                        if isinstance(collector.get('error'),dict):
                            collector['error'] = {'type':collector['error'].get('type'),
                                                  'message':'[redacted]'}
                    envelope = {k:v for k,v in envelope.items() if k in
                                ('protocol_version','scheme','payload_id','key_id','created_at')}
                if not payload.get('payload_id'):
                    raise ValueError('Outbox payload has no stable identity')
                ingest_seq = int(record.get('ingest_seq') or value.get('_ingest_seq') or 0)
                tenant_id = record.get('tenant_id') or value.get('_tenant_id')
                self.store_raw_payload(envelope, payload,
                                       _sink=sink, received_at=record['created_at'],
                                       ingest_seq=ingest_seq, tenant_id=tenant_id)
            elif record['target_table'] in allowed:
                sink.add(record['target_table'], _replicated_row(record['target_table'], value))
            else:
                raise ValueError('Unsupported outbox target')
        for table in list(buffers):
            sink.flush(table)

    def close(self) -> None:
        """Cleanly flush batches and close client."""
        if hasattr(self, "batcher"):
            self.batcher.stop()
        if self._client:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None
            self._is_connected = False

    def flush_all(self, raise_on_error: bool = False) -> None:
        """Synchronously flush all pending batches through the batcher."""
        if hasattr(self, "batcher") and self.batcher is not None:
            self.batcher.flush_all(raise_on_error=raise_on_error)

    def get_telemetry_page(self, **filters) -> Dict[str, Any]:
        from server.storage.clickhouse_telemetry_queries import telemetry_page
        if not self.is_connected():
            raise RuntimeError('ClickHouse is unavailable')
        return telemetry_page(self, **filters)

    def get_telemetry_explorer(self, **filters) -> Dict[str, Any]:
        from server.storage.clickhouse_telemetry_queries import telemetry_explorer
        if not self.is_connected():
            raise RuntimeError('ClickHouse is unavailable')
        return telemetry_explorer(self, **filters)

    def get_telemetry_event_detail(self, event_id: str) -> Optional[Dict[str, Any]]:
        from server.storage.clickhouse_telemetry_queries import telemetry_event_detail
        if not self.is_connected():
            raise RuntimeError('ClickHouse is unavailable')
        return telemetry_event_detail(self, event_id)

    def get_telemetry_histogram(self, **filters) -> Dict[str, Any]:
        from server.storage.clickhouse_telemetry_queries import telemetry_histogram
        if not self.is_connected():
            raise RuntimeError('ClickHouse is unavailable')
        return telemetry_histogram(self, **filters)

    # --------------------------------------------------------------------------
    # Ingest & Storage APIs (Queued via Batcher)
    # --------------------------------------------------------------------------

    def store_raw_payload(self, envelope: Dict[str, Any], decrypted_payload: Dict[str, Any],
                          *, _sink=None, received_at=None, ingest_seq: int = 0,
                          tenant_id: str | None = None) -> None:
        """Queue raw payload, collector results, and normalized features for ClickHouse batching."""
        payload_id = decrypted_payload.get("payload_id")
        agent_id = decrypted_payload.get("agent_id")
        if not payload_id or not self.is_connected():
            raise RuntimeError('ClickHouse unavailable or payload identity missing')

        from server.security.tenant_scope import normalize_tenant_id
        from server.services.event_normalization import extract_soc_fields

        effective_tenant = normalize_tenant_id(
            tenant_id
            or decrypted_payload.get("tenant_id")
            or config.agent_tenants.get(str(agent_id or ""), config.default_tenant_id)
        )
        effective_seq = int(ingest_seq or decrypted_payload.get("ingest_seq") or 0)

        sink = _sink if _sink is not None else self.batcher
        now_dt = _format_dt(received_at) or datetime.now(timezone.utc)
        collected_dt = _format_dt(decrypted_payload.get("collected_at")) or now_dt
        envelope_created_dt = _format_dt(envelope.get("created_at")) or now_dt

        ee_mode = os.environ.get("INSIEDR_CH_ENDPOINT_EVENTS_MODE", "off").strip().lower()
        if ee_mode in ("only", "dual"):
            from server.storage.endpoint_events import ENDPOINT_EVENTS_TABLE, normalize_collector_events
            ee_payload = dict(decrypted_payload)
            ee_payload.setdefault("tenant_id", effective_tenant)
            ee_rows = normalize_collector_events(
                envelope,
                ee_payload,
                received_at=now_dt,
                store_plaintext=config.store_plaintext_payloads,
            )
            if ee_rows:
                sink.add_many(ENDPOINT_EVENTS_TABLE, ee_rows)
            if ee_mode == "only":
                return

        # 1. Raw Payloads Row
        raw_row = {
            "payload_id": str(payload_id),
            "agent_id": str(agent_id or ""),
            "received_at": now_dt,
            "envelope_created_at": envelope_created_dt,
            "payload_collected_at": collected_dt,
            "hostname": str(decrypted_payload.get("hostname") or ""),
            "username": str(decrypted_payload.get("username") or ""),
            "crypto_scheme": str(envelope.get("scheme") or ""),
            "key_id": str(envelope.get("key_id") or ""),
            "nonce_hash": str(envelope.get("nonce_hash") or ""),
            "ciphertext_hash": str(envelope.get("ciphertext_hash") or ""),
            "decrypted_payload_hash": str(envelope.get("decrypted_payload_hash") or ""),
            "encrypted_envelope_json": _json_str(envelope),
            "validation_status": "accepted",
            "duplicate_attempt_count": 0,
        }
        sink.add("raw_payloads", raw_row)

        # 2. Collector Results & Normalized Features
        collector_rows = []
        feature_rows = []
        risk_rows = []
        telemetry_event_rows = []
        process_event_rows = []
        network_event_rows = []

        from server.storage.clickhouse_telemetry_queries import extract_summary_preview
        from server.storage.telemetry_projection import project_collector_row

        collector_seen_counts: Dict[str, int] = {}
        risk_seen_counts: Dict[str, int] = {}
        feat_seen_counts: Dict[tuple[str, str], int] = {}

        for idx, cr in enumerate(decrypted_payload.get("collectors", [])):
            if not isinstance(cr, dict):
                continue
            collector_name = str(cr.get("collector") or "")
            col_count = collector_seen_counts.get(collector_name, 0)
            collector_seen_counts[collector_name] = col_count + 1
            col_suffix = f"{payload_id}:col:{collector_name}:{col_count}" if col_count > 0 else f"{payload_id}:col:{collector_name}"

            col_collected_dt = _format_dt(cr.get("collected_at")) or collected_dt
            status = str(cr.get("status") or "unknown")
            error = cr.get("error") if isinstance(cr.get("error"), dict) else {}
            source_quality = self._derive_source_quality(cr)
            hostname_val = str(cr.get("hostname") or decrypted_payload.get("hostname") or "")
            username_val = str(decrypted_payload.get("username") or "")
            payload_data = cr.get("payload") or {}

            existing_id = cr.get("id")
            if existing_id:
                try:
                    col_id = str(uuid.UUID(str(existing_id)))
                except (ValueError, AttributeError):
                    col_id = str(uuid.uuid5(uuid.NAMESPACE_OID, col_suffix))
            else:
                col_id = str(uuid.uuid5(uuid.NAMESPACE_OID, col_suffix))
            preview = extract_summary_preview(collector_name, payload_data)
            soc_fields = extract_soc_fields(collector_name, status, payload_data, payload_id=str(payload_id))
            # Same projection as PostgreSQL collector_results (migration 023), so both stores show identical rows.
            projection = project_collector_row(
                collector_name, status, payload_data,
                collector_collected_at=cr.get("collected_at"),
                payload_collected_at=decrypted_payload.get("collected_at"),
                received_at=now_dt,
                username=username_val,
                payload_id=str(payload_id),
                ingested_at=now_dt,
            )
            event_dt = _format_dt(projection["event_time"]) or col_collected_dt

            col_row = {
                "id": col_id,
                "payload_id": str(payload_id),
                "agent_id": str(agent_id or ""),
                "collector": collector_name,
                "collector_collected_at": col_collected_dt,
                "hostname": hostname_val,
                "status": status,
                "payload_json": _json_str(payload_data),
                "error_type": error.get("type"),
                "error_message": error.get("message"),
                "source_quality": source_quality,
                "agent_quality_json": json.dumps(cr["quality"], separators=(",", ":")) if "quality" in cr else "",
                "feature_quality_json": json.dumps(cr["feature_quality"], separators=(",", ":")) if "feature_quality" in cr else "",
                "ingest_seq": effective_seq,
                "tenant_id": effective_tenant,
            }
            if getattr(self, "collector_schema_version", 1) == 2:
                col_row.update(username=username_val,
                               received_at=now_dt, version=int(now_dt.timestamp() * 1000000))
            collector_rows.append(col_row)

            # High-throughput flattened telemetry_events row with sparse index layout
            tel_row = {
                "event_id": col_id,
                "payload_id": str(payload_id),
                "agent_id": str(agent_id or ""),
                "collector_name": collector_name,
                # timestamp (sort/partition key) and event_time (projection key) are always equal.
                "timestamp": event_dt,
                "event_time": event_dt,
                "ingest_time": now_dt,
                "ingested_at": _format_dt(projection["ingested_at"]) or now_dt,
                "ingest_seq": effective_seq,
                "hostname": hostname_val,
                "username": projection["username"],
                "status": status,
                "event_action": projection["event_action"],
                "severity": projection["severity"],
                "process_name": projection["process_name"],
                "file_path": projection["file_path"] or "",
                "dest_ip": projection["dest_ip"] or "",
                "file_hash": projection["file_hash"] or "",
                "process_guid": projection["process_guid"] or "",
                "usb_device_id": projection["usb_device_id"] or "",
                "correlation_id": soc_fields["correlation_id"],
                "summary_preview": projection["summary_preview"],
                "raw_payload_json": _json_str(payload_data),
                "tenant_id": effective_tenant,
            }
            telemetry_event_rows.append(tel_row)

            if "process" in collector_name.lower() and isinstance(payload_data, dict):
                process_event_rows.append({
                    "event_id": col_id,
                    "payload_id": str(payload_id),
                    "agent_id": str(agent_id or ""),
                    "collector_name": collector_name,
                    "timestamp": col_collected_dt,
                    "hostname": hostname_val,
                    "username": username_val,
                    "status": status,
                    "summary_preview": preview,
                    "process_name": str(payload_data.get("process_name") or payload_data.get("name") or ""),
                    "process_pid": int(payload_data.get("pid") or payload_data.get("process_id") or 0),
                    "parent_pid": int(payload_data.get("parent_pid") or payload_data.get("ppid") or 0),
                    "command_line": str(payload_data.get("command_line") or payload_data.get("cmdline") or ""),
                    "raw_payload_json": _json_str(payload_data),
                    "ingest_seq": effective_seq,
                    "tenant_id": effective_tenant,
                })
            elif ("network" in collector_name.lower() or "http" in collector_name.lower()) and isinstance(payload_data, dict):
                network_event_rows.append({
                    "event_id": col_id,
                    "payload_id": str(payload_id),
                    "agent_id": str(agent_id or ""),
                    "collector_name": collector_name,
                    "timestamp": col_collected_dt,
                    "hostname": hostname_val,
                    "username": username_val,
                    "status": status,
                    "summary_preview": preview,
                    "dest_ip": str(payload_data.get("dest_ip") or payload_data.get("remote_ip") or payload_data.get("host") or ""),
                    "dest_port": int(payload_data.get("dest_port") or payload_data.get("port") or 0),
                    "proto": str(payload_data.get("proto") or "TCP"),
                    "domain": str(payload_data.get("domain") or ""),
                    "raw_payload_json": _json_str(payload_data),
                    "ingest_seq": effective_seq,
                    "tenant_id": effective_tenant,
                })

            # Check for tamper alert
            if collector_name == "tamper" or status == "critical":
                is_tamper = collector_name == "tamper"
                risk_count = risk_seen_counts.get(collector_name, 0)
                risk_seen_counts[collector_name] = risk_count + 1
                risk_suffix = f"{payload_id}:risk:{collector_name}:{risk_count}" if risk_count > 0 else f"{payload_id}:risk:{collector_name}"
                risk_id = str(uuid.uuid5(uuid.NAMESPACE_OID, risk_suffix))
                sig_payload = {"collector": collector_name, "hostname": cr.get("hostname")}
                if is_tamper:
                    sig_payload["tamper_detector"] = {"is_anomaly": True}
                risk_rows.append({
                    "id": risk_id,
                    "payload_id": str(payload_id),
                    "agent_id": str(agent_id or ""),
                    "username": username_val,
                    "risk_score": 100.0,
                    "risk_level": "critical",
                    "correlated_signals_json": _json_str(sig_payload),
                    "summary": (
                        f"Agent Tamper Alert: Forced termination or tampering detected on {cr.get('hostname')}."
                        if is_tamper
                        else f"Critical Telemetry Alert ({collector_name}) detected on {cr.get('hostname')}."
                    ),
                    "created_at": col_collected_dt,
                })

            # Extract features
            if isinstance(payload_data, dict):
                for feat_name, feat_val in payload_data.items():
                    if feat_val is None:
                        continue
                    feat_key = (collector_name, str(feat_name))
                    f_count = feat_seen_counts.get(feat_key, 0)
                    feat_seen_counts[feat_key] = f_count + 1
                    feat_suffix = f"{payload_id}:feat:{collector_name}:{feat_name}:{f_count}" if f_count > 0 else f"{payload_id}:feat:{collector_name}:{feat_name}"
                    feat_id = str(uuid.uuid5(uuid.NAMESPACE_OID, feat_suffix))
                    feat_row = {
                        "id": feat_id,
                        "payload_id": str(payload_id),
                        "agent_id": str(agent_id or ""),
                        "username": username_val,
                        "hostname": hostname_val,
                        "collector": collector_name,
                        "entity_user": username_val,
                        "feature_name": str(feat_name),
                        "feature_value_numeric": float(feat_val) if isinstance(feat_val, (int, float, bool)) else None,
                        "feature_value_text": str(feat_val) if isinstance(feat_val, str) else None,
                        "feature_value_json": _json_str(feat_val) if isinstance(feat_val, (dict, list)) else None,
                        "feature_timestamp": col_collected_dt,
                        "source_quality": source_quality,
                        "quality_notes": None,
                        "created_at": now_dt,
                    }
                    feature_rows.append(feat_row)

        if collector_rows:
            sink.add_many('collector_events_v2' if self.collector_schema_version == 2 else 'collector_results', collector_rows)
        if telemetry_event_rows:
            sink.add_many('telemetry_events', telemetry_event_rows)
        if process_event_rows:
            sink.add_many('process_events', process_event_rows)
        if network_event_rows:
            sink.add_many('network_events', network_event_rows)
        if feature_rows:
            sink.add_many("normalized_features", feature_rows)
        if risk_rows:
            sink.add_many("risk_events", risk_rows)

    @staticmethod
    def _derive_source_quality(collector_result: dict[str, Any]) -> str:
        if collector_result.get("status") != "success":
            return "low"
        collector_name = str(collector_result.get("collector", "")).lower()
        if "file" in collector_name:
            return "heuristic"
        if "device" in collector_name or "usb" in collector_name:
            return "verify_required"
        if "http" in collector_name or "browser" in collector_name:
            return "browser_history"
        if "network" in collector_name:
            return "passive_optional"
        return "high"

    def save_model_output(self, output: Dict[str, Any]) -> None:
        """Queue a model inference detection result to ClickHouse."""
        if not self.is_connected():
            return
        row = {
            "id": str(uuid.uuid4()),
            "payload_id": str(output.get("payload_id") or ""),
            "agent_id": str(output.get("agent_id") or ""),
            "username": str(output.get("username") or ""),
            "detector_name": str(output.get("detector_name") or ""),
            "model_version": str(output.get("model_version") or "v1"),
            "score": float(output["score"]) if output.get("score") is not None else None,
            "confidence": float(output["confidence"]) if output.get("confidence") is not None else None,
            "is_anomaly": 1 if output.get("is_anomaly") else 0,
            "feature_contributions_json": _json_str(output.get("feature_contributions_json") or {}),
            "reason_summary": str(output.get("reason_summary") or ""),
            "created_at": datetime.now(timezone.utc),
        }
        self.batcher.add("model_outputs", row)

    def save_risk_event(self, event: Dict[str, Any]) -> None:
        """Queue a correlated risk event to ClickHouse."""
        if not self.is_connected():
            return
        row = {
            "id": str(uuid.uuid4()),
            "payload_id": str(event.get("payload_id") or ""),
            "agent_id": str(event.get("agent_id") or ""),
            "username": str(event.get("username") or ""),
            "risk_score": float(event.get("risk_score") or 0.0),
            "risk_level": str(event.get("risk_level") or "low").lower(),
            "correlated_signals_json": _json_str(event.get("correlated_signals_json") or {}),
            "summary": str(event.get("summary") or ""),
            "created_at": _format_dt(event.get("collected_at")) or datetime.now(timezone.utc),
        }
        self.batcher.add("risk_events", row)

    def save_anomaly(self, anomaly: Dict[str, Any]) -> None:
        """Queue an anomaly alert to ClickHouse."""
        if not self.is_connected():
            return
        row = {
            "id": str(anomaly.get("id") or uuid.uuid4()),
            "payload_id": str(anomaly.get("payload_id") or ""),
            "agent_id": str(anomaly.get("agent_id") or ""),
            "username": str(anomaly.get("username") or ""),
            "anomaly_type": str(anomaly.get("anomaly_type") or "behavioral"),
            "severity": str(anomaly.get("severity") or "medium"),
            "detectors_json": _json_str(anomaly.get("detectors_json") or {}),
            "top_features_json": _json_str(anomaly.get("top_features_json") or {}),
            "status": str(anomaly.get("status") or "open"),
            "created_at": _format_dt(anomaly.get("created_at")) or datetime.now(timezone.utc),
            "acknowledged_at": None,
            "acknowledged_by": None,
        }
        self.batcher.add("anomalies", row)

    # --------------------------------------------------------------------------
    # Analytical & Query APIs (Guarded with Resource Quotas)
    # --------------------------------------------------------------------------

    def list_logs(
        self,
        limit: int = 100,
        offset: int = 0,
        agent_id: str | None = None,
        hostname: str | None = None,
        username: str | None = None,
        collector: str | None = None,
        status: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        **kwargs,
    ) -> List[Dict[str, Any]]:
        """Query raw payload logs with high-performance filtering and resource guards."""
        if not self.is_connected():
            return []

        where_clauses = []
        params: Dict[str, Any] = {}
        col_table = "collector_events_v2" if getattr(self, "collector_schema_version", 1) == 2 else "collector_results"

        if agent_id:
            where_clauses.append("agent_id = %(agent_id)s")
            params["agent_id"] = agent_id
        if hostname:
            where_clauses.append("lower(hostname) = lower(%(hostname)s)")
            params["hostname"] = hostname
        if username:
            where_clauses.append("lower(username) = lower(%(username)s)")
            params["username"] = username
        if collector and status:
            if status.lower() == "error":
                where_clauses.append(
                    f"payload_id IN (SELECT payload_id FROM {col_table} "
                    f"WHERE positionCaseInsensitiveUTF8(collector, %(collector)s) > 0 "
                    f"AND lower(status) IN ('error', 'failed', 'critical', 'tampered'))"
                )
            else:
                where_clauses.append(
                    f"payload_id IN (SELECT payload_id FROM {col_table} "
                    f"WHERE positionCaseInsensitiveUTF8(collector, %(collector)s) > 0 "
                    f"AND lower(status) = lower(%(status)s))"
                )
                params["status"] = status
            params["collector"] = collector
        elif collector:
            where_clauses.append(f"payload_id IN (SELECT payload_id FROM {col_table} WHERE positionCaseInsensitiveUTF8(collector, %(collector)s) > 0)")
            params["collector"] = collector
        elif status:
            if status.lower() == "error":
                where_clauses.append(f"payload_id IN (SELECT payload_id FROM {col_table} WHERE lower(status) IN ('error', 'failed', 'critical', 'tampered'))")
            else:
                where_clauses.append(f"payload_id IN (SELECT payload_id FROM {col_table} WHERE lower(status) = lower(%(status)s))")
                params["status"] = status
        if start_time:
            where_clauses.append("received_at >= %(start_time)s")
            params["start_time"] = start_time
        if end_time:
            where_clauses.append("received_at <= %(end_time)s")
            params["end_time"] = end_time

        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
        query = f"""
            SELECT payload_id, agent_id, received_at, envelope_created_at, payload_collected_at,
                   hostname, username, crypto_scheme, key_id, nonce_hash, ciphertext_hash,
                   decrypted_payload_hash, encrypted_envelope_json, validation_status
            FROM raw_payloads
            {where_sql}
            ORDER BY received_at DESC, payload_id DESC
            LIMIT %(limit)s OFFSET %(offset)s
        """
        params["limit"] = limit
        params["offset"] = offset

        try:
            res = self._query(query, parameters=params)
            cols = res.column_names
            rows = []
            for row in res.result_rows:
                d = dict(zip(cols, row))
                if isinstance(d.get("encrypted_envelope_json"), str):
                    try:
                        d["encrypted_envelope_json"] = json.loads(d["encrypted_envelope_json"])
                    except Exception:
                        pass
                rows.append(d)
            return rows
        except Exception as exc:
            logger.error("ClickHouse list_logs query failed: %s", exc)
            from server.api.errors import AnalyticsUnavailableError
            raise AnalyticsUnavailableError("ClickHouse telemetry query is unavailable") from exc

    def get_latest_collector_states(self, agent_id: str) -> List[Dict[str, Any]]:
        """Select one whole observation, so nullable fields cannot mix snapshots."""
        query = """
            SELECT collector,
                   tupleElement(state, 1) AS agent_id,
                   tupleElement(state, 2) AS hostname,
                   tupleElement(state, 3) AS status,
                   tupleElement(state, 4) AS payload_json,
                   tupleElement(state, 5) AS collector_collected_at,
                   tupleElement(state, 6) AS payload_id,
                   tupleElement(state, 7) AS error_type,
                   tupleElement(state, 8) AS error_message,
                   tupleElement(state, 9) AS source_quality
            FROM (
                SELECT collector,
                       argMax(tuple(agent_id, hostname, status, payload_json,
                                    collector_collected_at, payload_id, error_type,
                                    error_message, source_quality),
                              tuple(collector_collected_at, payload_id, id)) AS state
                FROM collector_results WHERE agent_id = %(agent_id)s
                GROUP BY collector
            ) ORDER BY collector
        """
        result = self._query(query, parameters={"agent_id": agent_id})
        states = [dict(zip(result.column_names, row)) for row in result.result_rows]
        for state in states:
            if isinstance(state["payload_json"], str):
                state["payload_json"] = json.loads(state["payload_json"])
        return states

    def list_collector_results(
        self,
        limit: int = 100,
        offset: int = 0,
        collector: str | None = None,
        username: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        exact_collector: bool = False,
    ) -> List[Dict[str, Any]]:
        """Query collector observation history for dashboards and streaming export."""
        if not self.is_connected():
            return []

        where_clauses = []
        params: Dict[str, Any] = {}

        if collector:
            clean_col = collector.strip().lower()
            if exact_collector or not any(c in collector for c in ('%', '*')):
                where_clauses.append("collector = %(collector)s")
                params["collector"] = clean_col
            else:
                where_clauses.append("collector ILIKE %(collector)s")
                params["collector"] = f"%{collector}%"
        if username:
            where_clauses.append("username ILIKE %(username)s" if self.collector_schema_version == 2 else
                                 "payload_id IN (SELECT payload_id FROM raw_payloads WHERE username ILIKE %(username)s)")
            params["username"] = f"%{username}%"
        if start_time:
            where_clauses.append("collector_collected_at >= %(start_time)s")
            params["start_time"] = start_time
        if end_time:
            where_clauses.append("collector_collected_at <= %(end_time)s")
            params["end_time"] = end_time

        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
        query = f"""
            SELECT id, payload_id, agent_id, collector, collector_collected_at, hostname,
                   status, payload_json, error_type, error_message, source_quality
            FROM collector_results
            {where_sql}
            ORDER BY collector_collected_at DESC
            LIMIT %(limit)s OFFSET %(offset)s
        """
        params["limit"] = limit
        params["offset"] = offset

        try:
            res = self._query(query, parameters=params)
            cols = res.column_names
            results = []
            for row in res.result_rows:
                d = dict(zip(cols, row))
                payload_str = d.get("payload_json")
                if isinstance(payload_str, str):
                    try:
                        d["payload"] = json.loads(payload_str)
                    except Exception:
                        d["payload"] = {}
                else:
                    d["payload"] = payload_str or {}
                d["collected_at"] = d.get("collector_collected_at")
                results.append(d)
            return results
        except Exception as exc:
            logger.error("ClickHouse list_collector_results failed: %s", exc)
            from server.api.errors import AnalyticsUnavailableError
            raise AnalyticsUnavailableError("ClickHouse telemetry query is unavailable") from exc

    def get_distinct_collectors(self) -> List[str]:
        default_collectors = [
            "logon", "file", "process", "network", "device", "http",
            "lsass_monitor", "registry", "keystroke-collector",
            "decoy-monitor", "clipboard-monitor", "persistence_monitor",
            "dns_monitor", "driver_monitor", "wmi_activity", "usn_monitor"
        ]
        if not self.is_connected():
            return sorted(default_collectors)
        try:
            res = self._query("SELECT DISTINCT collector FROM collector_results WHERE collector != ''")
            found = {str(r[0]).strip().lower() for r in res.result_rows if r[0]}
            return sorted(list(set(default_collectors) | found))
        except Exception as exc:
            logger.warning("ClickHouse get_distinct_collectors failed: %s", exc)
            return sorted(default_collectors)

    def get_distinct_usernames(self) -> List[str]:
        if not self.is_connected():
            return []
        try:
            version2 = getattr(self, "collector_schema_version", 1) == 2
            if version2:
                res = self._query(
                    "SELECT DISTINCT username FROM collector_events_v2 FINAL "
                    "WHERE collector_collected_at >= now() - INTERVAL 14 DAY AND username != '' LIMIT 100"
                )
                if not res or not getattr(res, "result_rows", None):
                    res = self._query("SELECT DISTINCT username FROM collector_events_v2 FINAL WHERE username != '' LIMIT 100")
            else:
                res = self._query(
                    "SELECT DISTINCT username FROM raw_payloads "
                    "WHERE received_at >= now() - INTERVAL 14 DAY AND username != '' LIMIT 100"
                )
                if not res or not getattr(res, "result_rows", None):
                    res = self._query("SELECT DISTINCT username FROM raw_payloads WHERE username != '' LIMIT 100")
            return sorted([str(r[0]).strip() for r in (res.result_rows if res and hasattr(res, "result_rows") else []) if r[0]])
        except Exception as exc:
            logger.warning("ClickHouse get_distinct_usernames failed: %s", exc)
            return []

    def get_discovered_hosts(self) -> Dict[str, Dict[str, Any]]:
        """Discover active and historical endpoint computers from ClickHouse telemetry."""
        if not self.is_connected():
            return {}
        discovered: Dict[str, Dict[str, Any]] = {}
        try:
            col_table = "collector_events_v2" if self.collector_schema_version == 2 else "collector_results"
            for table, time_col in [
                (col_table, "collector_collected_at"),
                ("raw_payloads", "received_at"),
                ("telemetry_events", "timestamp"),
            ]:
                try:
                    res = self._query(
                        f"SELECT hostname, max({time_col}) AS last_seen, any(agent_id) AS aid "
                        f"FROM {table} "
                        f"WHERE hostname != '' AND notLike(lower(hostname), 'loadtest-%') "
                        f"GROUP BY hostname"
                    )
                    for row in (res.result_rows if res and hasattr(res, "result_rows") else []):
                        h = str(row[0] or "").strip()
                        if h:
                            hl = h.lower()
                            seen = row[1]
                            aid = str(row[2] or f"AGENT-{h}")
                            if hl in discovered:
                                if seen and (not discovered[hl]["last_seen_at"] or str(seen) > str(discovered[hl]["last_seen_at"])):
                                    discovered[hl]["last_seen_at"] = seen
                            else:
                                discovered[hl] = {
                                    "hostname": h,
                                    "last_seen_at": seen,
                                    "agent_id": aid,
                                }
                except Exception as t_err:
                    logger.debug("ClickHouse get_discovered_hosts on %s failed: %s", table, t_err)
        except Exception as exc:
            logger.warning("ClickHouse get_discovered_hosts failed: %s", exc)
        return discovered

    def count_collector_results(
        self,
        collector: str | None = None,
        username: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        exact_collector: bool = False,
    ) -> int:
        if not self.is_connected():
            return 0
        where_clauses = []
        params = {}
        if collector:
            if exact_collector:
                where_clauses.append("lower(collector) = lower(%(collector)s)")
                params["collector"] = collector
            else:
                where_clauses.append("collector ILIKE %(collector)s")
                params["collector"] = f"%{collector}%"
        if username:
            where_clauses.append("username ILIKE %(username)s" if self.collector_schema_version == 2 else
                                 "payload_id IN (SELECT payload_id FROM raw_payloads WHERE username ILIKE %(username)s)")
            params["username"] = f"%{username}%"
        if start_time:
            where_clauses.append("collector_collected_at >= %(start_time)s")
            params["start_time"] = start_time
        if end_time:
            where_clauses.append("collector_collected_at <= %(end_time)s")
            params["end_time"] = end_time
        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
        query = f"SELECT count() FROM collector_results {where_sql}"
        try:
            res = self._query(query, parameters=params)
            return int(res.result_rows[0][0]) if res.result_rows else 0
        except Exception:
            return 0

    def list_risk_events(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        """Retrieve recent correlated risk scores."""
        if not self.is_connected():
            return []
        query = """
            SELECT id, payload_id, agent_id, username, risk_score, risk_level,
                   correlated_signals_json, summary, created_at
            FROM risk_events
            ORDER BY created_at DESC
            LIMIT %(limit)s OFFSET %(offset)s
        """
        try:
            res = self._query(query, parameters={"limit": limit, "offset": offset})
            cols = res.column_names
            results = []
            for row in res.result_rows:
                d = dict(zip(cols, row))
                signals = d.get("correlated_signals_json")
                if isinstance(signals, str):
                    try:
                        d["correlated_signals_json"] = json.loads(signals)
                    except Exception:
                        pass
                if isinstance(d.get("correlated_signals_json"), dict):
                    sig = d["correlated_signals_json"]
                    d["hostname"] = sig.get("hostname") or sig.get("host") or d.get("agent_id")
                results.append(d)
            return results
        except Exception as exc:
            logger.error("ClickHouse list_risk_events query failed: %s", exc)
            return []

    def list_anomalies(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        """Retrieve detected anomalies and explanation features."""
        if not self.is_connected():
            return []
        query = """
            SELECT id, payload_id, agent_id, username, anomaly_type, severity,
                   detectors_json, top_features_json, status, created_at,
                   acknowledged_at, acknowledged_by
            FROM anomalies
            ORDER BY created_at DESC
            LIMIT %(limit)s OFFSET %(offset)s
        """
        try:
            res = self._query(query, parameters={"limit": limit, "offset": offset})
            cols = res.column_names
            results = []
            for row in res.result_rows:
                d = dict(zip(cols, row))
                for json_col in ("detectors_json", "top_features_json"):
                    if isinstance(d.get(json_col), str):
                        try:
                            d[json_col] = json.loads(d[json_col])
                        except Exception:
                            pass
                results.append(d)
            return results
        except Exception as exc:
            logger.error("ClickHouse list_anomalies query failed: %s", exc)
            return []

    def get_feature_vector(self, payload_id: str) -> Dict[str, Any]:
        """Fetch all normalized features for a given payload ID."""
        if not self.is_connected():
            return {}
        query = """
            SELECT feature_name, feature_value_numeric, feature_value_text, feature_value_json
            FROM normalized_features
            WHERE payload_id = %(payload_id)s
        """
        try:
            res = self._query(query, parameters={"payload_id": payload_id})
            features: Dict[str, Any] = {}
            for name, num, txt, js in res.result_rows:
                if num is not None:
                    features[name] = num
                elif txt is not None:
                    features[name] = txt
                elif js is not None:
                    try:
                        features[name] = json.loads(js)
                    except Exception:
                        features[name] = js
                else:
                    features[name] = None
            return features
        except Exception as exc:
            logger.error("ClickHouse get_feature_vector failed: %s", exc)
            return {}

    def get_feature_vectors(self, payload_ids: list[str]) -> Dict[str, Dict[str, Any]]:
        """Load feature vectors for one export page with a single ClickHouse query."""
        ids = list(dict.fromkeys(str(value) for value in payload_ids if value))
        if not ids or not self.is_connected():
            return {}
        try:
            res = self._query(
                "SELECT payload_id, feature_name, feature_value_numeric, "
                "feature_value_text, feature_value_json FROM normalized_features "
                "WHERE payload_id IN %(payload_ids)s",
                parameters={"payload_ids": tuple(ids)},
            )
            result: Dict[str, Dict[str, Any]] = {payload_id: {} for payload_id in ids}
            for payload_id, name, numeric, text_value, json_value in res.result_rows:
                if numeric is not None:
                    value = numeric
                elif text_value is not None:
                    value = text_value
                elif isinstance(json_value, str):
                    try:
                        value = json.loads(json_value)
                    except ValueError:
                        value = json_value
                else:
                    value = json_value
                result.setdefault(str(payload_id), {})[name] = value
            return result
        except Exception as exc:
            logger.error("ClickHouse get_feature_vectors failed: %s", exc)
            from server.api.errors import AnalyticsUnavailableError
            raise AnalyticsUnavailableError("ClickHouse feature export is unavailable") from exc

    def get_user_risk_scores(self, username: str, limit: int = 30) -> List[Dict[str, Any]]:
        """Fetch historical risk events for a specific user."""
        if not self.is_connected():
            return []
        query = """
            SELECT risk_score, risk_level, created_at, summary, correlated_signals_json
            FROM risk_events
            WHERE username = %(username)s
            ORDER BY created_at DESC
            LIMIT %(limit)s
        """
        try:
            res = self._query(query, parameters={"username": username, "limit": limit})
            cols = res.column_names
            results = []
            for row in res.result_rows:
                d = dict(zip(cols, row))
                if isinstance(d.get("correlated_signals_json"), str):
                    try:
                        d["correlated_signals_json"] = json.loads(d["correlated_signals_json"])
                    except Exception:
                        pass
                results.append(d)
            return sorted(results, key=lambda x: str(x.get("created_at") or ""))
        except Exception as exc:
            logger.error("ClickHouse get_user_risk_scores failed: %s", exc)
            return []

    def get_telemetry_stats(self) -> Dict[str, Any]:
        """Aggregate telemetry counts and quality distributions via ClickHouse."""
        if not self.is_connected():
            raise RuntimeError('ClickHouse is unavailable')
        # One scan for both collector distributions; no unconsumed feature scan.
        source = 'collector_events_v2 FINAL' if self.collector_schema_version == 2 else 'collector_results'
        from server.storage.dashboard_rollups import enabled, names
        aggregate, where = 'uniqExact(id)', ''
        if enabled():
            source = names(self.collector_schema_version)[1]
            aggregate = 'uniqExactMerge(event_ids)'
            where = ' WHERE bucket >= toStartOfMinute(now()) - INTERVAL 90 DAY'
        rows = self._query(f'SELECT collector, status, {aggregate} FROM {source}{where} GROUP BY collector, status').result_rows
        stats: Dict[str, Any] = {'collector_results': 0, 'collector_counts': {}, 'collector_status': {}}
        for collector, status, count in rows:
            count = int(count)
            stats['collector_results'] += count
            stats['collector_counts'][collector] = stats['collector_counts'].get(collector, 0) + count
            stats['collector_status'][status] = stats['collector_status'].get(status, 0) + count
        # Physical retained row counts use MergeTree metadata and are explicitly
        # identified as such (replication duplicates may remain until merges).
        rows = self._query("SELECT table, sum(rows) FROM system.parts WHERE active AND database = %(db)s AND table IN ('raw_payloads', 'anomalies', 'risk_events') GROUP BY table", {'db': self.database}).result_rows
        counts = dict(rows)
        stats.update(logs=int(counts.get('raw_payloads', 0)), anomalies=int(counts.get('anomalies', 0)),
                     risk_events=int(counts.get('risk_events', 0)), count_semantics='retained_physical_rows')
        return stats
