# InsiEDR Server & Dataset Team — Schema v2 (`RECORD_SCHEMA_VERSION = 2`) Dataset Hand-off

**Document Version**: 2.0  
**Agent Crate / Version**: `insiedr-agent` v`2.1.0` (stamped dynamically via `env!("CARGO_PKG_VERSION")`)  
**Record Schema Version**: `RECORD_SCHEMA_VERSION = 2` (`InsiEDR-agent/src/protocol/payload.rs:11`)  
**Wire Batch Envelope**: `TelemetryBatch.schema_version = 1` / `EventHeader.schema_version = 1` / `TELEMETRY_SCHEMA = "insiedr.agent.telemetry.v1"`  
**Target Audience**: Dataset Engineering, ML Pipeline Maintainers, SOC / Threat Detection Engineers  
**Companion Documentation**:
- `InsiEDR-agent/docs/SCHEMA_V2_DATASET_HANDOFF.md` (exhaustive Rust agent wire, stamping, `event_view`, `proto.rs`, and all 25 collector payload tables)
- `InsiEDR_Server/docs/FEATURE_DICTIONARY.md` (Document Version 2.0 — full 25-feed feature contract)

> **Critical Warning for Dataset Consumers**: Do **NOT** rely on flattened `Tabular_Feature_Matrix` `0.0` values, `_extract_parameters` top-level `parameters`, or `/api/v1/export/collector-dataset.csv` when `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false`. Always parse decrypted **`raw_logs`** per collector (via `/api/v1/export/training-dataset.json` NDJSON, `.csv`, or `/api/v1/export/logs.json?include_payload=true`) and inspect `status`, `quality`, `feature_quality`, `coverage_status`, and `availability_status` explicitly.

---

## 1. End-to-End Schema v2 Data Flow (`InsiEDR-agent` -> `InsiEDR_Server`)

```
+-------------------------------------------------------------------------+
| InsiEDR-agent (v2.1.0, RECORD_SCHEMA_VERSION = 2)                       |
| 1. 23 registered collectors + ioa-alerts + 180s window-summary          |
| 2. event_view::event_results(): <=200 events/chunk; scalars chunk 0 only|
| 3. stamp_record_context(): record_username, record_session_id,          |
|    agent_version, record_schema_version (via .or_insert)                |
| 4. stamp_record_sequence(): record_seq, record_agent_epoch              |
| 5. prune_null_fields() is UNCALLED -> explicit JSON nulls on wire       |
| 6. Protobuf (default) + zstd (lvl 3) + AES-256-GCM (AAD: ...telemetry.v2)|
+-------------------------------------------------------------------------+
                                    |
                    POST /api/v1/ingest/batch (or WS)
                                    v
+-------------------------------------------------------------------------+
| InsiEDR_Server Ingestion (server/api/ingestion.py)                      |
| 1. AES-256-GCM decrypt (AAD b"insiedr.agent.telemetry.v2") + zstd (<=8M)|
|    - Undecryptable -> HTTP 503 (Retry-After: 60)                        |
|    - Unencrypted when required -> HTTP 415                              |
| 2. server/proto/codec.py: TelemetryBatch (schema_version=1)             |
|    - extra_json / GenericCollectorPayload.json_bytes carry v2 keys      |
|    - Caveat: network/dns/registry/keystroke backfill proto 0/False/[]   |
| 3. server/ingestion/models.py:                                          |
|    - screen_event_times() [now-720h .. now+48h], >5m flags CLOCK_AHEAD  |
|    - batch_to_internal_payload() preserves id, quality, feature_quality |
+-------------------------------------------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
| Persistence & Export (PostgreSQL / ClickHouse / FastAPI Export)         |
| - raw_payloads: stores encrypted_envelope_json (source of truth)        |
| - INSIEDR_STORE_PLAINTEXT_PAYLOADS=false (prod default):                |
|   * PG collector_results.payload_json = NULL                            |
|   * clickhouse_outbox strips quality/feature_quality & sets payload: {} |
| - Exports requiring exports:read (senior_analyst, admin, auditor):      |
|   * /api/v1/export/training-dataset.{json,csv,xlsx} -> decrypts raw     |
|   * /api/v1/export/logs.{json,csv}?include_payload=true -> decrypts raw |
|   * /api/v1/export/collector-dataset.csv -> EMPTY payloads when false!  |
+-------------------------------------------------------------------------+
```

### 1.1 Version Split: Wire `schema_version = 1` vs `record_schema_version = 2`
| Identifier | Value | Location | Scope |
|---|---|---|---|
| `` `agent_version` `` | `"2.1.0"` | `Cargo.toml:9`, `payload.rs:94` | Dynamic `env!("CARGO_PKG_VERSION")` stamped into every record payload (never hard-coded in tests/scripts). |
| `` `protocol_version` `` | `"2.0"` | `src/protocol/envelope.rs:8`, `models.py:274` | Outer encrypted `WireEnvelope` / internal wrapper protocol version. |
| `` `schema` `` (`TELEMETRY_SCHEMA`) | `"insiedr.agent.telemetry.v1"` | `src/protocol/payload.rs:5`, `models.py:275` | Internal adapted batch dictionary identifier returned by `batch_to_internal_payload()`. |
| `` `TelemetryBatch.schema_version` `` / `` `EventHeader.schema_version` `` | `1` | `models.py:95`, `codec.py:421` | **Wire protobuf/JSON batch envelope version** (validated as `Literal[1]`). Remains `1` for Schema v2. |
| `` `record_schema_version` `` | `2` | `src/protocol/payload.rs:11,95` | **Schema v2 record data contract**, embedded inside each `CollectorResult.metrics` (`payload`) JSON object. |

### 1.2 Ingestion, Decryption & Protobuf Codec (`server/api/ingestion.py`, `server/proto/codec.py`)
1. **Transport & Decryption (`server/api/ingestion.py:500-651`, `server/crypto/aesgcm_plugin.py:12`, `server/crypto/stored_payload.py`)**:
   - `POST /api/v1/ingest/batch` accepts `WireEnvelopeProto` / `WireEnvelope` (`serialization_format="protobuf"` default, `compression_level=3` zstd, `crypto_scheme="aes-256-gcm"`, `key_id="default"`).
   - Decryption binds AAD `b"insiedr.agent.telemetry.v2"` and decompresses bounded zstd (`max 8 MiB`).
   - Failures raise `UndecryptableBatchError` -> HTTP `503` with `Retry-After: 60` (`ingestion.py:82-118, 530-534`), keeping batches in the agent SQLite spool until key rotation completes; unencrypted batches when `require_payload_encryption=True` return HTTP `415`.
2. **Protobuf Decoding & Default-Backfill Caveat (`server/proto/codec.py:61-260`)**:
   - `_extract_event_payload()` merges `extra_json` first (`_merge_extra_json`), then applies `out.setdefault(...)` from typed `oneof payload` fields (`process`, `network`, `dns`, `file`, `registry`, `keystroke`, `alert`).
   - Array-bearing payloads (`processes`, `flow_events`/`connections_sample`, `recent_queries`, `integrity_events`/`events`, `changes`/`persistence_entries`) skip promoted per-item scalar fallbacks so list schemas are not polluted.
   - **CRITICAL CODEC DEFAULT-BACKFILL CAVEAT**: Protobuf3 scalar fields default to `0` / `False` / `[]` when unset, and `codec.py` unconditionally executes `.setdefault(...)` for:
     - `network` (`codec.py:123-128`): `` `connections_opened` ``, `` `connections_closed` ``, `` `rx_bytes_delta` ``, `` `tx_bytes_delta` ``, `` `ending_active_connections` ``, `` `listening_sockets_count` `` (`null` `` `rx_bytes_delta` ``/`` `tx_bytes_delta` `` on `GetIfTable2` failure decode as `0`, whereas `` `bytes_received` ``, `` `bytes_sent` ``, `` `bytes_delta_total` `` remain `null` in `extra_json`).
     - `dns-monitor` (`codec.py:153-154`): `` `tunneling_detected` `` (`False`), `` `total_queries_captured` `` (`0` even when ETW is inactive and the agent sent `null`!).
     - `persistence-monitor` (`codec.py:203-206`): `` `entries_added` ``, `` `entries_removed` ``, `` `entries_modified` ``, `` `modifications_detected` ``.
     - `keystroke-collector` (`codec.py:216-224`): `` `keystroke_timings` `` (`[]`), `` `backspace_count` ``, `` `total_keys_sampled` ``, `` `mean_dwell_time_ms` ``, `` `std_dwell_time_ms` ``, `` `mean_flight_time_ms` ``, `` `std_flight_time_ms` ``, `` `typing_speed_cpm` ``, `` `backspace_ratio` `` (even when `status == "unsupported"` and `policy_enabled == false`!).
   - All other **16 collectors** (`logon`, `devices`, `http`, `activity-monitor`, `clipboard-monitor`, `named-pipe-monitor`, `driver-monitor`, `decoy-monitor`, `short-Term_EDR_Feature`, `email-monitor`, `lsass-monitor`, `wmi-activity`, `memory-scanner`, `sensor-health`, `window-summary`, `print-monitor`) use `GenericCollectorPayload.json_bytes` (`codec.py:251-257`), and `ioa-alerts` uses `AlertPayload.context_json` (`codec.py:227-235`), both of which preserve JSON `null`s and types **losslessly**.
3. **Time Screening & Internal Payload Adaptation (`server/ingestion/models.py:178-294`)**:
   - `screen_event_times()` drops events older than `replay_window_hours` (`720h`) or newer than `max_future_hours` (`48h`). Events between `+5 min` (`MAX_FUTURE_SKEW`) and `+48h` are kept unchanged and counted as `ahead` (`CLOCK_AHEAD`). If all events are dropped, the server returns HTTP `422`. Otherwise `BatchAckResponse.accepted_events` counts the full batch (including `rejected_events`) so the agent releases the batch from its SQLite spool.
   - `batch_to_internal_payload()` builds `schema = "insiedr.agent.telemetry.v1"`, preserves `ev.event_id`, `ev.quality`, `ev.feature_quality`, and `ev.error` on each collector entry, and injects `` `event_action` ``, `` `sequence` ``, `` `user_name` ``, and `` `process_name` `` into `payload` via `setdefault`.
   - *Minor Heartbeat Caveat*: `_apply_piggyback_and_build_control` (`server/api/ingestion.py:390`) defaults omitted `agent_version` on piggyback heartbeat/control to `"2.0.0"` if missing; real v2.1.0 agents always send `agent_version = "2.1.0"`.

### 1.3 Persistence Implications (`PostgreSQL` & `ClickHouse`)
Source: `server/storage/postgres_storage.py:251-318, 740-920, 1332-1398`, `server/storage/clickhouse_schema.sql:11-183`, `server/storage/clickhouse_storage.py:680-750`

Production deployments set **`INSIEDR_STORE_PLAINTEXT_PAYLOADS=false`** (`config.store_plaintext_payloads == False`) so plaintext telemetry is never stored unencrypted in relational/analytics tables. This creates four critical persistence behaviors:
1. **`raw_payloads`**: Always stores `encrypted_envelope_json`, `payload_collected_at`, and `received_at`. This table is the **authoritative source of truth** for dataset export.
2. **PostgreSQL `collector_results`**: `payload_json` is written as **`NULL`** (`postgres_storage.py:760`), and migration-023 projected columns receive `{}` (`postgres_storage.py:770`). PG `collector_results` also does not store raw `agent_quality_json` or `feature_quality_json` — only the collapsed `source_quality` string (`_collector_source_quality`, `251-265`).
3. **`clickhouse_outbox` (`postgres_storage.py:896-907`)**: When `store_plaintext_payloads=false`, the outbox record **strips `quality` and `feature_quality`** and writes `payload: {}` with `_plaintext_stripped: true`. (When `store_plaintext_payloads=true`, ClickHouse `collector_events_v2` — `ReplacingMergeTree(version)` — and `collector_results` populate full `payload_json`, `agent_quality_json`, and `feature_quality_json`.)
4. **`normalized_features` (`postgres_storage.py:286-318, 814-830`)**: Iterates top-level `payload` items only, skips `None` values, and serializes nested dicts/lists as `feature_value_json`.

---

## 2. Export Endpoints & Dataset Parser Guidance

### 2.1 RBAC & Export Endpoints (`server/api/deps.py`, `server/security/rbac.py`, `server/api/export.py`)
- **Required Permission (`exports:read`)**: Defined in `server/api/deps.py:205, 255-263` and `server/security/rbac.py:34-59`. Held **only** by `senior_analyst`, `admin`, and `auditor`. `soc_viewer` and `soc_analyst` receive HTTP `403`.
- **Canonical Encrypted-at-Rest Export Endpoints**:
  1. **`GET /api/v1/export/training-dataset.json`** (NDJSON streaming, unlimited rows) and **`.csv`** (CSV streaming, unlimited rows):
     - Queries `storage.list_logs` (`raw_payloads` ordered `received_at DESC, payload_id DESC`; `days` filters on `raw_payloads.received_at >= now - days`).
     - Pins pagination with `_freeze_export_window()` (`end_time`) and deduplicates by `payload_id` via `_training_page()` `seen` set (`export.py:499-522`), preventing duplicate/skipped rows if new batches arrive mid-export.
     - Calls `_resolve_decrypted_payload()` (`export.py:420-465`), which decrypts `encrypted_envelope_json` on the fly via the registered AES-256-GCM/HPKE plugin + `decode_stored_payload()` (zstd + protobuf/JSON). Falls back to the raw `encrypted_envelope_json` string in `raw_logs` if decryption fails (e.g., missing historical key).
     - Columns/keys: `user`, `collected_at`, `parameters`, `raw_logs`, `agent_id`, `hostname`, `payload_id`.
  2. **`GET /api/v1/export/training-dataset.xlsx`**:
     - Capped at **`50,000` rows** (`export.py:880`) and buffers all rows in memory for `Tabular_Feature_Matrix`.
     - Sheet 1 (`Dataset_Overview`): formula-sanitized, **cell values truncated at `32,767` characters** (`_xlsx_value`).
     - Sheet 2 (`Tabular_Feature_Matrix`, `export.py:674-692`): `["User", "Collected At", "Agent ID", "Hostname"] + sorted(all_feature_keys)`.
     - Sheet 3 (`Dataset_Metadata`): export metadata summary.
  3. **`GET /api/v1/export/logs.json?include_payload=true`** (and `.csv`):
     - Uses `server/services/export_engine.py`, which decrypts envelopes on the fly via `_attach_decrypted()` (`export_engine.py:430-461`) when `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false`.

### 2.2 Why `/api/v1/export/collector-dataset.csv` Must NOT Be Used When `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false`
- `export_collector_dataset()` (`export.py:1796-1842`) calls `storage.list_collector_results()` (`postgres_storage.py:1332-1398`).
- `list_collector_results()` **hardcodes `"encrypted_envelope_json": None`** (`postgres_storage.py:1395`).
- Consequently, when `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false`, `collector_results.payload_json` is `NULL`, `_resolve_decrypted_payload()` has no envelope to decrypt, and every row exports with empty feature values! In addition, `export.py:1525-1569` (`KNOWN_COLLECTOR_FEATURES`) still lists legacy v1/synthetic column names (`flight_time_mean`, `hold_time_mean`, `usb_events`, `mass_storage_connected`, `pci_devices`, `modification_count`, `creation_count`, `deletion_count`, `total_processes`, `unsigned_executables`, `run_key_count`) and infers remaining dynamic columns only from the first `2,500` rows.

### 2.3 Critical Distortions in `parameters` & `Tabular_Feature_Matrix`
Downstream dataset builders MUST account for four behaviors in `server/api/export.py`:

1. **`_extract_parameters` 3-Level Flattening & First-Collector `setdefault` Key Collision (`export.py:525-573`)**:
   - `_extract_parameters` iterates every entry in `collectors[]` regardless of `status` (`success`, `critical`, `failed`, `unsupported`).
   - It flattens at most **3 nested dict levels** (top-level scalar/list -> 1st nested dict -> 2nd nested dict) and does **not** unroll lists/arrays.
   - It inserts keys with `features.setdefault(key, value)` **without collector prefixing**. Therefore, when multiple collectors appear in one batch, **whichever collector appears first in `collectors[]` wins on shared key names** (`record_username`, `record_session_id`, `record_seq`, `record_agent_epoch`, `agent_version`, `record_schema_version`, `event_count`, `coverage_status`, `events`, `security_log_status`, `reason`).
2. **`Tabular_Feature_Matrix` `None`/Missing -> `0.0` Distortion (`export.py:674-692`)**:
   - Every cell in `Tabular_Feature_Matrix` executes `val = params.get(f_name, 0.0); float(val) if val is not None else 0.0`.
   - This **silently converts Schema v2 `null` unavailability markers into `0.0`**, making uncollected/failed sensors (`usn-monitor` `file_delete_count: null`, `dns-monitor` `etw_dns_events_seen_window: null` on first sample, `logon` `session_duration_avg: null`, `network` `rx_bytes_delta: null`) indistinguishable from measured zero activity (`0.0`).
3. **CSV Formula Sanitization & Excel Truncation**:
   - `_safe_csv_row()` (`export.py:30-33`) prefixes string cells beginning with `=`, `+`, `-`, `@`, `\t`, `\r` with `'`.
   - `.xlsx` truncates cells at `32,767` characters, which frequently truncates large `raw_logs` JSON strings.
4. **Canonical Parser Rule**:
   - **Export via `/api/v1/export/training-dataset.json` (NDJSON) or `/api/v1/export/logs.json?include_payload=true`**.
   - Parse `raw_logs` directly: iterate `raw_logs["collectors"]`, key features by `(collector["collector"], key)`, check `collector["status"]` (`"success"`, `"critical"`, `"failed"`, `"unsupported"`), `collector["quality"]`, `collector["feature_quality"]`, and explicit `coverage_status`/`availability_status`/`etw_realtime_active`/`interface_bytes_covered` flags before converting any missing/`null`/`0` value into a model feature.

---

## 3. Schema v2 Context, Null Semantics & Daily40 Compatibility

### 3.1 `record_*` Context & Provenance Fields
Stamped into every `CollectorResult.metrics` (`payload`) JSON object (via `.or_insert` for context and `.insert` for sequence):
- `` `record_username` `` (`str`): Active interactive username at batch freeze time (or `config.username` fallback).
- `` `record_session_id` `` (`int | null`): Active WTS interactive session ID, or `null` if none active.
- `` `agent_version` `` (`str`): Dynamic `CARGO_PKG_VERSION` (`"2.1.0"`).
- `` `record_schema_version` `` (`int`): `2` (`RECORD_SCHEMA_VERSION`).
- `` `record_seq` `` (`int`): Monotonic per-record sequence number within `record_agent_epoch`.
- `` `record_agent_epoch` `` (`str`): UUID v4 persisted in SQLite `agent_meta` (rotates if spool DB is reset/recreated).

> **Strict-Mode Control-Only `sensor-health` Exception**: In `egress_profile = "strict"`, if no data batches or sealed windows are queued when `task_results` must flush, `sender.rs:1198-1225` emits a minimal `sensor-health` record with `spool_queue_depth`, `memory_status`, `cpu_status`, `record_seq`, and `record_agent_epoch` — **without** `record_username`, `record_session_id`, `agent_version`, or `record_schema_version`. Filter out or special-case these 5-key control-exchange records when computing health statistics.

### 3.2 Key Null / First-Sample / Omission Semantics
| Collector | Field(s) | Exact Wire / Post-Codec Behavior |
|---|---|---|
| `` `dns-monitor` `` | `` `etw_dns_events_seen_window` ``, `` `etw_dns_events_unparsed_window` `` | **`null` on first sample** after agent start (`interval_delta` baseline); `int >= 0` thereafter; **omitted** when ETW inactive. |
| `` `dns-monitor` `` | `` `total_queries_captured` ``, `` `dns_failures_count` ``, `` `suspicious_queries_count` `` | `null` on agent when ETW inactive. **Caveat:** `codec.py:154` backfills `total_queries_captured` to **`0`** after Protobuf decode — always verify `` `etw_realtime_active == true` `` & `` `availability_status == "available"` ``. |
| `` `usn-monitor` `` | `` `file_delete_count` `` | Sum of `daily_file_deletes_utc`; **`null` ONLY when `volumes_read == 0`** (`usn.rs:590-594`), `0`+ otherwise. Deletes during gap intervals go to `` `partial_interval_file_deletes` ``, never `file_delete_count`. |
| `` `logon` `` | `` `interactive_duration_seconds` ``, `` `session_duration_avg` `` | `interactive_duration_seconds` (`int`) sums active WTS session elapsed durations via `WTSINFOW_LOGON_TIME_OFFSET = 200` (`src/core/session.rs:98`), emitted even when Security EventLog is unavailable. `session_duration_avg` is **`null`** until at least one tracked session ends between polls. |
| `` `logon` `` / `` `short-Term_EDR_Feature` `` | `` `logon_count` ``, `` `successful_logons` ``, `` `failed_logons` ``, `` `edr_*` `` | `null` when `security_log_status == "unavailable"`; `` `logon_by_type` ``, `` `fail_count_3600s` ``, `` `security_log_gap_*` `` are **omitted** when unavailable. |
| `` `network` `` | `` `rx_bytes_delta` ``, `` `tx_bytes_delta` ``, `` `bytes_received` ``, `` `bytes_sent` ``, `` `bytes_delta_total` `` | `null` when `GetIfTable2` fails. **Caveat:** `codec.py:125-126` backfills `rx_bytes_delta`/`tx_bytes_delta` to **`0`** on Protobuf decode, while `bytes_received`/`bytes_sent`/`bytes_delta_total` remain `null` in `extra_json`. Always verify `` `interface_bytes_covered == true` ``. |
| `` `email-monitor` `` | `` `confirmed_sends` ``, `` `outbound_attachment_count` ``, `` `events` `` | **Omitted** when `outbound_monitoring_status == "unavailable"` (no `mail_audit.jsonl` connector); `` `external_recipient_ratio` `` is never emitted as a metric key (tracked in `feature_quality` only). `` `mail_network` `` is always present. |
| `` `devices` `` | `` `ending_connected` ``, `` `usbstor_registry_count` `` | `ending_connected` is `null` if PnP/IOCTL failed (`ending_state_known == false`); `usbstor_registry_count` is `null` on event-only ticks (non-inventory). Pre-attached USB at startup yields `usb_connect_count = 0` (`StartupPresent` only). |
| `` `keystroke-collector` `` | all timing metrics | Policy-disabled by default (`status = "unsupported"`, `policy_enabled = false`, `coverage_status = "policy_disabled"`). **Caveat:** `codec.py:216-224` backfills `0.0` / `0` / `[]` on Protobuf decode — check `status != "unsupported"` and `policy_enabled == true`. |
| `` `activity-monitor` `` / `` `clipboard-monitor` `` | interactive fields | Emit `status = "unsupported"`, `session_context = "session_0_no_active_broker"` if `insiedr-broker.exe` is not running in Session 1+. |
| `` `lsass-monitor` `` / `` `wmi-activity` `` / `` `print-monitor` `` | event counts | Emit `status = "unsupported"` (or `print_jobs_status = "unavailable"` with `null` job counts) when Windows audit/SACL/Operational logs are disabled or unreadable. |

### 3.3 Daily40 (`server/risk/daily_adapter.py`, `daily40_source_inventory.py`, `pipeline.py`) Compatibility Notes
- `server/risk/daily_adapter.py:1-143` enforces `CONTRACT_VERSION = "v3_daily40_observed_v1"` across 40 `RAW_FEATURES` and **never guesses missing values**:
  - Requires `observation_complete`, `feature_contract_verified`, `sensor_coverage_verified`, `timezone_verified` all truthy (`True`/`1`), `missing_sensors_json == []`, and `journal_gap_detected == 0`.
  - Rejects `None`, negative values, `NaN`/`Inf`, ratios `> 1`, `weekend_activity not in (0, 1)`, **`interactive_duration_seconds > 86400`**, and subset violations (`unique_pc_count <= successful_logons`, `file_delete_count <= file_access_count`, etc.).
- `server/risk/daily40_source_inventory.py:11-53` requires a **completed UTC day** (`target_date < today_utc`), reads `collector_events_v2 FINAL` when `collector_schema_version == 2`, and checks `usn-monitor` for `journal_gap_detected` and `daily_file_deletes_utc`.
- `server/risk/pipeline.py:12-47, 88` filters to `status in ("success", "critical")` (dropping `failed`/`unsupported`) and applies `FEATURE_ALIASES` (notably mapping `clipboard-monitor.clipboard_changes` -> `clipboard_copy_count`).

---

## 4. Step 3 Real-PC Readiness Gating Criteria & Collection Profile Guidance

### 4.1 Five Mandatory Pass/Fail Gates Before Starting Red-Team or Heavy-Benign Collection
CI Windows runners lack physical USB hotplug, real interactive WTS user sessions, fixed NTFS USN activity, live browser extensions, and installed mail clients. **Do not start red-team or heavy-benign dataset collection until all 5 gates pass on the target lab PC + staging/production server:**

| Gate | Requirement | Concrete Pass / Fail Criteria |
|---|---|---|
| **Gate 1: CI, Signing, App Control & Secret Hygiene** | Clean build, signed binaries, WDAC/AppLocker allowlisted, rotated secrets, TLS | 1. Agent CI `windows` + `secrets` jobs green (`clippy --locked`, unit tests, `live_collectors` incl. process-stop, `service_lifecycle.ps1`, `.gitleaks.toml`).<br>2. All 4 binaries (`insiedr-service.exe`, `insiedr-broker.exe`, `insiedr-updater.exe`, `insiedr_amsi.dll`) Authenticode-signed and WDAC/AppLocker-allowlisted with zero Windows Defender quarantine.<br>3. All leaked/dev keys rotated (`INSIEDR_AES_KEY` / `site.key`, DB/CH/Redis passwords, `INSIEDR_SECRET_KEY`, operator API key); HTTPS + `--tls-ca` active; `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false` verified in server env; PG retention >= campaign duration. |
| **Gate 2: Real-PC Install, Service & Broker Identity** | Clean package install, DPAPI sealing, active Session 1+ broker | 1. `install.bat --enrollment-token "<TOKEN>"` + `site.key` succeeds; `detect.ps1` & `status.bat` report healthy running `InsiEDR` service.<br>2. `insiedr-service.exe --version` == `2.1.0` and server `/api/v1/agents` reports `agent_version == "2.1.0"`.<br>3. `C:\ProgramData\InsiEDR\agent_config.json` stores `dpapi:*` sealed keys/tokens with restricted Administrators-only ACLs.<br>4. `InsiEDR-Broker` scheduled task runs inside active Console/RDP user session (`S-1-5-32-545`) and exchanges IPC with `insiedr-service`. |
| **Gate 3: `>= 1 Hour` Real-PC Soak & Reboot Stability** | Sustained runtime across `>= 20` sealed 180s windows + reboot recovery | 1. Continuous `>= 1 hour` run under desktop load emits `>= 20` sealed `window-summary` batches (`WINDOW_DURATION_SECS = 180`).<br>2. Service remains within Job Object CPU cap (<3% capped / <5% avg) and <300 MB working set.<br>3. OS reboot test confirms auto-start, incremented `record_agent_epoch`, and zero unrecovered SQLite spool backlog.<br>4. `sensor-health` reports `etw_active = true`, `coverage_gap = false`, zero unexplained `dropped_*` / `hub_lagged_events`. |
| **Gate 4: Real-PC Per-Sensor Schema v2 Verification** | Non-CI verification of every live OS/hardware sensor | 1. **Global Context**: Every record carries `record_schema_version = 2`, `agent_version = "2.1.0"`, non-empty `record_username`, non-null `record_session_id` (while interactive), `record_seq`, `record_agent_epoch`.<br>2. **`devices`**: Pre-attached USB yields `usb_connect_count = 0`; live plug/unplug triggers `usb_connect_count`/`usb_disconnect_count`, `ending_connected`, `present_devices[]`, `unauthorized_usb_detected`.<br>3. **`logon`**: Real `4624`/`4625`/`4634`/`4647` + WTS session yields `interactive_duration_seconds > 0` (proving `WTSINFOW_LOGON_TIME_OFFSET = 200` on real `wtsapi32.dll`), `logon_by_type`, and non-null `session_duration_avg` after logoff.<br>4. **`usn-monitor`**: Fixed NTFS `C:` yields `volumes_read >= 1`, `journal_gap_detected = false` post-baseline, and real delete increments `daily_file_deletes_utc` & non-null `file_delete_count`.<br>5. **`dns-monitor`**: `availability_status = "available"`, `etw_realtime_active = true`, `etw_dns_events_seen_total > 0`, `etw_dns_events_seen_window` non-null from sample >= 2.<br>6. **`email-monitor`**: `email_clients_installed` & `mail_network` populate; `outbound_monitoring_status` explicitly reflects connector presence.<br>7. **`network`**: `interface_bytes_covered = true`, `rx_bytes_delta`/`tx_bytes_delta` non-null, `connections_opened`/`closed` track live IPv4/IPv6 flows.<br>8. **`activity-monitor` & `clipboard-monitor`**: Broker IPC emits live interactive metrics (`is_user_active`, `clipboard_changes`), not Session 0 `unsupported`.<br>9. **`process-watcher`**: `etw_lifecycle_events.{started_count, stopped_count} > 0` with `process_guid`, `user_name`, `session_id`, `signature_status`, and `cmd_redacted`. |
| **Gate 5: Server Ingestion, Decryption & Export Round-Trip** | End-to-end encrypted ingestion and lossless dataset export | 1. `POST /api/v1/ingest/batch` returns HTTP `202` (`accepted_events == sent`, `rejected_events == 0`), zero `503 UndecryptableBatchError` or `CLOCK_AHEAD` warnings; `clickhouse_outbox` drains (`pending = 0`).<br>2. Authenticated (`senior_analyst`/`admin`/`auditor`) call to `/api/v1/export/training-dataset.json` & `.csv` returns decrypted `raw_logs` (NOT ciphertext envelope fallback) with `record_schema_version = 2` & `agent_version = "2.1.0"`.<br>3. `/api/v1/export/logs.json?include_payload=true` returns decrypted `payload_json`.<br>4. Campaign `egress_profile` (`"strict"` vs `"default"`) explicitly locked and documented prior to collection start. |

### 4.2 Campaign Guidance: `egress_profile = "strict"` vs `"default"`
- **`egress_profile = "strict"` (Production Package Default, `deploy/InsiEDR-Package/agent_config.json:13`)**:
  - Suppresses non-critical per-poll `event_view` streams; transmits 180s sealed `window-summary` batches (which aggregate counters, deltas, `latched_peaks`, `latched_flags`, `ending_gauges`, `source_health`, `means`, `usb`, and `evidence_refs` for all collectors) plus immediate `"critical"` events (`ioa-alerts`, triggered `decoy-monitor`, `memory-scanner` threats, suspicious `lsass-monitor`/`wmi-activity`).
  - **Use when**: Running production-equivalent fleet baselines, Daily40 rollup collection, or bandwidth/storage-constrained long benign campaigns.
- **`egress_profile = "default"`**:
  - Transmits **both** the 180s `window-summary` batches **and** per-poll `event_view::event_results` chunks (`<= 200` events/chunk) for all event-producing collectors (`process-watcher`, `network`, `dns-monitor`, `http`, `devices`, `logon`, `file-integrity-monitor`, `persistence-monitor`, `data-movement`, `print-monitor`, `named-pipe-monitor`, `driver-monitor`, `email-monitor` with connector, `lsass-monitor`, `wmi-activity`).
  - **Use when**: Collecting labeled red-team / heavy-benign datasets that require fine-grained per-process, per-connection, per-DNS-query, or per-file-transfer event rows in `raw_logs` for sequence/graph/event-level models. Verify PostgreSQL/ClickHouse disk retention before enabling across a multi-host lab.
