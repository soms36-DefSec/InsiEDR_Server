# InsiEDR Telemetry Feature Dictionary & Data Contract Specification

**Document Version**: 2.0 (`RECORD_SCHEMA_VERSION = 2` Production Data Contract; supersedes v1.0 simulation contract)  
**Agent Crate / Version**: `insiedr-agent` v`2.1.0` (`env!("CARGO_PKG_VERSION")`) | **Record Schema Version**: `2` (`src/protocol/payload.rs:11`)  
**Wire Batch Envelope**: `TelemetryBatch.schema_version = 1` / `TELEMETRY_SCHEMA = "insiedr.agent.telemetry.v1"`  
**Target Audience**: Machine Learning Engineers, Detection Engineers, Data Scientists, and Threat Researchers  
**Total Active Collector Feeds**: **25 Feeds** (`CollectorId::ALL` in `src/collectors/mod.rs:104-160`)  
**Companion Specifications**:
- [`InsiEDR_Server/docs/DATASET_HANDOFF_V2.md`](DATASET_HANDOFF_V2.md) — End-to-end server ingestion, protobuf codec caveats, encrypted export endpoints, and Step 3 readiness gates
- `InsiEDR-agent/docs/SCHEMA_V2_DATASET_HANDOFF.md` — Rust agent wire, context-stamping, `event_view`, and per-collector implementation reference

---

## 1. Executive Overview & Data Ingestion Contracts

### 1.1 Purpose of this Specification
This dictionary defines the official Schema v2 (`RECORD_SCHEMA_VERSION = 2`) data contract between the **InsiEDR Endpoint Agent** (Rust, `insiedr-agent` v`2.1.0`), the **Server Ingestion & Aggregation Pipeline** (`InsiEDR_Server` FastAPI / PostgreSQL / ClickHouse), and downstream **Machine Learning Consumers** (Tier 1: Domain Isolation Forests, Tier 2: XGBoost Scenario Classifier, Tier 3: RedRVFL Temporal Risk Predictor, and Daily40 `v3_daily40_observed_v1`).

To prevent label leakage, feature distortion, `null`-vs-`0.0` confusion, and double-counting during aggregation, every active collector feed (`4.1`–`4.25`) is cataloged with its exact JSON key names, types, units, collection cadence, nullability/omission semantics, `event_view` chunking behavior, Protobuf round-trip caveats, and operational status (`LIVE_AGENT`, `SERVER_DERIVED`, or historical `SYNTHETIC_ONLY`/`HARMONIZATION_DERIVED`).

### 1.2 Collection Cadences & `egress_profile` (`"strict"` vs `"default"`)
Source: `deploy/InsiEDR-Package/agent_config.json:9-13`, `src/bin/insiedr-service.rs:496-506, 702-715`, `src/core/window.rs`
- **Agent Polling Cadences** (replacing legacy v1 `~5 seconds` assumptions):
  - `collection_interval_secs = 60` (`Routine` collectors, e.g. `process-watcher`, `network`, `dns-monitor`, `usn-monitor`, `logon`, `short-Term_EDR_Feature`, `data-movement`, `print-monitor`, etc.)
  - `snapshot_interval_secs = 300` (`Inventory` collectors: `devices`, `http`, `persistence-monitor`, and `Memory` tier `memory-scanner`)
  - `window_interval_secs = 180` (`WINDOW_DURATION_SECS = 180` sealed `window-summary`)
  - `heartbeat_interval_secs = 180` (piggybacked on `TelemetryBatch`)
- **`egress_profile = "strict"` (Production Package Default)**:
  - Non-critical per-poll `event_view::event_results()` records are suppressed (`insiedr-service.rs:500`). The server receives **180-second `window-summary` batches** (folding all 23 registered collectors + `ioa-alerts`) plus **immediate `"critical"` event batches** (`ioa-alerts`, triggered `decoy-monitor`, `memory-scanner` threats, suspicious `lsass-monitor`/`wmi-activity`).
- **`egress_profile = "default"`**:
  - Emits both the 180-second `window-summary` batches **and** per-poll `event_view` chunks (`<= 200` normalized events per chunk; scalar counters on chunk `0` only; `BULK_KEYS` stripped). Non-event collectors (`usn-monitor`, `activity-monitor`, `clipboard-monitor`, `keystroke-collector`, `short-Term_EDR_Feature`, `sensor-health`, and quiet polls) return `0` items from `event_view` and travel solely inside `window-summary`.

### 1.3 Export Endpoints & Legacy `collector-dataset.csv` Caveat
- **Canonical Encrypted-at-Rest Endpoints** (require `exports:read` permission held by `senior_analyst`, `admin`, `auditor`; excluded from `soc_viewer`/`soc_analyst`):
  - `GET /api/v1/export/training-dataset.json` (NDJSON) and `.csv` — Streams decrypted payloads from `raw_payloads.encrypted_envelope_json` with frozen pagination (`_freeze_export_window` + `seen` deduplication). **Use `raw_logs` as the authoritative source.**
  - `GET /api/v1/export/training-dataset.xlsx` — Capped at `50,000` rows, truncates cells at `32,767` chars, and coerces `None`/missing keys in `Tabular_Feature_Matrix` to **`0.0`** (`export.py:687-689`).
  - `GET /api/v1/export/logs.json?include_payload=true` — Decrypts envelopes via `export_engine._attach_decrypted`.
- **CRITICAL: `/api/v1/export/collector-dataset.csv` Yields Empty Payloads Under `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false`**:
  - `storage.list_collector_results()` (`server/storage/postgres_storage.py:1395`) hardcodes `"encrypted_envelope_json": None`, while `collector_results.payload_json` is `NULL` when plaintext payload storage is disabled (`postgres_storage.py:760`).
  - **Legacy Allowlist Note (`server/api/export.py:1525-1569`)**: `KNOWN_COLLECTOR_FEATURES` inside `export.py` still declares legacy v1/synthetic column names (`flight_time_mean`, `hold_time_mean`, `usb_events`, `mass_storage_connected`, `pci_devices`, `modification_count`, `creation_count`, `deletion_count`, `total_processes`, `unsigned_executables`, `run_key_count`) for the deprecated `collector-dataset.csv` endpoint. Do not rely on `KNOWN_COLLECTOR_FEATURES` as a Schema v2 contract.
- **`_extract_parameters` Flattening Collision (`export.py:525-573`)**: Iterates all collectors regardless of `status`, flattens up to 3 nested dict levels without unrolling lists, and uses `features.setdefault(key, value)` — so the **first collector in `collectors[]` wins on shared keys** (`record_*`, `event_count`, `coverage_status`, `events`, etc.).

---

## 2. Global Schema v2 Envelope & Provenance Contract

### 2.1 Batch & Per-Event Envelope Fields (`TelemetryBatch`, `TelemetryEvent`, `CollectorResult`)
Wire batch headers carry `TelemetryBatch.schema_version = 1` / `EventHeader.schema_version = 1` (`models.py:95`, `codec.py:421`), while Schema v2 (`record_schema_version = 2`) is stamped inside each record's `payload` object:

| Field Name | Type | Location | Semantics & Nullability |
|---|---|---|---|
| `` `payload_id` `` / `` `batch_id` `` | `string` (UUID v4) | Batch root | Unique batch identifier. |
| `` `agent_id` `` / `` `endpoint_id` `` | `string` | Batch root | Configured endpoint agent ID. |
| `` `agent_epoch` `` | `string` (UUID v4) | Batch root | SQLite spool epoch UUID (`agent_meta`). |
| `` `sequence_start` `` / `` `sequence_end` `` | `int` (`u64`) | Batch root | Monotonic per-event sequence bounds within `agent_epoch`. |
| `` `priority` `` | `string` | Batch / Event | `"critical"` \| `"normal"` \| `"background"`. |
| `` `hostname` `` | `string` | Batch / Collector | Endpoint hostname from `config.hostname`. |
| `` `username` `` | `string` | Batch root | Active console username or `config.username` / `"SYSTEM"` fallback. |
| `` `collected_at` `` | `string` (RFC 3339 millis UTC) | Batch / Collector | Collection timestamp (`YYYY-MM-DDTHH:MM:SS.sssZ`). |
| `` `id` `` / `` `event_id` `` | `string` (UUID v4) | Collector / Event | Stable per-event UUID preserved across retries. |
| `` `collector` `` / `` `event_type` `` | `string` | Collector / Event | Canonical `CollectorId::as_str()` (e.g. `"short-Term_EDR_Feature"`). |
| `` `event_action` `` | `string` | Event / Injected | `"collected"`, `"failed"`, `"unsupported"`, or normalized action (e.g. `"dns_query"`, `"ioa_alert"`, `"lsass_access"`). |
| `` `sequence` `` | `int` (`u64`) | Event / Injected | Event sequence number inside batch. |
| `` `status` `` | `string` | Collector / Event | **`"success"` \| `"critical"` \| `"failed"` \| `"unsupported"`**. Note: `pipeline.py:88` drops `"failed"` & `"unsupported"`; `_extract_parameters` includes all statuses. |
| `` `quality` `` | `object` (`QualityFlags`) | Collector / Event | `{ "exact": bool, "partial": bool, "elevated": bool, "heuristic": bool }`. Stripped from `clickhouse_outbox` when `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false`, preserved in `raw_logs`. |
| `` `feature_quality` `` | `dict[string, string]` | Collector / Event | Per-feature availability/provenance tags (e.g., `{"keystroke_timings": "policy_disabled"}`, `{"external_recipient_ratio": "unavailable"}`). |
| `` `error` `` | `object \| null` | Collector / Event | `{ "type": string, "message": string }` when collector failed. |

### 2.2 Stamped Schema v2 `record_*` Context Keys (Inside Every `payload` Object)
Stamped by `CollectorResult::stamp_record_context` (`.or_insert`) and `stamp_record_sequence` (`.insert`) in `src/protocol/payload.rs:87-106`:

| JSON Key | Type | Origin | Nullability / Exception |
|---|---|---|---|
| `` `record_username` `` | `string` | `get_active_console_username()` or `config.username` | Non-null on standard records; **omitted** on Strict control-only `sensor-health` fallback. |
| `` `record_session_id` `` | `int \| null` (`Option<u32>`) | `get_active_interactive_session()` | `null` when no interactive WTS session exists; **omitted** on Strict control-only `sensor-health` fallback. |
| `` `agent_version` `` | `string` | `env!("CARGO_PKG_VERSION")` (`"2.1.0"`) | Non-hardcoded invariant; **omitted** on Strict control-only `sensor-health` fallback. |
| `` `record_schema_version` `` | `int` (`u32`) | `RECORD_SCHEMA_VERSION` (`2`) | `2` on all Schema v2 records; **omitted** on Strict control-only `sensor-health` fallback. |
| `` `record_seq` `` | `int` (`u64`) | Durable SQLite spool counter | Present on **all** records including Strict control-only `sensor-health` fallback. |
| `` `record_agent_epoch` `` | `string` (UUID v4) | SQLite `agent_meta` | Present on **all** records; rotates if spool DB is recreated. |

> **Null Transmission & Protobuf Caveat**: `CollectorResult::prune_null_fields()` (`payload.rs:70-82`) is **never called** in production, so JSON `null`s travel explicitly on the wire. However, `server/proto/codec.py:123-128, 153-154, 203-206, 216-224` backfills Protobuf3 scalar defaults (`0`, `False`, `[]`) on `network`, `dns-monitor`, `persistence-monitor`, and `keystroke-collector` — always check `status`, `availability_status`, `etw_realtime_active`, `interface_bytes_covered`, and `feature_quality` rather than treating `0` as measured zero activity.

### 2.3 Legacy `collector-dataset.csv` Global Columns (Deprecated under Encrypted-at-Rest)
`collector-dataset.csv` (`export.py:1588`) emits base columns `["timestamp", "username", "hostname", "agent_id", "status"]` followed by `KNOWN_COLLECTOR_FEATURES` + dynamically discovered keys from the first `2,500` rows. Because `list_collector_results()` returns `"encrypted_envelope_json": None`, feature columns are blank when `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false`.

---

## 3. Operational Collection Status Taxonomy

To protect model training from shortcut learning and synthetic leakage, features are categorized by provenance:

1. **`LIVE_AGENT` (Real Sensor Telemetry)**:
   - Telemetry acquired natively from endpoint Windows OS APIs (ETW providers, Win32/WMI/WTS/IP Helper/Print/USN APIs, browser SQLite/extension IPC, hardware PnP).
   - Safe for unsupervised anomaly baselines and supervised training when `status in ("success", "critical")` and `feature_quality` / `availability_status` indicate availability.
2. **`SERVER_DERIVED` (Pipeline Feature Aggregation)**:
   - Rolling rates, baseline deviation vectors, and daily rollups calculated server-side (`BaselineEngine`, `RiskAggregator`, `server/risk/daily_adapter.py`). Valid for feature tables if computed strictly from past observations.
   - *(Note: In v1.0 of this document, several `LIVE_AGENT` daily/entropy/after-hours fields on `devices`, `file-integrity-monitor`, and `logon` were mislabeled `SERVER_DERIVED`. In Schema v2, the Rust agent computes and emits those directly.)*
3. **`SYNTHETIC_ONLY` (Legacy v1 Simulation Injections — Historical Reference)**:
   - Legacy v1 simulation-only fields (e.g., `http.post_requests`, `http.large_uploads`, `http.status_4xx_count`, `http.status_5xx_count`, `http.unusual_user_agents`) that are **not emitted by `insiedr-agent` v2.1.0**. Must be stripped if working with legacy `Dataset_Simulated/` archives.
4. **`HARMONIZATION_DERIVED` (Offline Candidate Adjustments — Historical Reference)**:
   - Features synthesized or clamped by offline research scripts (`Dataset_Simulated_Harmonized/`); not emitted by live `insiedr-agent` v2.1.0 or `InsiEDR_Server`.

---

## 4. Comprehensive Feature Dictionary by Collector (All 25 Feeds)

All 25 `CollectorId` variants from `src/collectors/mod.rs:104-160` are documented below using exact `CollectorId::as_str()` names.

---

### 4.1 `activity-monitor` (User Presence & Desktop Interaction)
*Source*: `src/collectors/activity.rs:35-141` | *Tier / Mode*: `Routine` / `Subscription` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Returns `[]` (folds into `window-summary`)

Three mutually exclusive runtime branches:
1. **Session 0 without active broker**: `status = "unsupported"`, `feature_quality = {"is_user_active": "unavailable", "user_idle_seconds": "unavailable"}`.
2. **Session 0 with active `insiedr-broker.exe` session(s)** (`session_context = "multi_session_broker"`).
3. **Interactive session** (`session_context = "interactive"`, or `status = "failed"` `Win32Error` with `{}` on `GetLastInputInfo` failure).

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Branch | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `is_user_active` `` | `bool` | User | Gauge | 60s (broker 2s) | **`user_idle_seconds < 300.0`** (or any active broker session) | Omitted in Session 0 w/o broker (`unsupported`) | `LIVE_AGENT` |
| `` `user_idle_seconds` `` | `float` [s] | User | Gauge | 60s (broker 2s) | Interactive idle time (2 decimals), or min `last_idle_seconds` across active broker sessions | Omitted in Session 0 w/o broker | `LIVE_AGENT` |
| `` `last_input_tick` `` | `int` (`u32`) [ms] | Host | Counter | Monotonic | Win32 `GetLastInputInfo(&plii)` `dwTime` | **Interactive branch only** | `LIVE_AGENT` |
| `` `active_seconds_delta` `` | `float` [s] | Host | Delta | 60s | Summed `active_ms_delta / 1000.0` across broker sessions | **Broker branch only** | `LIVE_AGENT` |
| `` `idle_seconds_delta` `` | `float` [s] | Host | Delta | 60s | Summed `idle_ms_delta / 1000.0` across broker sessions | **Broker branch only** | `LIVE_AGENT` |
| `` `active_broker_sessions` `` | `int` (`usize`) | Host | Gauge | Instantaneous | Count of active broker IPC sessions | **Broker branch only** | `LIVE_AGENT` |
| `` `sessions` `` | `list[object]` | Session | Inventory | 60s | Per-session `{session_id, username, session_type, is_user_active, user_idle_seconds, active_seconds_delta, idle_seconds_delta}` | **Broker branch only** | `LIVE_AGENT` |
| `` `activity_intervals` `` | `list[object]` | Session | Intervals | 60s | `ActivityInterval {start_ms: i64, end_ms: i64, active: bool}` | **Broker branch only** | `LIVE_AGENT` |
| `` `session_context` `` | `string` | Host | Enum | Instantaneous | `"interactive"`, `"multi_session_broker"`, or `"session_0_no_active_broker"` | Always present (excl. `Win32Error`) | `LIVE_AGENT` |
| `` `coverage_status` `` | `string` | Host | Enum | Instantaneous | `"unavailable"` | **Session 0 w/o broker only** | `LIVE_AGENT` |
| `` `reason` `` | `string` | Host | Text | Instantaneous | Unavailability explanation | **Session 0 w/o broker only** | `LIVE_AGENT` |

---

### 4.2 `clipboard-monitor` (Clipboard Sequence Delta — No-Content Policy)
*Source*: `src/collectors/clipboard.rs:49-139` | *Tier / Mode*: `Routine` / `Subscription` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Returns `[]` (folds into `window-summary`)

> **Renamed Field**: Agent emits **`clipboard_changes`** (NOT `clipboard_copy_count`). `server/risk/pipeline.py:34` aliases `clipboard-monitor.clipboard_changes` -> `clipboard_copy_count`. No clipboard text/bytes are ever read.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Branch | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `clipboard_changes` `` | `int` (`u32`/`u64`) | Host | Delta | 60s | Sequence increments (`GetClipboardSequenceNumber()` delta, incl. clears); `0` on first sample | Omitted in Session 0 w/o broker (`unsupported`) | `LIVE_AGENT` |
| `` `clipboard_sequence` `` | `int` (`u32`) | Host | Monotonic | Cumulative | Win32 `GetClipboardSequenceNumber()` | **Interactive branch only** (omitted in broker mode) | `LIVE_AGENT` |
| `` `includes_clear_events` `` | `bool` | Host | Flag | Static | Always `true` | Present in interactive & broker branches | `LIVE_AGENT` |
| `` `monitor_active` `` | `bool` | Host | Health | Instantaneous | Always `true` when active | Omitted in Session 0 w/o broker | `LIVE_AGENT` |
| `` `session_context` `` | `string` | Host | Enum | Instantaneous | `"interactive"`, `"multi_session_broker"`, or `"session_0_no_active_broker"` | Always present | `LIVE_AGENT` |
| `` `active_broker_sessions` `` | `int` (`usize`) | Host | Gauge | Instantaneous | Count of active broker IPC sessions | **Broker branch only** | `LIVE_AGENT` |
| `` `sessions` `` | `list[object]` | Session | Inventory | 60s | `{session_id, username, session_type, clipboard_changes, foreground_app: string \| null}` | **Broker branch only** | `LIVE_AGENT` |
| `` `coverage_status` `` | `string` | Host | Enum | Instantaneous | `"unavailable"` | **Session 0 w/o broker only** | `LIVE_AGENT` |
| `` `reason` `` | `string` | Host | Text | Instantaneous | Unavailability explanation | **Session 0 w/o broker only** | `LIVE_AGENT` |

---

### 4.3 `decoy-monitor` (Canary Honeytoken Deception Traps)
*Source*: `src/collectors/decoy.rs:67-202` | *Tier / Mode*: `Routine` / `Poll` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Emits whole `metrics` as 1 event ONLY when `threat_triggered == true && occurrence_count <= 1`; `status = "critical"` when triggered, else `"success"`

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Reset | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `event_id` `` | `string \| null` | Event | UUID | Instantaneous | New UUID v4 when `threat_triggered == true` | `null` when intact | `LIVE_AGENT` |
| `` `event_time` `` | `string \| null` | Event | Timestamp | Instantaneous | Decoy file mtime (or `now`) RFC 3339 millis | `null` when intact | `LIVE_AGENT` |
| `` `monitored_decoys` `` | `list[string]` | Host | Inventory | Static | Array of planted decoy file paths (e.g. `["C:\\Users\\Public\\Admin_Passwords.xlsx"]`) | Non-nullable (`Vec<String>`, not `int`) | `LIVE_AGENT` |
| `` `threat_triggered` `` | `bool` | Host | Alert | 60s | True on post-baseline delete, oversize (`> 64 KiB`), content mismatch, lock, metadata error, or creation failure | `false` when intact | `LIVE_AGENT` |
| `` `decoy_access_count` `` | `int` (`u8`) | Host | Gauge | 60s | `1` if `threat_triggered`, else `0` | `0` | `LIVE_AGENT` |
| `` `trigger_reason` `` | `string` | Host | Enum | 60s | `"intact"`, `"deleted_tamper"`, `"oversized_tamper"`, `"content_modified"`, `"exclusive_lock_tamper"`, `"metadata_inaccessible"`, `"creation_blocked_or_missing"` | `"intact"` | `LIVE_AGENT` |
| `` `events_recorded` `` | `int` (`u8`) | Host | Gauge | 60s | `1` if `threat_triggered`, else `0` (**`int` `0`/`1`, NOT `bool`**) | `0` | `LIVE_AGENT` |
| `` `occurrence_count` `` | `int` (`u64`) | Host | Counter | Incident | Consecutive polls the active incident stayed open | `0` when `incident_state == "none"` | `LIVE_AGENT` |
| `` `first_seen_at` `` | `string \| null` | Incident | Timestamp | Incident | First trigger RFC 3339 millis | `null` when `"none"` | `LIVE_AGENT` |
| `` `last_seen_at` `` | `string \| null` | Incident | Timestamp | Incident | Latest trigger RFC 3339 millis | `null` when `"none"` | `LIVE_AGENT` |
| `` `incident_id` `` | `string \| null` | Incident | ID | Incident | `"decoy-<uuid>"` while `"open"` or on `"resolved"` transition | `null` when `"none"` | `LIVE_AGENT` |
| `` `incident_state` `` | `string` | Incident | Enum | 60s | `"open"`, `"resolved"`, `"none"`, or `"unknown"` | `"none"` | `LIVE_AGENT` |
| `` `severity` `` | `int` (`u8`) | Incident | Score | 60s | `90` if `threat_triggered`, else `0` | `0` | `LIVE_AGENT` |
| `` `affected_object` `` | `string` | Host | Path | Static | Monitored decoy file path | Non-nullable | `LIVE_AGENT` |
| `` `current_size` `` | `int` (`u64`) [bytes] | Host | Gauge | 60s | Decoy file byte length | `0` if missing/inaccessible | `LIVE_AGENT` |

---

### 4.4 `devices` (Removable Storage & USB Monitor)
*Source*: `src/collectors/usb_devices.rs:161-220, 1351-1420` | *Tier / Mode*: `Inventory` / `Subscription` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Extracts `events` into `events[]`; strips `events` and `present_devices`

> All daily/after-hours USB fields are **`LIVE_AGENT`** (emitted natively by `usb_devices.rs`, using local hour `!(7..19)` `[07:00, 19:00)`). Pre-attached USB at startup yields `usb_connect_count = 0` (`StartupPresent` only).

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Reset | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `usb_devices_count` `` | `int` (`usize`) | Host | Gauge | 300s / PnP | Currently connected physical USB storage devices (`present.len()`) | `0` | `LIVE_AGENT` |
| `` `distinct_usb_devices` `` | `int` (`usize`) | Host | Gauge | 300s / PnP | Same as `present.len()` | `0` | `LIVE_AGENT` |
| `` `usb_connect_count` `` | `float` (`f64`) | Host | Delta | Interval | `UsbEventAction::Arrival` count (excludes `StartupPresent` & `VolumeMount`) | `0.0` | `LIVE_AGENT` |
| `` `usb_disconnect_count` `` | `float` (`f64`) | Host | Delta | Interval | `UsbEventAction::Removal` count | `0.0` | `LIVE_AGENT` |
| `` `ending_connected` `` | `int \| null` (`Option<usize>`) | Host | Gauge | Interval | `present.len()` when `healthy == true` | **`null`** when PnP/IOCTL failed (`ending_state_known == false`) | `LIVE_AGENT` |
| `` `ending_state_known` `` | `bool` | Host | Health | Instantaneous | `healthy` (`true` unless `mark_source_unavailable`) | `false` on error | `LIVE_AGENT` |
| `` `after_hours_usb_usage` `` | `float` (`f64`) | Host | Delta | Interval | `Arrival`/`VolumeMount` events outside `[07:00, 19:00)` local time | `0.0` | `LIVE_AGENT` |
| `` `daily_device_connect_count` `` | `float` (`f64`) | Host | Delta | Interval | `arrivals as f64` | `0.0` | `LIVE_AGENT` |
| `` `daily_device_usage_flag` `` | `float` (`f64`) | Host | Flag | Interval | `1.0` if `!present.is_empty() \|\| arrivals > 0`, else `0.0` (**`float`, not `bool`**) | `0.0` | `LIVE_AGENT` |
| `` `first_usb_usage_time` `` | `int \| null` (`Option<u32>`) | Host | Hour `0..23` | Interval | Earliest local hour (`0..23`) of `Arrival`/`VolumeMount` in batch (**`int \| null`, not `string`**) | `null` if none | `LIVE_AGENT` |
| `` `usb_device_names` `` | `list[string]` | Host | Inventory | Instantaneous | List of `physical_device_id` (`USB:VID_...&PID_...:SERIAL`) (**`list[string]`, not semicolon string**) | `[]` | `LIVE_AGENT` |
| `` `present_devices` `` | `list[object]` | Host | Inventory | Instantaneous | `PhysicalUsbDevice` objects (`physical_device_id`, `device_number`, `vid`, `pid`, `serial_number`, `vendor`, `product`, `pnp_instance_id`, `volumes[]`, `trust`, `approved`, `present`, `mount_generation`, `correlation_id`, `first_seen_at`, `last_seen_at`); stripped by `event_view` | `[]` | `LIVE_AGENT` |
| `` `events` `` | `list[object]` | Event | Events | Interval | `UsbPnpEvent` objects (`event_id`, `event_time`, `action`, `physical_device_id`, `vid`, `pid`, `serial_number`, `vendor`, `product`, `volumes`, `filesystems`, `mount_generation`, `approved`, `trust_state`, `correlation_id`, `reason`); stripped by `event_view` | `[]` | `LIVE_AGENT` |
| `` `transitions_count` `` | `int` (`usize`) | Host | Delta | Interval | `arrivals + removals` | `0` | `LIVE_AGENT` |
| `` `unauthorized_usb_detected` `` | `bool` | Host | Alert | Instantaneous | True if any present device or non-unavailable event has `!approved` | `false` | `LIVE_AGENT` |
| `` `usbstor_registry_count` `` | `int \| null` (`Option<usize>`) | Host | Inventory | 300s | Count of `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` subkeys on inventory scans | **`null` on event-only ticks** | `LIVE_AGENT` |
| `` `coverage_error` `` | `string \| null` | Host | Text | Instantaneous | Last error message if source unavailable | `null` | `LIVE_AGENT` |

---

### 4.5 `dns-monitor` (DNS Client Resolution Telemetry)
*Source*: `src/collectors/dns.rs:27-135`, `src/collectors/mod.rs:503-512` | *Tier / Mode*: `Routine` / `Subscription` | *Proto*: `DnsEvent` | *`event_view`*: Extracts `recent_queries` into `events[]` (renaming `name`->`query_name`, `type`->`query_type`, `results`->`query_results`, setting `event_action="dns_query"`); strips `recent_queries`

> **Protobuf & First-Sample Caveats**: When ETW is inactive, `` `total_queries_captured` `` is `null` in JSON **but Protobuf `DnsEvent` decodes it as `0`** (`codec.py:154`). `` `etw_dns_events_seen_window` `` and `` `etw_dns_events_unparsed_window` `` are **`null` on the first sample after agent start** (`interval_delta`). Always inspect `` `etw_realtime_active` `` and `` `availability_status` ``.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Reset | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `total_queries_captured` `` | `int \| null` (`Option<usize>`) | Host | Delta | 60s | Drained ETW DNS queries | `null` when ETW inactive (**`0` after Protobuf decode!**) | `LIVE_AGENT` |
| `` `dns_failures_count` `` | `int \| null` (`Option<u64>`) | Host | Delta | 60s | Queries with `status != 0` | `null` when ETW inactive | `LIVE_AGENT` |
| `` `suspicious_queries_count` `` | `int \| null` (`Option<u64>`) | Host | Delta | 60s | Queries matching `.tk`, `.xyz`, `.top`, `.buzz`, `.onion`, `ngrok.io`, `localtunnel.me`, `duckdns.org`, `tunnel.me`, `chisel` | `null` when ETW inactive | `LIVE_AGENT` |
| `` `channel` `` | `string` | Host | Config | Static | `"Microsoft-Windows-DNS-Client (Real-Time ETW)"` or `"Microsoft-Windows-DNS-Client (Unavailable - ETW Inactive)"` | Non-nullable | `LIVE_AGENT` |
| `` `availability_status` `` | `string` | Host | Health | Instantaneous | `"available"` or `"unavailable"` | Non-nullable | `LIVE_AGENT` |
| `` `tunneling_detected` `` | `bool` | Host | Alert | 60s | `suspicious_queries_count > 0` | `false` when inactive | `LIVE_AGENT` |
| `` `etw_realtime_active` `` | `bool` | Host | Health | Instantaneous | `hub.is_dns_client_active()` | `false` when inactive | `LIVE_AGENT` |
| `` `etw_dns_events_seen_total` `` | `int` (`u64`) | Host | Monotonic | Cumulative | Total raw ETW DNS events seen by hub | **Omitted** when ETW inactive | `LIVE_AGENT` |
| `` `etw_dns_events_unparsed_total` `` | `int` (`u64`) | Host | Monotonic | Cumulative | Total unparsed ETW DNS events | **Omitted** when ETW inactive | `LIVE_AGENT` |
| `` `unique_domains_count` `` | `int` (`usize`) | Host | Gauge | 60s | Distinct domains in drained queries | **Omitted** when ETW inactive | `LIVE_AGENT` |
| `` `etw_dns_events_seen_window` `` | `int \| null` (`Option<u64>`) | Host | Delta | 60s | `interval_delta("dns.etw_events_seen", ...)` | **`null` on 1st sample**; **omitted** when ETW inactive | `LIVE_AGENT` |
| `` `etw_dns_events_unparsed_window` `` | `int \| null` (`Option<u64>`) | Host | Delta | 60s | `interval_delta("dns.etw_events_unparsed", ...)` | **`null` on 1st sample**; **omitted** when ETW inactive | `LIVE_AGENT` |
| `` `recent_queries` `` | `list[object]` | Event | Events | 60s | Up to 20,000 items (`event_id`, `timestamp`, `name`/`query_name`, `type`/`query_type`, `results`/`query_results`, `status`, `failed`, `pid`, `process_name`, `process_guid`, `user_name`, `session_id`, `suspicious`, `upload_established`); stripped by `event_view` | `[]` when inactive | `LIVE_AGENT` |

---

### 4.6 `driver-monitor` (Kernel Drivers & Module Integrity)
*Source*: `src/collectors/driver_monitor.rs:65-125` | *Tier / Mode*: `Routine` / `Poll` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Extracts `events` into `events[]`; strips `events` and `drivers_sample`. On `drivers.is_empty()`, emits `status = "failed"`, `error.type = "DriverEnumerationFailed"`, `metrics = {}`.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Cap | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `driver_count` `` | `int` (`usize`) | Host | Gauge | 60s | Loaded kernel driver count (`EnumDeviceDrivers()`, capped at 1024) | `{}` on failure | `LIVE_AGENT` |
| `` `running_drivers` `` | `int` (`usize`) | Host | Gauge | 60s | Alias of `driver_count` | `{}` on failure | `LIVE_AGENT` |
| `` `drivers_loaded` `` | `int` (`usize`) | Host | Delta | 60s | Newly loaded drivers since previous poll (`0` on first baseline poll) | `0` | `LIVE_AGENT` |
| `` `drivers_unloaded` `` | `int` (`usize`) | Host | Delta | 60s | Unloaded drivers since previous poll (`0` on first baseline poll) | `0` | `LIVE_AGENT` |
| `` `events` `` | `list[object]` | Event | Events | 60s | Up to 100 items (`event_id`, `action`: `"driver_loaded"`\|`"driver_unloaded"`, `driver_name`, `observed_at`); stripped by `event_view` | `[]` | `LIVE_AGENT` |
| `` `drivers_sample` `` | `list[string]` | Host | Inventory | Instantaneous | First 50 driver base filenames (**`list[string]`, NOT semicolon string**); stripped by `event_view` | `[]` | `LIVE_AGENT` |

---

### 4.7 `email-monitor` (Messaging & Outbound Attachment Monitor)
*Source*: `src/collectors/email.rs:85-345` | *Tier / Mode*: `Routine` / `Poll` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Extracts `events` when `C:\ProgramData\InsiEDR\mail_audit.jsonl` connector is readable; otherwise returns `[]`

> **Removed / Unemitted v1 Fields**: `monitor_active` was removed (replaced by `coverage_status` + `outbound_monitoring_status`). `external_recipient_ratio` is **NOT emitted in JSON metrics** (only recorded in `feature_quality["external_recipient_ratio"] = "unavailable"` when no connector exists).

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Branch | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `email_clients_installed` `` | `list[string]` | Host | Inventory | 60s | Sorted detected clients (`"Outlook"`, `"New Outlook"`, `"Thunderbird"`, `"eM Client"`) (**`list[string]`, NOT `int`**) | `[]` | `LIVE_AGENT` |
| `` `coverage_status` `` | `string` | Host | Health | Instantaneous | `"available"` (connector readable) or `"partial"` (no connector) | Non-nullable | `LIVE_AGENT` |
| `` `outbound_monitoring_status` `` | `string` | Host | Health | Instantaneous | `"available"` or `"unavailable"` | Non-nullable | `LIVE_AGENT` |
| `` `confirmed_sends` `` | `int` (`u64`) | Host | Delta | 60s | Confirmed outbound messages from `mail_audit.jsonl` | **Present only when `outbound_monitoring_status == "available"`** | `LIVE_AGENT` |
| `` `outbound_attachment_count` `` | `int` (`u64`) | Host | Delta | 60s | Count of attachments in sent outbound messages | **Present only when `"available"`** (`feature_quality` marks `"unavailable"` otherwise) | `LIVE_AGENT` |
| `` `events` `` | `list[object]` | Event | Events | 60s | Up to 200 JSONL connector entries enriched with `tenant_class`; stripped by `event_view` | **Present only when `"available"`** | `LIVE_AGENT` |
| `` `reason` `` | `string` | Host | Text | Instantaneous | Reason outbound connector is unavailable | **Present only when `"unavailable"`** | `LIVE_AGENT` |
| `` `mail_network` `` | `object` | Host | Network | 60s | `{mail_client_connections: u64, mail_client_external_connections: u64, smtp_connections: u64, smtp_external_connections: u64, smtp_processes: list[str], network_observation_status: "observed"\|"unavailable"}` | Always present | `LIVE_AGENT` |

---

### 4.8 `file-integrity-monitor` (Watched Critical File Hashing & Diffing)
*Source*: `src/collectors/file_integrity.rs:72-253` | *Tier / Mode*: `Routine` / `Poll` | *Proto*: `FileEvent` | *`event_view`*: Extracts `integrity_events` filtered to `op != "AUDIT"` (`CREATED`/`MODIFIED`/`DELETED`); strips `integrity_events`

> **Removed / Legacy v1 Keys**: `file_create_count`, `file_delete_count`, `file_modify_count`, `file_rename_count`, `mass_deletion_suspected`, `rapid_file_operations`, `ransomware_entropy_suspected`, and `staging_directory_access` are **NOT emitted by `file_integrity.rs`**. Real filesystem delete counts come from `usn-monitor` (`4.19`) and `data-movement` (`4.24`). All `daily_*` fields below are `LIVE_AGENT`.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Cap | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `file_access_count` `` | `float` (`f64`) | Host | Gauge | 60s | Audited tracked files (`hosts` + up to 20 Documents per up to 4 profiles, max 500) | `0.0` | `LIVE_AGENT` |
| `` `daily_unique_filename_count` `` | `float` (`f64`) | Host | Gauge | 60s | Alias of `file_access_count` | `0.0` | `LIVE_AGENT` |
| `` `daily_new_filename_count` `` | `float` (`f64`) | Host | Delta | 60s | `files_added as f64` (`0.0` on first baseline poll) | `0.0` | `LIVE_AGENT` |
| `` `daily_file_access_entropy` `` | `float \| null` (`Option<f64>`) | Host | Entropy | 60s | Shannon entropy of audited file extensions (3 decimals) | **`null`** if `audited_count == 0` | `LIVE_AGENT` |
| `` `files_modified` `` | `int` (`usize`) | Host | Delta | 60s | SHA-256 hash changes vs previous scan (`0` on first scan) | `0` | `LIVE_AGENT` |
| `` `files_added` `` | `int` (`usize`) | Host | Delta | 60s | Newly created tracked files since previous scan (`0` on first scan) | `0` | `LIVE_AGENT` |
| `` `files_deleted` `` | `int` (`usize`) | Host | Delta | 60s | Previously tracked files no longer present (`0` on first scan) | `0` | `LIVE_AGENT` |
| `` `event_count` `` | `int` (`usize`) | Host | Gauge | 60s | `audited_count` | `0` | `LIVE_AGENT` |
| `` `hash_scope` `` | `string` | Host | Config | Static | `"first_1_mib"` | Constant | `LIVE_AGENT` |
| `` `monitor_active` `` | `bool` | Host | Health | Static | Always `true` | `true` | `LIVE_AGENT` |
| `` `integrity_events` `` | `list[object]` | Event | Events | 60s | Dynamic list (up to ~81 `AUDIT` + diff `CREATED`/`MODIFIED`/`DELETED`, NOT fixed 10 slots); stripped by `event_view` (`op != "AUDIT"`). Fields: `event_id`, `path`, `op`, `sha256` (omitted on `DELETED`), `old_sha256` (only `MODIFIED`), `target_type` (only `AUDIT`), `event_time` (`CREATED`/`MODIFIED`), `observed_at` (`CREATED`/`MODIFIED`/`DELETED`) | `[]` | `LIVE_AGENT` |

---

### 4.9 `http` (Browser History & Managed Browser Extension Activity)
*Source*: `src/collectors/browser_history.rs:15-28, 191-221, 489-603` | *Tier / Mode*: `Inventory` / `Poll` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Extracts `extension_events` + `visit_events` into `events[]`; strips both

> **Schema v2 Updates**: Scans Chromium (`Chrome`, `Edge`, `Brave`) and `Firefox` history DBs across `C:\Users\*`. `cloud_storage_uploads` is no longer stubbed to `0`; it uses the managed browser extension IPC (`browser_extension_status`). `visit_events` strips URL paths/queries to `destination_domain` only.  
> **Legacy v1 `SYNTHETIC_ONLY` Keys (Not Emitted by v2.1.0 Agent)**: `post_requests`, `large_uploads`, `status_4xx_count`, `status_5xx_count`, `unusual_user_agents` remain absent from live agent output.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Cap | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `http_count` `` | `float` (`f64`) | Host | Delta | 300s (cursor) | Newly visited URLs across scanned browser SQLite DBs since cursor | `0.0` (Do NOT sum aliases) | `LIVE_AGENT` |
| `` `daily_http_request_count` `` | `float` (`f64`) | Host | Delta | 300s | Alias of `http_count` | `0.0` | `LIVE_AGENT` |
| `` `http_request_count` `` | `float` (`f64`) | Host | Delta | 300s | Alias of `http_count` | `0.0` | `LIVE_AGENT` |
| `` `url_access_count` `` | `int` (`usize`) | Host | Delta | 300s | `all_urls.len()` | `0` | `LIVE_AGENT` |
| `` `unique_url_count` `` | `float` (`f64`) | Host | Gauge | 300s | Distinct URLs in batch | `0.0` | `LIVE_AGENT` |
| `` `suspicious_url_count` `` | `float` (`f64`) | Host | Delta | 300s | Domains ending in `.ru`, `.cn`, `.tk`, `.xyz`, `.top`, `.pw` | `0.0` | `LIVE_AGENT` |
| `` `watchlisted_domain_hits` `` | `int` (`usize`) | Host | Delta | 300s | Same as `suspicious_url_count` (`usize`) | `0` | `LIVE_AGENT` |
| `` `file_sharing_site_visits` `` | `float` (`f64`) | Host | Delta | 300s | Domains containing `drive.google`, `onedrive`, `dropbox`, `mega.nz`, `wetransfer`, `box.com` | `0.0` | `LIVE_AGENT` |
| `` `file_sharing_visit_count` `` | `float` (`f64`) | Host | Delta | 300s | Alias of `file_sharing_site_visits` | `0.0` | `LIVE_AGENT` |
| `` `job_search_site_visits` `` | `float` (`f64`) | Host | Delta | 300s | Domains containing `linkedin`, `indeed`, `glassdoor`, `monster`, `naukri`, `jobsite` | `0.0` | `LIVE_AGENT` |
| `` `corporate_domain_visits` `` | `float` (`f64`) | Host | Delta | 300s | Visits classified `"corporate"` via `config.corporate_domains` | `0.0` | `LIVE_AGENT` |
| `` `http_after_hours` `` | `float \| null` (`Option<f64>`) | Host | Delta | 300s | Visits outside `[07:00, 19:00)` local time | **`null`** if `profiles_scanned == 0` | `LIVE_AGENT` |
| `` `daily_unique_domain_count` `` | `float` (`f64`) | Host | Gauge | 300s | Distinct domains in batch | `0.0` | `LIVE_AGENT` |
| `` `unique_domain_count` `` | `float` (`f64`) | Host | Gauge | 300s | Alias of `daily_unique_domain_count` | `0.0` | `LIVE_AGENT` |
| `` `daily_new_domain_count` `` | `float \| null` (`Option<f64>`) | Host | Delta | Since start | Domains not seen since agent start | **`null`** if `profiles_scanned == 0` | `LIVE_AGENT` |
| `` `new_domain_count` `` | `float \| null` (`Option<f64>`) | Host | Delta | Since start | Alias of `daily_new_domain_count` | **`null`** if `profiles_scanned == 0` | `LIVE_AGENT` |
| `` `daily_domain_access_entropy` `` | `float` (`f64`) [bits] | Host | Entropy | 300s | Shannon entropy of domain frequencies (3 decimals) | `0.0` | `LIVE_AGENT` |
| `` `domain_access_entropy` `` | `float` (`f64`) [bits] | Host | Entropy | 300s | Alias of `daily_domain_access_entropy` | `0.0` | `LIVE_AGENT` |
| `` `domain_entropy` `` | `float` (`f64`) [bits] | Host | Entropy | 300s | Alias of `daily_domain_access_entropy` | `0.0` | `LIVE_AGENT` |
| `` `daily_external_domain_ratio` `` | `float` (`f64`) | Host | Ratio `[0,1]` | 300s | Non-local (`127.`, `192.168.`, `10.`, `localhost`) fraction (3 decimals) | `0.0` | `LIVE_AGENT` |
| `` `external_domain_ratio` `` | `float` (`f64`) | Host | Ratio `[0,1]` | 300s | Alias of `daily_external_domain_ratio` | `0.0` | `LIVE_AGENT` |
| `` `external_url_ratio` `` | `float` (`f64`) | Host | Ratio `[0,1]` | 300s | Alias of `daily_external_domain_ratio` | `0.0` | `LIVE_AGENT` |
| `` `profiles_scanned` `` | `int` (`usize`) | Host | Health | 300s | Browser SQLite DBs successfully opened/queried | `0` | `LIVE_AGENT` |
| `` `browser_db_found` `` | `bool` | Host | Health | 300s | `profiles_scanned > 0` | `false` | `LIVE_AGENT` |
| `` `browser_extension_status` `` | `string` | Host | Health | 300s | `"available"` (extension seen within 300s or pending) or `"unavailable"` | Non-nullable | `LIVE_AGENT` |
| `` `browser_upload_attempts` `` | `int \| null` (`Option<usize>`) | Host | Delta | Real-time | Extension `upload_attempt` events | **`null`** if extension unavailable | `LIVE_AGENT` |
| `` `cloud_storage_uploads` `` | `int \| null` (`Option<usize>`) | Host | Delta | Real-time | Extension `confirmed_upload` events | **`null`** if extension unavailable | `LIVE_AGENT` |
| `` `browser_paste_events` `` | `int \| null` (`Option<usize>`) | Host | Delta | Real-time | Extension `paste` events | **`null`** if extension unavailable | `LIVE_AGENT` |
| `` `visit_events` `` | `list[object]` | Event | Events | 300s | Up to 500 `file_sharing`/`suspicious_domain` visits (`event_id`, `event_time`, `action`, `destination_domain` host-only, `category`, `browser`, `user_name`); stripped by `event_view` | `[]` | `LIVE_AGENT` |
| `` `extension_events` `` | `list[object]` | Event | Events | Real-time | `BrowserExtensionEvent` (`event_id`, `timestamp`, `session_id`, `user_name`, `browser`, `action`, `destination_domain`, `account_tenant`, `tenant_class`, `file_name`, `size_bytes`, `outcome`); stripped by `event_view` | `[]` | `LIVE_AGENT` |

---

### 4.10 `keystroke-collector` (Keystroke Dynamics — Policy-Gated, No Text Content)
*Source*: `src/collectors/keystroke_biometrics.rs:305-432` | *Tier / Mode*: `Routine` / `Subscription` | *Proto*: `KeystrokeDynamics` | *`event_view`*: Returns `[]` (folds into `window-summary`)

> **Policy-Disabled Default & Protobuf Caveat**: `keystroke_biometrics_enabled` defaults to `false` (`config.rs:418`), emitting `status = "unsupported"`, `feature_quality = {"keystroke_timings": "policy_disabled"}`, and only `` `coverage_status` `` (`"policy_disabled"`), `` `policy_enabled` `` (`false`), and `` `reason` `` (`string`). **Caveat:** `server/proto/codec.py:216-224` backfills `0.0`/`0`/`[]` for the scalar fields below on Protobuf decode — always verify `status != "unsupported"` and `policy_enabled == true`.  
> **Removed v1 Keys**: `backspace_rate`, `digraph_latency`, `error_rate`, `typing_speed_wpm` are **NOT emitted**.

| Field Name (Enabled Path) | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Cap | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `session_id` `` | `int` (`u32`) | User | Identifier | Instantaneous | Primary WTS session ID | **Omitted** in empty fallback; omitted in disabled path | `LIVE_AGENT` |
| `` `active_user` `` | `string` | User | Identifier | Instantaneous | Primary session partition user (or `"SYSTEM"` fallback) | Non-nullable when enabled | `LIVE_AGENT` |
| `` `keystroke_timings` `` | `list[[float, float]]` | User | Pairs | 60s | Up to 2000 `[dwell_ms, flight_ms]` pairs rounded 0.01ms (`1..=500`ms dwell, `0..=2000`ms flight) | `[]` when idle | `LIVE_AGENT` |
| `` `mean_dwell_time_ms` `` | `float` [ms] | User | Metric | 60s | Mean dwell time (2 decimals) | `0.0` if empty | `LIVE_AGENT` |
| `` `std_dwell_time_ms` `` | `float` [ms] | User | Metric | 60s | Population std dev of dwell | `0.0` if `< 2` samples | `LIVE_AGENT` |
| `` `mean_flight_time_ms` `` | `float` [ms] | User | Metric | 60s | Mean flight time | `0.0` if empty | `LIVE_AGENT` |
| `` `std_flight_time_ms` `` | `float` [ms] | User | Metric | 60s | Population std dev of flight | `0.0` if `< 2` samples | `LIVE_AGENT` |
| `` `typing_speed_cpm` `` | `float` [cpm] | User | Rate | 60s | `60_000.0 / mean_flight_time_ms` (1 decimal) | `0.0` if `mean_flight <= 0.0` | `LIVE_AGENT` |
| `` `backspace_ratio` `` | `float` | User | Ratio `[0,1]` | 60s | `backspace_count / total_keys_sampled` (3 decimals) | `0.0` if `0` keys | `LIVE_AGENT` |
| `` `backspace_count` `` | `int` (`u32`) | User | Delta | 60s | `VK_BACK` count in interval | `0` | `LIVE_AGENT` |
| `` `total_keys_sampled` `` | `int` (`u32`) | User | Delta | 60s | Total keydowns sampled in interval | `0` | `LIVE_AGENT` |
| `` `dwell_sample_count` `` | `int` (`usize`) | User | Gauge | 60s | `completed_pairs.len()` | `0` | `LIVE_AGENT` |
| `` `flight_sample_count` `` | `int` (`usize`) | User | Gauge | 60s | `completed_pairs.len()` | `0` | `LIVE_AGENT` |
| `` `sessions` `` | `list[object]` | Session | Per-session | 60s | Array of per-`(session_id, active_user)` objects carrying all 13 keys above | `[]` | `LIVE_AGENT` |

---

### 4.11 `logon` (Authentication & WTS Session Lifecycle)
*Source*: `src/collectors/logon.rs:508-823`, `src/core/session.rs:94-128` | *Tier / Mode*: `Routine` / `Replay` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Extracts `recent_events` into `events[]`; strips `recent_events`

> **Schema v2 Corrections**: All `daily_*`, entropy, `first_logon_time`/`last_logoff_time` (`int` hour `0..23`, NOT timestamp strings), and `after_hours_logon` (`!(7..19)` `[07:00, 19:00)`) are **`LIVE_AGENT`**. `logon_type` scalar was replaced by `logon_by_type` dict. `interactive_duration_seconds` sums active WTS sessions via `WTSINFOW_LOGON_TIME_OFFSET = 200` on both available and unavailable Security log paths.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Unavailable | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `logon_count` `` | `float \| null` | Host | Delta | 60s | Successful EID `4624` count (`as f64`) | `null` when Security log unavailable | `LIVE_AGENT` |
| `` `logoff_count` `` | `float \| null` | Host | Delta | 60s | EID `4634 + 4647` count (`as f64`) | `null` when unavailable | `LIVE_AGENT` |
| `` `successful_logons` `` | `int \| null` (`u32`) | Host | Delta | 60s | EID `4624` count | `null` when unavailable | `LIVE_AGENT` |
| `` `failed_logons` `` | `int \| null` (`u32`) | Host | Delta | 60s | EID `4625` count | `null` when unavailable | `LIVE_AGENT` |
| `` `logon_by_type` `` | `dict[string, int]` | Host | Map | 60s | Keys: `interactive` (2), `network` (3), `batch` (4), `service` (5), `unlock` (7), `network_cleartext` (8), `new_credentials` (9), `rdp_remote_interactive` (10), `cached_interactive` (11), `other`, `failed_<label>` | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `unique_pc_count` `` | `float \| int` | Host | Gauge | 60s | Distinct workstation/source IPs in `4624` (`f64`), or `active_wts.len()` (`usize`) fallback | Non-null | `LIVE_AGENT` |
| `` `daily_unique_pc_count` `` | `float` | Host | Gauge | 60s | Same as `unique_pc_count` | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `after_hours_logon` `` | `float \| null` | Host | Delta | 60s | `4624` outside `[07:00, 19:00)` local time | `null` when unavailable | `LIVE_AGENT` |
| `` `daily_after_hours_logon_ratio` `` | `float` | Host | Ratio `[0,1]` | 60s | `after_hours_logon / successful_logons` (3 decimals) | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `after_hours_logon_ratio` `` | `float` | Host | Ratio `[0,1]` | 60s | Alias of `daily_after_hours_logon_ratio` | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `first_logon_time` `` | `int \| null` (`u32`) | Host | Hour `0..23` | 60s | Minimum local hour of `4624` in batch | `null` if none; **omitted** when unavailable | `LIVE_AGENT` |
| `` `last_logoff_time` `` | `int \| null` (`u32`) | Host | Hour `0..23` | 60s | Maximum local hour of `4634`/`4647` in batch | `null` if none; **omitted** when unavailable | `LIVE_AGENT` |
| `` `weekend_logon` `` | `float \| null` | Host | Delta | 60s | `4624` on Sat/Sun local time | `null` when unavailable | `LIVE_AGENT` |
| `` `weekend_activity` `` | `float` | Host | Delta | 60s | Alias of `weekend_logon` | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `daily_pc_access_entropy` `` | `float` [bits] | Host | Entropy | 60s | `log2(unique_pc_count)` if `> 1`, else `0.0` (3 decimals) | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `pc_access_entropy` `` | `float` [bits] | Host | Entropy | 60s | Alias of `daily_pc_access_entropy` | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `logon_entropy` `` | `float` [bits] | Host | Entropy | 60s | Alias of `daily_pc_access_entropy` | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `rdp_reconnects` `` | `int` (`u32`) | Host | Delta | 60s | EID `4778` count | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `rdp_disconnects` `` | `int` (`u32`) | Host | Delta | 60s | EID `4779` count | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `concurrent_sessions` `` | `int` (`usize`) | Host | Gauge | Instantaneous | Active non-Session-0 WTS sessions (`active_wts.len()`) | Always present | `LIVE_AGENT` |
| `` `session_starts` `` | `int` (`u64`) | Host | Delta | 60s | `wts_starts + rdp_reconnects` | Always present | `LIVE_AGENT` |
| `` `session_ends` `` | `int` (`u64`) | Host | Delta | 60s | `wts_ends + rdp_disconnects` | Always present | `LIVE_AGENT` |
| `` `active_sessions` `` | `list[object]` | Session | Inventory | Instantaneous | `{session_id: u32, username: str, session_type: "console"\|"rdp"\|"service"\|"unknown"}` | Always present | `LIVE_AGENT` |
| `` `security_log_status` `` | `string` | Host | Health | Instantaneous | `"available"` or `"unavailable"` | Always present | `LIVE_AGENT` |
| `` `security_log_error` `` | `string \| null` | Host | Text | Instantaneous | Error detail when Security log unavailable | **Unavailable path only** | `LIVE_AGENT` |
| `` `sessions_status` `` | `string` | Host | Health | Instantaneous | Always `"available"` | Always present | `LIVE_AGENT` |
| `` `security_log_gap_detected` `` | `bool` | Host | Health | 60s | True if Security EventLog cleared/reset/wrapped | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `security_log_gap_reason` `` | `string \| null` | Host | Text | 60s | Gap reason or `null` | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `security_log_cursor` `` | `int \| null` (`u32`) | Host | Cursor | 60s | Latest Security EventLog `RecordNumber` | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `failed_credential_validations` `` | `int \| null` (`u32`) | Host | Delta | 60s | EID `4776` with non-zero status | `null` when unavailable | `LIVE_AGENT` |
| `` `account_lockouts` `` | `int \| null` (`u32`) | Host | Delta | 60s | EID `4740` count | `null` when unavailable | `LIVE_AGENT` |
| `` `failed_logon_unique_users` `` | `int \| null` (`usize`) | Host | Gauge | 60s | Distinct lowercased usernames in `4625` & failed `4776` | `null` when unavailable | `LIVE_AGENT` |
| `` `failed_auth_total` `` | `int \| null` (`u32`) | Host | Delta | 60s | `failed_logons + failed_credential_validations` | `null` when unavailable | `LIVE_AGENT` |
| `` `event_count` `` | `int \| null` (`usize`) | Host | Delta | 60s | `sec.events.len()` | `null` when unavailable | `LIVE_AGENT` |
| `` `etw_lifecycle_events_started_count` `` | `int \| null` (`u32`) | Host | Delta | 60s | EID `4608` (system startup) count | `null` when unavailable | `LIVE_AGENT` |
| `` `etw_lifecycle_events_stopped_count` `` | `int \| null` (`u32`) | Host | Delta | 60s | EID `4609 + 1100 + 1102` count | `null` when unavailable | `LIVE_AGENT` |
| `` `interactive_duration_seconds` `` | `int` (`i64`) [s] | Session | Cumulative | Active session | Summed elapsed duration of active interactive WTS sessions (`WTSINFOW_LOGON_TIME_OFFSET = 200`) | Always present | `LIVE_AGENT` |
| `` `session_duration_avg` `` | `float \| null` [s] | Session | Metric | 60s | Mean duration of sessions that ended since previous poll | **`null` until a session ends** | `LIVE_AGENT` |
| `` `recent_events` `` | `list[object]` | Event | Events | 60s | Security log events (`event_id`, `event_time`, `action`, `win_event_id`, `record_number`, optional `logon_type`, `user_name`, `workstation`, `source_ip`, `src_ip`, `failure_status`); stripped by `event_view` | Omitted when unavailable | `LIVE_AGENT` |

---

### 4.12 `lsass-monitor` (Credential Access & LSASS SACL Monitoring)
*Source*: `src/collectors/lsass.rs:12-206` | *Tier / Mode*: `Routine` / `Replay` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Returns `[]` when `status == "unsupported"`; otherwise extracts `events[]` (renaming `source_process`->`process_name`, `actor_user`->`user_name`, `event_action="lsass_access"`)

> **Unavailable Path (`!sec.available || (findings.is_empty() && !INSIEDR_LSASS_SACL_AUDITING_ENABLED)`)**: Emits `status = "unsupported"`, `feature_quality = {"event_count": "unavailable", "credential_dumping_suspected": "unavailable"}`, and only `target_process`, `coverage_status: "unavailable"`, `reason`.  
> **Removed v1 Keys**: `handle_requests`, `memory_dump_attempts`, `mimikatz_signatures`, `suspicious_access_mask` (top-level) are **NOT emitted**.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Branch | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `target_process` `` | `string` | Process | Identifier | Static | `"lsass.exe"` | Always present | `LIVE_AGENT` |
| `` `coverage_status` `` | `string` | Process | Health | Instantaneous | `"available"` or `"unavailable"` | Always present | `LIVE_AGENT` |
| `` `event_count` `` | `int` (`usize`) | Process | Delta | 60s | `findings.len()` (EID `4656`/`4663` targeting LSASS) | **Omitted** when `status == "unsupported"` | `LIVE_AGENT` |
| `` `credential_dumping_suspected` `` | `bool` | Process | Alert | 60s | True if suspicious access mask observed (`status = "critical"`) | **Omitted** when `status == "unsupported"` | `LIVE_AGENT` |
| `` `severity` `` | `int` (`u8`) | Process | Score | 60s | `95` if suspected, `20` otherwise | **Omitted** when `status == "unsupported"` | `LIVE_AGENT` |
| `` `security_log_gap_detected` `` | `bool` | Host | Health | 60s | Security EventLog gap detected | **Omitted** when `status == "unsupported"` | `LIVE_AGENT` |
| `` `events` `` | `list[object]` | Event | Events | 60s | `LsassAccessFinding` (`event_id`, `event_time`, `incident_id`, `record_number`, `win_event_id`, `actor_user`, `source_process`, `target_object`, `access_mask`, `suspicious`); stripped by `event_view` | **Omitted** when `status == "unsupported"` | `LIVE_AGENT` |
| `` `reason` `` | `string` | Process | Text | Instantaneous | Unavailability explanation | **Present only when `status == "unsupported"`** | `LIVE_AGENT` |

---

### 4.13 `memory-scanner` (In-Memory Injection & Hollowed Modules)
*Source*: `src/collectors/memory_scanner.rs:223-380` | *Tier / Mode*: `Memory` / `Poll` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Extracts `sample_threats` filtered to `occurrence_count <= 1`; strips `sample_threats`; `status = "critical"` when `threats_detected == true`

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Cap | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `target_processes_scanned` `` | `int` (`usize`) | Host | Metric | 300s | High-risk candidate processes scanned (capped at `25`, `2000` regions each) | `0` | `LIVE_AGENT` |
| `` `skipped_inaccessible_processes` `` | `int` (`usize`) | Host | Health | 300s | Candidate processes where `OpenProcess` failed (e.g. PPL) | `0` | `LIVE_AGENT` |
| `` `scan_capped` `` | `bool` | Host | Flag | 300s | True if `candidates.len() > 25` | `false` | `LIVE_AGENT` |
| `` `threats_detected` `` | `bool` | Host | Alert | 300s | `!all_threats.is_empty()` | `false` | `LIVE_AGENT` |
| `` `unbacked_executable_regions` `` | `int` (`usize`) | Process | Gauge | 300s | Private executable regions without disk image or MZ/RWX classification | `0` | `LIVE_AGENT` |
| `` `reflective_pe_injections` `` | `int` (`usize`) | Process | Gauge | 300s | Private executable regions containing `"MZ"` header | `0` | `LIVE_AGENT` |
| `` `phantom_hollowed_mappings` `` | `int` (`usize`) | Process | Gauge | 300s | `MEM_IMAGE` executable sections with `GetMappedFileNameW == 0` | `0` | `LIVE_AGENT` |
| `` `open_incident_ids` `` | `list[string]` | Host | IDs | 300s | Active `"mem-<uuid>"` incident IDs | `[]` | `LIVE_AGENT` |
| `` `sample_threats` `` | `list[object]` | Event | Events | 300s | Up to 200 items (**`list[object]`, NOT semicolon string**): `event_id`, `incident_id`, `first_seen_at`, `last_seen_at`, `occurrence_count`, `pid`, `process_guid`, `process_name`, `user_name`, `session_id`, `base_address` (`"0x..."`), `region_size`, `threat_type`, `details`; stripped by `event_view` | `[]` | `LIVE_AGENT` |

---

### 4.14 `named-pipe-monitor` (Inter-Process Communication & RPC Pipes)
*Source*: `src/collectors/named_pipe.rs:80-167` | *Tier / Mode*: `Routine` / `Poll` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Extracts `events` filtered to `suspicious == true`; strips `events` and `named_pipes_sample`

> **Error Path (`Win32NamedPipeEnumError`)**: `status = "failed"`, `feature_quality = {"named_pipes": "unavailable"}`, `availability_status: "unavailable"`, `coverage_status: "unavailable"`, `pipe_count: null`, `pipes_opened: null`, `pipes_closed: null`, `events: []`.

| Field Name (Success Path) | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Cap | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `availability_status` `` | `string` | Host | Health | Instantaneous | `"available"` (or `"unavailable"` on error) | Non-nullable | `LIVE_AGENT` |
| `` `pipe_count` `` | `int \| null` (`usize`) | Host | Gauge | 60s | Active named pipes (`pipes.len()`) | `null` on Win32 error | `LIVE_AGENT` |
| `` `pipes_opened` `` | `int \| null` (`usize`) | Host | Delta | 60s | Pipes opened since previous poll (`0` on baseline) | `null` on Win32 error | `LIVE_AGENT` |
| `` `pipes_closed` `` | `int \| null` (`usize`) | Host | Delta | 60s | Pipes closed since previous poll (`0` on baseline) | `null` on Win32 error | `LIVE_AGENT` |
| `` `suspicious_pipes_count` `` | `int` (`usize`) | Host | Gauge | 60s | Pipes matching `msagent_*`, `postex_*`, `status_*`, `*cobalt*`, `*meterpreter*` | Omitted on Win32 error | `LIVE_AGENT` |
| `` `events` `` | `list[object]` | Event | Events | 60s | Up to 100 open/close events (`event_id`, `action`, `pipe_name`, `suspicious` omitted on `pipe_closed`, `observed_at`); `event_view` keeps `suspicious == true` | `[]` | `LIVE_AGENT` |
| `` `named_pipes_sample` `` | `list[string]` | Host | Inventory | Instantaneous | First 50 local pipe names (**`list[string]`, NOT semicolon string**); stripped by `event_view` | Omitted on error | `LIVE_AGENT` |

---

### 4.15 `network` (IPv4/IPv6 Socket Diff & Physical Interface Byte Deltas)
*Source*: `src/collectors/network.rs:14, 88-328` | *Tier / Mode*: `Routine` / `Poll` | *Proto*: `NetworkEvent` | *`event_view`*: Extracts `flow_events` (filters out loopback `remote_addr`, adds `local_ip`, `remote_ip`, `dest_port`); strips `flow_events` and `connections_sample`

> **CRITICAL CORRECTIONS & PROTOBUF CAVEAT**:
> - `` `bytes_received` `` (`rx_bytes_delta`) and `` `bytes_sent` `` (`tx_bytes_delta`) are **64-bit physical non-loopback interval deltas** (NOT cumulative-since-reboot counters).
> - When `GetIfTable2` fails, the agent emits `null` for all 5 byte fields (`interface_bytes_covered = false`). **However, Protobuf `NetworkEvent` (`codec.py:125-126`) backfills `rx_bytes_delta` and `tx_bytes_delta` to `0`**, while `bytes_received`, `bytes_sent`, and `bytes_delta_total` stay `null` in `extra_json`. Always verify `interface_bytes_covered == true`!
> - **Removed v1 Keys**: `connection_count`, `dns_queries`, `failed_connections`, `high_port_traffic`, `inbound_connections`, `outbound_connections`, `unique_remote_ips` are **NOT emitted**. On `GetExtendedTcpTable` failure, `status = "failed"`, `metrics = {}`.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Cap | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `active_connections_count` `` | `int` (`usize`) | Host | Gauge | 60s | Total sampled TCP rows (IPv4 + IPv6, incl. LISTEN) | `{}` on TCP error | `LIVE_AGENT` |
| `` `ending_active_connections` `` | `int` (`usize`) | Host | Gauge | 60s | Non-LISTEN TCP flows at end of poll | `{}` on TCP error | `LIVE_AGENT` |
| `` `listening_sockets_count` `` | `int` (`usize`) | Host | Gauge | 60s | TCP rows with `state == 2` (`MIB_TCP_STATE_LISTEN`) | `{}` on TCP error | `LIVE_AGENT` |
| `` `connections_opened` `` | `int` (`u64`) | Host | Delta | 60s | New TCP flows since previous poll (`0` on baseline) | `0` | `LIVE_AGENT` |
| `` `connections_closed` `` | `int` (`u64`) | Host | Delta | 60s | Closed TCP flows since previous poll (`0` on baseline) | `0` | `LIVE_AGENT` |
| `` `external_connection_count` `` | `int` (`usize`) | Host | Gauge | 60s | Sampled rows with non-loopback/non-private/non-link-local/non-multicast/non-unspecified remote IP | `0` | `LIVE_AGENT` |
| `` `unique_remote_ip_count` `` | `int` (`usize`) | Host | Gauge | 60s | Distinct non-unspecified remote IPs | `0` | `LIVE_AGENT` |
| `` `sampled_ipv4_tcp_count` `` | `int` (`usize`) | Host | Gauge | 60s | IPv4 rows captured (capped at `2000`) | `0` | `LIVE_AGENT` |
| `` `sampled_ipv6_tcp_count` `` | `int` (`usize`) | Host | Gauge | 60s | IPv6 rows captured (capped at `2000`) | `0` | `LIVE_AGENT` |
| `` `total_table_rows` `` | `int` (`usize`) | Host | Gauge | 60s | Total IPv4 + IPv6 TCP rows before cap | `0` | `LIVE_AGENT` |
| `` `rx_bytes_delta` `` | `int \| null` (`u64`) [bytes] | Host | Delta | 60s | Physical non-loopback RX delta (`0` on baseline/reset) | `null` on `GetIfTable2` failure (**`0` after Protobuf decode!**) | `LIVE_AGENT` |
| `` `tx_bytes_delta` `` | `int \| null` (`u64`) [bytes] | Host | Delta | 60s | Physical non-loopback TX delta (`0` on baseline/reset) | `null` on `GetIfTable2` failure (**`0` after Protobuf decode!**) | `LIVE_AGENT` |
| `` `bytes_received` `` | `int \| null` (`u64`) [bytes] | Host | Delta | 60s | Duplicate of `rx_bytes_delta` (stays `null` in `extra_json` on failure) | `null` on `GetIfTable2` failure | `LIVE_AGENT` |
| `` `bytes_sent` `` | `int \| null` (`u64`) [bytes] | Host | Delta | 60s | Duplicate of `tx_bytes_delta` (stays `null` in `extra_json` on failure) | `null` on `GetIfTable2` failure | `LIVE_AGENT` |
| `` `bytes_delta_total` `` | `int \| null` (`u64`) [bytes] | Host | Delta | 60s | `rx_bytes_delta + tx_bytes_delta` | `null` on `GetIfTable2` failure | `LIVE_AGENT` |
| `` `truncated` `` | `bool` | Host | Flag | 60s | True if IPv4 or IPv6 table exceeded `2000` rows | `false` | `LIVE_AGENT` |
| `` `measurement_scope` `` | `string` | Host | Config | Static | `"sampled_ipv4_ipv6_flow_diff_and_if_deltas"` | Constant | `LIVE_AGENT` |
| `` `ipv6_covered` `` | `bool` | Host | Config | Static | Always `true` | `true` | `LIVE_AGENT` |
| `` `flow_lifecycle_covered` `` | `string` | Host | Config | Static | `"poll_diff"` | Constant | `LIVE_AGENT` |
| `` `interface_bytes_covered` `` | `bool` | Host | Health | 60s | `true` if `GetIfTable2` succeeded, else `false` | `false` on failure | `LIVE_AGENT` |
| `` `flow_events` `` | `list[object]` | Event | Events | 60s | Up to 200 items (`event_id`, `action`, `family`, `local_addr`, `remote_addr`, `pid`, `process_name`, `process_guid`, `user_name`, `session_id`, `observed_at`, plus `local_ip`, `remote_ip`, `dest_port` in `event_view`); stripped by `event_view` | `[]` | `LIVE_AGENT` |
| `` `connections_sample` `` | `list[object]` | Socket | Inventory | 60s | Up to **2000** rows (`family`, `local_addr`, `remote_addr`, `pid`, `process_name`, `state`: **Win32 `u32`, NOT string**); stripped by `event_view` | `[]` | `LIVE_AGENT` |

---

### 4.16 `persistence-monitor` (Registry Run Keys, Services & Scheduled Tasks)
*Source*: `src/collectors/persistence.rs:231-420` | *Tier / Mode*: `Inventory` / `Poll` | *Proto*: `RegistryEvent` | *`event_view`*: Extracts `changes` into `events[]`; strips `changes` and `persistence_entries`

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Cap | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `total_monitored_keys` `` | `int` (`usize`) | Host | Gauge | 300s | Dynamic count of HKLM/HKU Run/RunOnce/Winlogon + auto-start Services + Scheduled Tasks (excl. `hive:` markers; NOT static 12) | `0` | `LIVE_AGENT` |
| `` `entry_count` `` | `int` (`usize`) | Host | Gauge | 300s | Alias of `total_monitored_keys` | `0` | `LIVE_AGENT` |
| `` `entries_count` `` | `int` (`usize`) | Host | Gauge | 300s | Alias of `total_monitored_keys` | `0` | `LIVE_AGENT` |
| `` `entries_added` `` | `int` (`usize`) | Host | Delta | 300s | New entries since previous scan (`0` on first baseline scan) | `0` | `LIVE_AGENT` |
| `` `entries_removed` `` | `int` (`usize`) | Host | Delta | 300s | Removed entries since previous scan (`0` on first scan) | `0` | `LIVE_AGENT` |
| `` `entries_modified` `` | `int` (`usize`) | Host | Delta | 300s | Modified entries since previous scan (`0` on first scan) | `0` | `LIVE_AGENT` |
| `` `modifications_detected` `` | `bool` | Host | Alert | 300s | `(entries_added + entries_removed + entries_modified) > 0` | `false` | `LIVE_AGENT` |
| `` `changes` `` | `list[object]` | Event | Events | 300s | Up to 100 items (`event_id`, `action`, `target`, `value` omitted on `removed`, `old_value` only on `modified`, `event_time`, `observed_at`); stripped by `event_view` | `[]` | `LIVE_AGENT` |
| `` `persistence_entries` `` | `list[object]` | Entry | Inventory | 300s | Capped at **400** (`kind`: `"registry"`\|`"service"`, `path`, `name`, `command`); stripped by `event_view` | `[]` | `LIVE_AGENT` |

---

### 4.17 `process-watcher` (Process Lifecycle & Execution Telemetry)
*Source*: `src/collectors/process_watcher.rs:342-434, 550-887`, `src/etw/types.rs:5-19` | *Tier / Mode*: `Routine` / `Subscription` | *Proto*: `ProcessEvent` | *`event_view`*: Filters `processes` to `source == "etw-kernel-realtime"`, appends `lifecycle_details.stops` (`action="process_stop"`), renames `name`->`process_name` (basename), copies `image_path`->`file_path`, strips `processes` & `lifecycle_details`

> **Protobuf Caveat**: `ProcessEvent` omits `` `process_count` `` if `0` or `null` (`proto.rs:595`). Command lines are redacted by default (`cmd_redaction_enabled = true`) via `redact_command_line()`.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Branch | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `daily_unique_process_count` `` | `int` (`usize`) | Host | Gauge | 60s | `processes.len()` (`LIVE_AGENT`: drained ETW starts or snapshot fallback) | `0` | `LIVE_AGENT` |
| `` `executables_from_temp_folder` `` | `int` (`usize`) | Host | Gauge | 60s | Processes with `\temp\` or `\tmp\` in image path | `0` | `LIVE_AGENT` |
| `` `admin_process_count` `` | `int` (`usize`) | Host | Gauge | 60s | Processes with `S-1-5-18` (SYSTEM) or `S-1-5-32-544` (Administrators) SID | `0` | `LIVE_AGENT` |
| `` `tunneling_process_count` `` | `int` (`usize`) | Host | Gauge | 60s | Matches `ngrok`, `ssh`, `plink`, `localtunnel`, `chisel`, `frpc` in image/cmd | `0` | `LIVE_AGENT` |
| `` `unsigned_process_count` `` | `int` (`usize`) | Host | Gauge | 60s | Processes where Authenticode/catalog check returned `"unsigned_or_invalid"` | `0` | `LIVE_AGENT` |
| `` `cmd_redaction_enabled` `` | `bool` | Host | Config | Static | Effective `redact_command_lines` setting (`true` default) | Non-nullable | `LIVE_AGENT` |
| `` `process_count` `` | `int \| null` (`Option<usize>`) | Host | Gauge | 60s | Live `CreateToolhelp32Snapshot()` process count | `null` if snapshot failed (omitted in Protobuf if `0`/`null`) | `LIVE_AGENT` |
| `` `etw_realtime_active` `` | `bool` | Host | Health | Instantaneous | `hub.is_kernel_process_active()` | `false` if ETW down | `LIVE_AGENT` |
| `` `processes` `` | `list[object]` | Event | Events/Snap | 60s | ETW starts (`event_id`, `event_time`, `action`, `pid`, `ppid`, `process_guid`, `name`, `image_path`, `cmd`, `cmd_redacted`, `user_sid`, `user_name`, `session_id`, `session_type`, `signature_status`, `source`) or snapshot rows (`command_line` instead of `cmd`); stripped by `event_view` | `[]` | `LIVE_AGENT` |
| `` `etw_lifecycle_events` `` | `object` | Host | Counts | 60s | `{started_count: usize, stopped_count: usize, image_loads_count: usize}` | **Present only when `etw_realtime_active == true`** | `LIVE_AGENT` |
| `` `lifecycle_details` `` | `object` | Event | Lists | 60s | `{starts: Vec<EtwProcessStart>, stops: Vec<EtwProcessStop>}`; stripped by `event_view` | **Present only when `etw_realtime_active == true`** | `LIVE_AGENT` |

---

### 4.18 `short-Term_EDR_Feature` (Exact Mixed-Case Name — Rolling Auth Velocity)
*Source*: `src/collectors/short_term_edr.rs:50-190`, `src/collectors/mod.rs:148` | *Tier / Mode*: `Routine` / `Replay` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Returns `[]` (folds into `window-summary`; skipped when `security_log_status == "unavailable"`)

> **Exact Capitalization**: Collector ID is **`short-Term_EDR_Feature`** (NOT lowercase `short-term_edr_feature`). All features below are **`LIVE_AGENT`** computed from Security EventLog EID `4624` and `4625` rings. Note `auth_rate_300s`/`auth_rate_3600s` count successful EID `4624` only.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Unavailable | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `edr_auth_event_count_window` `` | `int \| null` (`u32`) | Host | Rolling Count | 300s | Successful EID `4624` events in last 300s | `null` when Security log unavailable | `LIVE_AGENT` |
| `` `edr_failed_auth_ratio_window` `` | `float \| null` | Host | Rolling Ratio | 300s | `fail_300 / (auth_300 + fail_300)` (3 decimals) | `null` when unavailable | `LIVE_AGENT` |
| `` `edr_auth_events_per_minute_window` `` | `float \| null` [ev/min] | Host | Rolling Rate | 300s | `auth_300 / 5.0` (3 decimals) | `null` when unavailable | `LIVE_AGENT` |
| `` `edr_failed_auth_events_per_minute_window` `` | `float \| null` [ev/min] | Host | Rolling Rate | 300s | `fail_300 / 5.0` (3 decimals) | `null` when unavailable | `LIVE_AGENT` |
| `` `edr_unique_logon_type_count_window` `` | `int \| null` (`usize`) | Host | Rolling Count | 300s | Distinct logon types in 300s | `null` when unavailable | `LIVE_AGENT` |
| `` `auth_rate_300s` `` | `float \| null` [ev/min] | Host | Rolling Rate | 300s | `auth_300 / 5.0` (4 decimals) | `null` when unavailable | `LIVE_AGENT` |
| `` `auth_fail_rate_300s` `` | `float \| null` | Host | Rolling Ratio | 300s | `fail_ratio_300` (4 decimals) | `null` when unavailable | `LIVE_AGENT` |
| `` `auth_rate_3600s` `` | `float \| null` [ev/min] | Host | Rolling Rate | 3600s | `auth_3600 / 60.0` (4 decimals) | `null` when unavailable | `LIVE_AGENT` |
| `` `fail_count_3600s` `` | `int` (`u32`) | Host | Rolling Count | 3600s | EID `4625` count in 3600s | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `unique_workstations_300s` `` | `int \| null` (`u32`) | Host | Rolling Count | 300s | Distinct workstations in 300s `4624` | `null` when unavailable | `LIVE_AGENT` |
| `` `off_hours_auth_count` `` | `int \| null` (`u32`) | Host | Rolling Count | 3600s | `4624` outside `[07:00, 19:00)` in 3600s ring | `null` when unavailable | `LIVE_AGENT` |
| `` `logon_velocity_zscore` `` | `float \| null` | Host | Score | 300s | `(auth_per_min_300 - 0.05) / 0.10` (2 decimals) | `null` when unavailable | `LIVE_AGENT` |
| `` `security_log_status` `` | `string` | Host | Health | Instantaneous | `"available"` or `"unavailable"` | Always present | `LIVE_AGENT` |
| `` `security_log_error` `` | `string \| null` | Host | Text | Instantaneous | Unavailability detail | **Unavailable path only** | `LIVE_AGENT` |
| `` `security_log_gap_detected` `` | `bool` | Host | Health | 60s | Security EventLog gap/clear flag | **Available path only** | `LIVE_AGENT` |
| `` `security_log_gap_reason` `` | `string \| null` | Host | Text | 60s | Gap reason or `null` | **Available path only** | `LIVE_AGENT` |

---

### 4.19 `usn-monitor` (NTFS Change Journal Activity & Gap-Safe File Deletes)
*Source*: `src/collectors/usn.rs:426-620` | *Tier / Mode*: `Routine` / `Replay` | *Proto*: `FileEvent` | *`event_view`*: Returns `[]` (folds into `window-summary`)

> **Removed v1 Field**: `note` is **NOT emitted** by `usn.rs`.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Gap Rules | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `usn_records_captured` `` | `int` (`u64`) | Host | Delta | 60s | Total USN v2/v3 records parsed across readable fixed NTFS volumes | `0` | `LIVE_AGENT` |
| `` `daily_file_deletes_utc` `` | `dict[string, int]` | Host | UTC-Binned | UTC Date | `USN_REASON_FILE_DELETE` counts on **gap-free** volumes keyed by `YYYY-MM-DD` | `{}` | `LIVE_AGENT` |
| `` `file_delete_count` `` | `int \| null` (`u64`) | Host | Delta | 60s | Sum of `daily_file_deletes_utc` (gap-free volumes only) | **`null` ONLY when `volumes_read == 0`** (`0`+ otherwise) | `LIVE_AGENT` |
| `` `volumes` `` | `dict[string, object]` | Volume | Map | 60s | Per-drive (`"C:"`): `{volume, journal_id, next_usn, records_captured, daily_file_deletes_utc, recent_file_events_count, journal_gap_detected, gap_interval}` | `{}` | `LIVE_AGENT` |
| `` `journal_gap_detected` `` | `bool` | Host | Health | 60s | True if any volume had cursor/journal reset, missing baseline, or read/SQLite error | `false` | `LIVE_AGENT` |
| `` `partial_interval_file_deletes` `` | `int` (`u64`) | Host | Delta | 60s | File deletes on volumes where `volume_gap == true` (kept separate from `file_delete_count`) | `0` | `LIVE_AGENT` |
| `` `volumes_read` `` | `int` (`usize`) | Host | Gauge | 60s | Fixed NTFS volumes successfully read in this tick | `0` | `LIVE_AGENT` |
| `` `volumes_without_journal` `` | `list[string]` | Host | Health | 60s | Fixed NTFS volumes returning `ERROR_JOURNAL_NOT_ACTIVE` (`1179`) | `[]` | `LIVE_AGENT` |
| `` `backlog_pending_volumes` `` | `list[string]` | Host | Health | 60s | Volumes where `cursor < end` after 256×64 KiB reads (`QualityFlags.partial = true`) | `[]` | `LIVE_AGENT` |
| `` `loss_intervals` `` | `list[object]` | Host | Health | 60s | `{volume, started_at: str \| null, ended_at: str, reason: str}` | `[]` | `LIVE_AGENT` |
| `` `errors` `` | `list[string]` | Host | Text | 60s | Volume open/query/read/cursor-commit error strings | `[]` | `LIVE_AGENT` |

---

### 4.20 `wmi-activity` (WMI Operational Log & Lateral Movement)
*Source*: `src/collectors/wmi_activity.rs:105-523` | *Tier / Mode*: `Routine` / `Replay` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Returns `[]` when `status == "unsupported"`, else extracts `events[]`

> **Unavailable Path**: When `Microsoft-Windows-WMI-Activity/Operational` is disabled/unreadable, emits `status = "unsupported"`, `feature_quality = {"total_queries_captured": "unavailable", "lateral_movement_suspected": "unavailable"}`, and only `channel`, `coverage_status: "unavailable"`, `reason`.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Branch | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `channel` `` | `string` | Host | Config | Static | `"Microsoft-Windows-WMI-Activity/Operational"` (NOT `"etw"`) | Always present | `LIVE_AGENT` |
| `` `coverage_status` `` | `string` | Host | Health | Instantaneous | `"available"` or `"unavailable"` | Always present | `LIVE_AGENT` |
| `` `total_queries_captured` `` | `int` (`usize`) | Host | Delta | 60s | WMI operational events captured in interval | **Omitted** when `status == "unsupported"` | `LIVE_AGENT` |
| `` `lateral_movement_suspected` `` | `bool` | Host | Alert | 60s | Remote WMI / lateral process creation (`status = "critical"`) | **Omitted** when `status == "unsupported"` | `LIVE_AGENT` |
| `` `severity` `` | `int` (`u8`) | Host | Score | 60s | `85` if lateral, `0` otherwise | **Omitted** when `status == "unsupported"` | `LIVE_AGENT` |
| `` `gap_detected` `` | `bool` | Host | Health | 60s | WMI Operational log cleared/reset flag | **Omitted** when `status == "unsupported"` | `LIVE_AGENT` |
| `` `gap_reason` `` | `string \| null` | Host | Text | 60s | Gap reason or `null` | **Omitted** when `status == "unsupported"` | `LIVE_AGENT` |
| `` `events` `` | `list[object]` | Event | Events | 60s | `WmiActivityEvent` (`event_id`, `incident_id`, `record_id`, `win_event_id`, `event_time`, `user_name`, `namespace`, `operation`, `consumer`, `client_machine`, `suspicious_lateral`); stripped by `event_view` | **Omitted** when `status == "unsupported"` | `LIVE_AGENT` |
| `` `reason` `` | `string` | Host | Text | Instantaneous | Unavailability explanation | **Present only when `status == "unsupported"`** | `LIVE_AGENT` |

---

### 4.21 `ioa-alerts` (Autonomous Engine Real-Time IOA Alerts)
*Source*: `src/bin/insiedr-service.rs:525-548`, `src/engine/evaluator.rs:38-50` | *Tier / Mode*: `Routine` / `Subscription` | *Proto*: `AlertPayload` | *`event_view`*: Extracts `alerts` into `events[]`, renames `offending_pid`->`pid`, sets `event_action="ioa_alert"`, strips `alerts`; always `status = "critical"`, `quality = {exact: true, partial: false, elevated: true, heuristic: false}`

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `alert_count` `` | `int` (`usize`) | Host | Delta | Real-time | `alerts.len()` drained from `AutonomousEngine` | Non-nullable | `LIVE_AGENT` |
| `` `threats_detected` `` | `int` (`usize`) | Host | Delta | Real-time | `alerts.len()` | Non-nullable | `LIVE_AGENT` |
| `` `alerts` `` | `list[object]` | Alert | Events | Real-time | `SecurityAlert` (`alert_id`, `timestamp`, `rule_id`, `rule_name`, `mitre_technique`, `severity`, `offending_pid`->`pid`, `process_name`, `evidence` cmd-redacted, `action_taken`, `containment_success`); stripped by `event_view` | Non-empty on emit | `LIVE_AGENT` |

---

### 4.22 `sensor-health` (ETW Pipeline Health & Collector Capability Manifest)
*Source*: `src/collectors/sensor_health.rs:25-73` (+ Strict control-only fallback at `src/transport/sender.rs:1198-1225`) | *Tier / Mode*: `Routine` / `Poll` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Explicitly returns `[]`; folds into `window-summary`

> **Strict Control-Only Fallback Exception**: When `egress_profile = "strict"` flushes `task_results` with no queued telemetry, `sender.rs` emits a 5-key `sensor-health` record (`spool_queue_depth`, `memory_status`, `cpu_status`, `record_seq`, `record_agent_epoch`) without `stamp_record_context`.

| Field Name (Collector Path) | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `etw_active` `` | `bool` | Host | Health | 60s | Overall ETW session active flag | Non-nullable | `LIVE_AGENT` |
| `` `kernel_process_etw_active` `` | `bool` | Host | Health | 60s | Kernel-Process ETW provider active | Non-nullable | `LIVE_AGENT` |
| `` `dns_client_etw_active` `` | `bool` | Host | Health | 60s | DNS-Client ETW provider active | Non-nullable | `LIVE_AGENT` |
| `` `kernel_file_etw_active` `` | `bool` | Host | Health | 60s | Kernel-File ETW provider active | Non-nullable | `LIVE_AGENT` |
| `` `hub_lagged_events` `` | `int` (`u64`) | Host | Counter | 60s | Events missed due to hub broadcast lag | `0` | `LIVE_AGENT` |
| `` `ioa_lagged_events` `` | `int` (`u64`) | Host | Counter | 60s | Events missed due to IOA loop lag | `0` | `LIVE_AGENT` |
| `` `dropped_process_starts` `` | `int` (`u64`) | Host | Counter | 60s | Dropped due to 20,000-entry hub cap | `0` | `LIVE_AGENT` |
| `` `dropped_process_stops` `` | `int` (`u64`) | Host | Counter | 60s | Dropped due to 20,000-entry hub cap | `0` | `LIVE_AGENT` |
| `` `dropped_image_loads` `` | `int` (`u64`) | Host | Counter | 60s | Dropped due to 20,000-entry hub cap | `0` | `LIVE_AGENT` |
| `` `dropped_dns_queries` `` | `int` (`u64`) | Host | Counter | 60s | Dropped due to 20,000-entry hub cap | `0` | `LIVE_AGENT` |
| `` `dropped_file_ios` `` | `int` (`u64`) | Host | Counter | 60s | Dropped due to 20,000-entry hub cap | `0` | `LIVE_AGENT` |
| `` `total_dropped_events` `` | `int` (`u64`) | Host | Counter | 60s | Sum of dropped ETW events | `0` | `LIVE_AGENT` |
| `` `last_etw_event_at` `` | `string \| null` | Host | Timestamp | Instantaneous | Latest ETW event RFC 3339 timestamp | `null` if none seen | `LIVE_AGENT` |
| `` `coverage_gap` `` | `bool` | Host | Health | 60s | True if ETW gap/lag/drop occurred (`QualityFlags.partial = coverage_gap`) | `false` | `LIVE_AGENT` |
| `` `last_gap_reason` `` | `string \| null` | Host | Text | 60s | Most recent ETW gap reason | `null` | `LIVE_AGENT` |
| `` `collector_capabilities` `` | `list[object]` | Host | Manifest | 60s | `{collector, capability, cadence_secs, input_mode}` per collector (excl. `ioa-alerts`, `sensor-health`, `window-summary`) | Non-empty | `LIVE_AGENT` |

---

### 4.23 `window-summary` (180-Second Sealed Window Reducer)
*Source*: `src/core/window.rs:236-340, 1195-1285`, `src/transport/sender.rs:589-617` | *Tier / Mode*: `Routine` / `Poll` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Returns `[]`; packed directly every 180s (`BatchPriority::Normal`)

> Every collector cycle folds into `window-summary`. Numeric metrics (excluding IDs/PIDs/ports/cursors) fold recursively into `latched_peaks["<collector>.<path>"]`, booleans into `latched_flags["<collector>.<path>"]`, and categorical status/action strings into `latched_flags["<collector>.<path>=<val>"] = true`; `null` values, `filesystems`, and `collector_capabilities` are skipped.

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `window_id` `` | `string` (UUID v4) | Host | ID | 180s | Unique half-open window ID `[window_start_utc, window_end_utc)` | Non-nullable | `LIVE_AGENT` |
| `` `window_start_utc` `` | `string` | Host | Timestamp | 180s | Window start RFC 3339 millis UTC | Non-nullable | `LIVE_AGENT` |
| `` `window_end_utc` `` | `string` | Host | Timestamp | 180s | Window end RFC 3339 millis UTC | Non-nullable | `LIVE_AGENT` |
| `` `boot_generation` `` | `int` (`u64`) | Host | Counter | Boot | Boot generation from SQLite `agent_meta` | Non-nullable | `LIVE_AGENT` |
| `` `config_version` `` | `string` | Host | Config | Static | `"v1.0"` (`insiedr-service.rs:314`) | Non-nullable | `LIVE_AGENT` |
| `` `covered_duration_secs` `` | `float` [s] | Host | Gauge | 180s | `covered_ms / 1000.0` (up to `180.0`) | Non-nullable | `LIVE_AGENT` |
| `` `partial` `` | `bool` | Host | Health | 180s | True if any gap reason recorded (`QualityFlags.partial = partial`) | `false` | `LIVE_AGENT` |
| `` `gap_reasons` `` | `list[string]` | Host | Health | 180s | E.g. `missed_window_boundary_or_sleep`, `incomplete_window_coverage`, `usn_journal_gap`, `security_eventlog_gap`, `<col>_source_unavailable`, `<col>_collector_timeout` | `[]` | `LIVE_AGENT` |
| `` `usb` `` | `object` | Host | Summary | 180s | `{insertions: u64, removals: u64, distinct_devices: usize, peak_connected: u64, ending_connected: usize \| null, ending_state_known: bool, present_devices: list[object]}` | `ending_connected: null` if `!ending_state_known` | `LIVE_AGENT` |
| `` `means` `` | `object` | Host | Means | 180s | `{mean_process_count: float \| null, mean_tcp_connections_sample: float \| null, active_fraction: float \| null}` | `null` if 0 samples | `LIVE_AGENT` |
| `` `ending_gauges` `` | `dict[string, any]` | Host | Gauges | 180s | `ending_process_count`, `ending_active_connections`, `ending_tcp_connections_sample`, `ending_concurrent_sessions`, `ending_email_clients_installed`, `ending_user_active`, `ending_persistence_entries`, `ending_loaded_drivers`, `ending_named_pipes`, `ending_printers_installed`, `print_jobs_coverage` | Keys omitted if unobserved | `LIVE_AGENT` |
| `` `source_health` `` | `dict[string, string]` | Host | Health | 180s | Per-source `"healthy"` \| `"partial"` \| `"unavailable"` (incl. `logon-security-log`, `http-browser-extension`, `email-outbound`) | `{}` | `LIVE_AGENT` |
| `` `open_incident_ids` `` | `list[string]` | Host | IDs | 180s | Active/opened incident IDs (`ioa-alerts`, `decoy-monitor`, `memory-scanner`, `lsass-monitor`, `wmi-activity`) | `[]` | `LIVE_AGENT` |
| `` `collectors_observed` `` | `list[string]` | Host | Inventory | 180s | `CollectorId` strings ingested in window | `[]` | `LIVE_AGENT` |
| `` `counters` `` | `dict[string, int]` | Host | Counts | 180s | Disjoint 180s accumulated counts (`process_starts`, `process_stops`, `image_loads`, `connections_opened`, `connections_closed`, `dns_queries`, `dns_failures`, `session_starts`, `session_ends`, `logoffs_observed`, `rdp_reconnects`, `rdp_disconnects`, `logon_failures_observed`, `logon_successes_observed`, `logon_type_*`, `browser_*`, `email_*`, `activity_*`, `clipboard_changes`, `keystroke_*`, `persistence_*`, `drivers_*`, `pipes_*`, `fim_*`, `usn_*`, `file_creates/renames/deletes`, `*_transfers`, `print_*`, `usb_insertions/removals`, `ioa_alerts`, `decoy_events`, `lsass_access_events`, `wmi_activity_events`, `etw_*`, etc.) | `{}` | `LIVE_AGENT` |
| `` `deltas` `` | `dict[string, float]` | Host | Sums | 180s | `process_count_sum`, `tcp_connections_sum`, `network_rx_bytes_delta`, `network_tx_bytes_delta`, `network_bytes_delta`, `observed_bytes` | `{}` | `LIVE_AGENT` |
| `` `latched_peaks` `` | `dict[string, float]` | Host | Peaks | 180s | `peak_*`, `usb_peak_connected`, `max_security_severity`, plus `<collector>.<path>` | `{}` | `LIVE_AGENT` |
| `` `latched_flags` `` | `dict[string, bool]` | Host | Flags | 180s | `*.critical`, `usb_active`, `unauthorized_usb_detected`, `dns_tunneling_detected`, `after_hours_logon`, `weekend_logon`, plus `<collector>.<path>` | `{}` | `LIVE_AGENT` |
| `` `last_valid_observations` `` | `dict[string, object]` | Host | State | 180s | `{source_id, observed_at, value, valid: bool}` | `{}` | `LIVE_AGENT` |
| `` `evidence_refs` `` | `list[string]` | Host | UUIDs | 180s | Up to `500` event/alert UUIDs referenced in window | `[]` | `LIVE_AGENT` |

---

### 4.24 `data-movement` (Exfiltration Staging & Destination Transfers)
*Source*: `src/collectors/data_movement.rs:113-147, 921-970, 1883-1918` | *Tier / Mode*: `Routine` / `Subscription` | *Proto*: `FileEvent` | *`event_view`*: Extracts `events` into `events[]`; strips `events`

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `files_created` `` | `int` (`u64`) | Host | Delta | 60s | File creates on watched/destination channels | `0` | `LIVE_AGENT` |
| `` `files_renamed` `` | `int` (`u64`) | Host | Delta | 60s | Local + destination file renames | `0` | `LIVE_AGENT` |
| `` `files_deleted` `` | `int` (`u64`) | Host | Delta | 60s | Destination deletes in interval | `0` | `LIVE_AGENT` |
| `` `attempted_transfers` `` | `int` (`u64`) | Host | Delta | 60s | Transfers initiated in interval | `0` | `LIVE_AGENT` |
| `` `completed_transfers` `` | `int` (`u64`) | Host | Delta | 60s | Explicit `CopyFileEx` transfers completed | `0` | `LIVE_AGENT` |
| `` `canceled_transfers` `` | `int` (`u64`) | Host | Delta | 60s | Explicit `CopyFileEx` transfers canceled | `0` | `LIVE_AGENT` |
| `` `failed_transfers` `` | `int` (`u64`) | Host | Delta | 60s | Explicit `CopyFileEx` / policy-blocked transfers failed | `0` | `LIVE_AGENT` |
| `` `unknown_transfers` `` | `int` (`u64`) | Host | Delta | 60s | Passive `DestinationClose`/`DestinationDelete` where completion cannot be proven | `0` | `LIVE_AGENT` |
| `` `observed_bytes` `` | `int` (`u64`) [bytes] | Host | Delta | 60s | Sum of `bytes_delta` across destination writes/copies | `0` | `LIVE_AGENT` |
| `` `smb_transfers` `` | `int` (`u64`) | Host | Delta | 60s | Terminal/closed events on `smb_share` channel | `0` | `LIVE_AGENT` |
| `` `cloud_sync_staged` `` | `int` (`u64`) | Host | Delta | 60s | Terminal/closed events with `staged_for_sync == true` (OneDrive, Dropbox, Google Drive, Box, iCloudDrive) | `0` | `LIVE_AGENT` |
| `` `archive_staged` `` | `int` (`u64`) | Host | Delta | 60s | Terminal/closed events writing `.zip`/`.7z`/`.rar`/`.tar`/`.tgz`/`.tar.gz`/`.gz` | `0` | `LIVE_AGENT` |
| `` `rdp_channel_transfers` `` | `int` (`u64`) | Host | Delta | 60s | Terminal/closed events on `rdp_drive` (`\\tsclient\`) | `0` | `LIVE_AGENT` |
| `` `bluetooth_transfers` `` | `int` (`u64`) | Host | Delta | 60s | Terminal/closed events on `bluetooth_obex` (`fsquirt.exe`) | `0` | `LIVE_AGENT` |
| `` `active_transfers_in_flight` `` | `int` (`usize`) | Host | Gauge | Instantaneous | Currently open transfers in engine state | `0` | `LIVE_AGENT` |
| `` `directory_watchers_active` `` | `int` (`usize`) | Host | Health | Instantaneous | Active `ReadDirectoryChangesW` threads (USB + cloud sync roots) | `0` | `LIVE_AGENT` |
| `` `events_count` `` | `int` (`usize`) | Host | Delta | 60s | `events.len()` | `0` | `LIVE_AGENT` |
| `` `events` `` | `list[object]` | Event | Events | 60s | `DataMovementEvent` (`event_id`, `transfer_id`, `event_time`, `event_action`, `user_name`, `actor_sid`, `session_id`, `session_type`, `attribution_confidence`, `process_guid`, `process_name`, `process_id`, `source_path`, `source_sha256`, `candidate_sources`, `sensitivity_provenance`, `destination_path`, `destination_volume`, `device_id`, `mount_generation`, `destination_trust`, `destination_channel`, `staged_for_sync`, `archive_staged`, `observed_bytes`, `bytes_delta_window`, `operation_outcome`, `relationship_basis`, `correlation_id`, `window_id`); stripped by `event_view` | `[]` | `LIVE_AGENT` |
| `` `coverage_gaps` `` | `list[string]` | Host | Health | 60s | `ReadDirectoryChangesW` open errors (`QualityFlags.partial = !gaps.is_empty()`) | `[]` | `LIVE_AGENT` |

---

### 4.25 `print-monitor` (Installed Printers & Print Job Telemetry)
*Source*: `src/collectors/printer.rs:162-185, 621-694` | *Tier / Mode*: `Routine` / `Replay` | *Proto*: `GenericCollectorPayload` | *`event_view`*: Extracts `events` into `events[]`; strips `events` and `printer_inventory`; returns `[]` when `print_jobs_status == "unavailable"`

| Field Name | Type & Unit | Scope | Kind | Cadence / Lookback | Formula / Dependencies | Null / Missing / Unavailable | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `` `printers_installed` `` | `int` (`usize`) | Host | Gauge | 60s | `EnumPrintersW` count (`0` if enumeration failed) | `0` | `LIVE_AGENT` |
| `` `physical_printers_count` `` | `int` (`usize`) | Host | Gauge | 60s | Printers classified `"physical"` | `0` | `LIVE_AGENT` |
| `` `virtual_printers_count` `` | `int` (`usize`) | Host | Gauge | 60s | PDF/XPS/OneNote/Fax/portprompt/nul printers (`"virtual_pdf_xps"`) | `0` | `LIVE_AGENT` |
| `` `network_printers_count` `` | `int` (`usize`) | Host | Gauge | 60s | Network-shared printers (`"network_shared"`) | `0` | `LIVE_AGENT` |
| `` `rdp_redirected_printers_count` `` | `int` (`usize`) | Host | Gauge | 60s | `(redirected` / `TS*` port printers (`"rdp_redirected"`) | `0` | `LIVE_AGENT` |
| `` `printer_inventory` `` | `list[object]` | Host | Inventory | 60s | `PrinterInventoryEntry` (`name`, `port_name`, `driver_name`, `kind`, `attributes`, `queued_jobs`); stripped by `event_view` | `[]` | `LIVE_AGENT` |
| `` `print_operational_log_enabled` `` | `bool` | Host | Health | Instantaneous | `true` if `Microsoft-Windows-PrintService/Operational` readable | `false` | `LIVE_AGENT` |
| `` `print_jobs_status` `` | `string` | Host | Health | Instantaneous | `"available"` or `"unavailable"` | Non-nullable | `LIVE_AGENT` |
| `` `print_jobs_submitted` `` | `int \| null` (`u64`) | Host | Delta | 60s | PrintService EID `800` count | **`null`** when `print_jobs_status == "unavailable"` | `LIVE_AGENT` |
| `` `print_jobs_completed` `` | `int \| null` (`u64`) | Host | Delta | 60s | PrintService EID `307` count | **`null`** when unavailable | `LIVE_AGENT` |
| `` `print_jobs_canceled` `` | `int \| null` (`u64`) | Host | Delta | 60s | PrintService EID `310` count | **`null`** when unavailable | `LIVE_AGENT` |
| `` `print_pages_total` `` | `int` (`u64`) [pages] | Host | Delta | 60s | Sum of `pages` across parsed events | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `print_log_gap_detected` `` | `bool` | Host | Health | 60s | PrintService log cleared/reset flag | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `print_log_gap_reason` `` | `string \| null` | Host | Text | 60s | Gap reason or `null` | **Omitted** when unavailable | `LIVE_AGENT` |
| `` `availability_reason` `` | `string` | Host | Text | Instantaneous | Reason PrintService log is unavailable | **Present only when unavailable** | `LIVE_AGENT` |
| `` `events` `` | `list[object]` | Event | Events | 60s | `PrintJobEvent` (`event_id`, `record_id`, `win_event_id`, `event_time`, `outcome`, `document_name`, `user_name`, `printer_name`, `printer_kind`, `port_name`, `pages`, `size_bytes`); stripped by `event_view` | `[]` when unavailable | `LIVE_AGENT` |

---

## 5. Critical Aggregation, Null-Handling & Modeling Rules for Data Scientists

### 5.1 Do Not Confuse Rolling Windows, Disjoint Counters, and Chunked Scalars
1. **Do Not Sum Rolling Windows**: Features with 300s/3600s rolling lookbacks (`auth_rate_300s`, `edr_auth_event_count_window`, `unique_workstations_300s`) or cumulative gauges (`interactive_duration_seconds`, `process_count`, `active_connections_count`) are overlapping gauges. Use `max()`, `last()`, or quantiles over evaluation windows.
2. **Disjoint 180s `window-summary` vs `event_view` Chunks**:
   - Inside `window-summary`, `counters` and `deltas` are **disjoint 180-second accumulations** across `[window_start_utc, window_end_utc)`.
   - Inside `event_view` batches (when `egress_profile = "default"`), scalar counters appear **only on chunk `0`**, while chunks `1..N` carry only `events[]` + `record_*` provenance (`event_view.rs:210-221`).

### 5.2 Never Trust `0.0` in `Tabular_Feature_Matrix` or Unchecked Protobuf Scalars
1. **`Tabular_Feature_Matrix` Coercion (`server/api/export.py:687-689`)**: Excel exports coerce both missing keys and explicit JSON `null`s to `0.0`.
2. **Protobuf Scalar Backfill (`server/proto/codec.py:123-128, 153-154, 203-206, 216-224`)**: `network`, `dns-monitor`, `persistence-monitor`, and `keystroke-collector` backfill `0` / `False` / `[]` when omitted or `null`.
3. **Required Mitigation**: Always parse `raw_logs` per `(collector, field)` and gate feature values on `status in ("success", "critical")`, `feature_quality`, `coverage_status`, `availability_status`, `etw_realtime_active`, `interface_bytes_covered`, `volumes_read > 0`, and `!journal_gap_detected`.

### 5.3 `_extract_parameters` Key Collision & `collector-dataset.csv`
- Because `_extract_parameters` (`export.py:525-573`) flattens top-level keys across `collectors[]` using `setdefault`, shared keys (`record_username`, `record_session_id`, `record_seq`, `event_count`, `coverage_status`) reflect **only the first collector in `collectors[]`**. Always parse `raw_logs` directly.
- Never use `/api/v1/export/collector-dataset.csv` when `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false`; it exports empty payloads because `list_collector_results()` returns `"encrypted_envelope_json": None`.

### 5.4 Daily40 (`v3_daily40_observed_v1`) Admission Boundaries
`server/risk/daily_adapter.py:76-127` enforces strict mathematical invariants over completed UTC days (`daily40_source_inventory.py:11-53`):
- Rejects rows with `None`, negative values, `NaN`, `journal_gap_detected != 0`, non-empty `missing_sensors_json`, `interactive_duration_seconds > 86400`, ratios `> 1.0`, or subset violations (`unique_pc_count <= successful_logons`, `file_delete_count <= file_access_count`, `new_domain_count <= unique_domain_count <= http_request_count`, `unique_remote_ip_count <= external_connection_count`).
- `server/risk/pipeline.py:34` maps `clipboard-monitor.clipboard_changes` -> `clipboard_copy_count` and excludes collectors with `status` in `("failed", "unsupported")`.

### 5.5 Entity Resolution & Graph Semantics
- `named_pipes_sample` represents **local IPC pipe entities** on the endpoint (`Workstation --OPENED_PIPE--> Named_Pipe`), not remote hostnames.
- `flow_events` / `connections_sample` `remote_addr` and `state` (`Win32 u32`) record socket endpoints; resolving IPs to internal hosts requires DHCP/CMDB enrichment, and `process_guid` / `event_id` link process starts to DNS queries and network flows.
