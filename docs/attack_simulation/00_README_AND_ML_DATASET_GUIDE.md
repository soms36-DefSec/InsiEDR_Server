# InsiEDR Hands-On Insider Attack Simulation & ML Dataset Generation Guide

## 1. Intention
This documentation suite serves a **dual purpose** for both **Security/EDR Validation** and **Machine Learning Data Engineering**:
1. **Hands-On Collector Verification**: Provide step-by-step, non-destructive, reversible instructions for you to personally execute insider-threat actions on a Windows test endpoint so that InsiEDR detects you and proves—with concrete agent, server, and database evidence—that every collector works end-to-end.
2. **Clean, Labeled ML Dataset Generation**: Provide exact time-windowed extraction and labeling procedures (`/api/export/logs`, `/api/export/collector-dataset`, `/api/v1/exports`, ClickHouse `telemetry_events`, PostgreSQL `collector_results`) so the ML Team receives clean, ambiguity-free attack telemetry aligned with **Model V3** (`v3_daily40_observed_v1`, 40 raw features, 8 scenario classes) and **Deterministic Heuristics**.

> **Scope**: Every collector name, threshold, event ID, JSON field, SQL table, and API endpoint in this suite was verified directly against `InsiEDR-agent` (`src/collectors/`, `src/engine/`, `src/core/window.rs`, `src/transport/sender.rs`) and `InsiEDR_Server` (`model/`, `heuristics/`, `server/`).

---

## 2. Pre-Flight Setup (Do This First)

Before running any attack playbook, verify that the Windows endpoint agent is healthy and capture a clean baseline window.

### 2.1 Verify Agent Services & Health
Run in **Administrator PowerShell**:
```powershell
# 1. Check Session 0 service and Session 1+ user-mode broker
Get-Process -Name insiedr-service, insiedr-broker -ErrorAction SilentlyContinue |
    Select-Object Name, Id, SessionId, StartTime

# 2. Run built-in agent self-check
& "C:\Program Files\InsiEDR\insiedr-service.exe" --self-check

# 3. Tail the local service log (rotates at 10 MiB)
Get-Content "C:\ProgramData\InsiEDR\logs\insiedr-service.log" -Tail 30
```

### 2.2 Record `t_start` and Capture a Clean Baseline
1. Record your exact UTC start time before any test action:
   ```powershell
   $t_start = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
   Write-Host "Attack Window t_start: $t_start"
   ```
2. Wait **180 seconds** (one full `WINDOW_DURATION_SECS = 180` window) idle or with normal activity so Model V3 and ClickHouse/PostgreSQL have a clean pre-attack baseline.
3. Verify your `egress_profile` in `C:\ProgramData\InsiEDR\agent_config.json`:
   - **`Default`**: Critical events (`status: "critical"`, `ioa_triggered`, `honeytoken_hit`, `high_risk`) flush immediately via `WakeCritical` (`critical_lane_min_interval_ms = 5000`); routine/bookmarked events flush on `collect_cycle` (60s) or `WindowSummary` (180s + `enrollment_phase_offset_secs` `[0..179]`).
   - **`Strict`**: At most 1 HTTP request per scheduled 180s slot; critical events are frozen immediately to `C:\ProgramData\InsiEDR\spool.db` (`priority = 2`) and drain ahead of routine batches at the next scheduled slot.

---

## 3. Safety & Cleanup Rules
1. **Authorized Lab/Sandbox Only**: Execute these playbooks **only** on your designated test Windows endpoint connected to your test/lab InsiEDR Server.
2. **Strictly Non-Destructive & Reversible**:
   - Never run real malware, real ransomware, or destructive commands (`vssadmin delete shadows`, real LSASS memory dumps of production credentials).
   - Use the provided **safe, reversible** PowerShell/CMD/Explorer actions (e.g., harmless `OpenProcess` handle requests, `C:\Users\Public\Admin_Passwords.xlsx` decoy edits, `HKCU\...\Run` test entries, `C:\Temp\insiedr_test\` scratch folders).
3. **Mandatory Rollback**: Always run the **Cleanup / Rollback** section at the end of each playbook and record `t_end`:
   ```powershell
   $t_end = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
   Write-Host "Attack Window t_end: $t_end"
   ```

---

## 4. How to Extract & Label Logs for the ML Team

### 4.1 Option A: Streaming Export API (`/api/export/logs`)
Pull all raw collector events between `t_start` and `t_end` as NDJSON or CSV:
```bash
# NDJSON (recommended for ML ingestion)
curl -s -H "Authorization: Bearer <API_TOKEN>" \
  "https://<SERVER_HOST>/api/export/logs?format=jsonl&start_time=${t_start}&end_time=${t_end}&hostname=<TEST_HOST>&include_payload=true&limit=50000" \
  -o "attack_${ATTACK_ID}.jsonl"

# Per-collector flattened CSV
curl -s -H "Authorization: Bearer <API_TOKEN>" \
  "https://<SERVER_HOST>/api/export/collector-dataset.csv?collector=<COLLECTOR_ID>&start_date=${t_start}&end_date=${t_end}" \
  -o "collector_${COLLECTOR_ID}_${ATTACK_ID}.csv"
```

### 4.2 Option B: Asynchronous SOC Export (`POST /api/v1/exports`)
For large multi-scenario runs (up to 400,000 rows):
```bash
curl -s -X POST "https://<SERVER_HOST>/api/v1/exports" \
  -H "Authorization: Bearer <API_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "format": "ndjson",
    "max_rows": 100000,
    "include_payload": true,
    "search": {
      "time_range": { "start": "'"${t_start}"'", "end": "'"${t_end}"'" },
      "filters": { "hostname": "<TEST_HOST>" },
      "sort": "event_time_asc"
    }
  }'
```
Then poll `GET /api/v1/exports/{export_id}` and download via `GET /api/v1/exports/{export_id}/download`.

### 4.3 Option C: Direct ClickHouse & PostgreSQL Queries
- **ClickHouse (`insiedr_analytics.telemetry_events`)**:
  ```sql
  SELECT event_id, event_time, collector_name, status, severity,
         event_action, process_name, file_path, dest_ip, summary_preview, raw_payload_json
  FROM insiedr_analytics.telemetry_events
  WHERE hostname = '<TEST_HOST>'
    AND event_time >= parseDateTimeBestEffort('<t_start>')
    AND event_time <= parseDateTimeBestEffort('<t_end>')
  ORDER BY event_time ASC;
  ```
- **PostgreSQL (`collector_results`)**:
  ```sql
  SELECT id, collector, collector_collected_at, status, severity,
         event_action, process_name, summary_preview, payload_json
  FROM collector_results
  WHERE hostname = '<TEST_HOST>'
    AND collector_collected_at BETWEEN '<t_start>' AND '<t_end>'
  ORDER BY collector_collected_at ASC;
  ```

### 4.4 Labeling Standard for the ML Team
Tag every exported window/event record with:
- `attack_id`: Unique run ID (e.g., `ATK-LSASS-20261210-01`)
- `scenario`: One of Model V3's 8 classes (`BENIGN`, `CLOUD_EXFILTRATION_PRECURSOR`, `CREDENTIAL_DUMP`, `DATA_HOARDING`, `IT_SABOTAGE`, `USB_EXFILTRATION_PRECURSOR`, `HONEYTOKEN_TRIP`, `KILL_CHAIN_APT`)
- `collector`: Exact `collector_id` (e.g., `lsass-monitor`, `decoy-monitor`)
- `label`: `1` (attack) or `0` (baseline)

> **Model V3 Daily40 Note**: Model V3 (`v3_daily40_observed_v1`) operates on completed UTC host-days (`endpoint_daily_feature_rollups`) and requires `observation_complete = 1`, `feature_contract_verified = 1`, `sensor_coverage_verified = 1`, `timezone_verified = 1`, and `journal_gap_detected = 0`. Never fill unavailable sensor fields with `0`.
