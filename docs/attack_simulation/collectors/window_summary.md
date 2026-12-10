# Collector Playbook: `window-summary` (180-Second Immutable Window Rollup)

## 1. Intention & ML Relevance
- **Intention**: Verify that `ServiceWindow` (`src/core/window.rs`) seals immutable 180-second half-open `[start_unix_ms, end_unix_ms)` windows into `spool.db` (`window_state`) and delivers `collector: "window-summary"` to the server.
- **Insider Threat Rationale**: Provides loss-free, phase-staggered 180s aggregations of all 23 collectors for Model V3 daily rollups.
- **ML Model & Domain**: Primary feed for **Model V3** (`endpoint_daily_feature_rollups`, `v3_daily40_observed_v1`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\core\window.rs`
- **`collector_id`**: `"window-summary"` (Virtual collector)
- **Trigger Mechanism**: `ServiceWindow::seal_open_window` when `now_ms >= bounds.end_unix_ms` (`WINDOW_DURATION_SECS = 180`, staggered by `enrollment_phase_offset_secs` `[0..179]`).
- **Expected Wait Time**: **180 seconds** (+ up to 179s phase offset on first boundary).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run any 2–3 collector playbooks (e.g., `clipboard.md`, `dns.md`, `process_watcher.md`) and wait **180 seconds** for the window to seal and flush.
- **Wait Timer**: Wait **180 seconds**.
- **Cleanup / Rollback**: None required.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - In `insiedr-service.log`: window sealed and `window-summary` packed/acked.
  - `collector: "window-summary"`, `status: "success"`, `quality.exact: true`.
- **Server / Dashboard Proof**:
  - **ClickHouse**:
    ```sql
    SELECT event_time, status, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'window-summary'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `endpoint_daily_feature_rollups` updated for the current UTC `review_date`.
