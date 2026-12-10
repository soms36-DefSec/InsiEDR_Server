# Collector Playbook: `http` (Browser History & Cloud Uploads)

## 1. Intention & ML Relevance
- **Intention**: Verify that `http` (`browser_history.rs`) polls Chrome/Edge/Brave/Firefox SQLite history DBs and flags `file_sharing_kw` (`drive.google`, `onedrive`, `dropbox`, `mega.nz`, `wetransfer`, `box.com`), `job_search_kw`, and `suspicious_tlds` (`.ru`, `.cn`, `.tk`, `.xyz`, `.top`, `.pw`).
- **Insider Threat Rationale**: Insiders visit personal cloud storage or job-search sites before/during data exfiltration.
- **ML Model & Domain**: Consumed by **Model V3** `if_web_network` (`http_request_count`, `unique_domain_count`, `new_domain_count`, `external_domain_ratio`, `domain_access_entropy`, `file_sharing_visit_count`) and **CLOUD_EXFILTRATION_PRECURSOR**.

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\browser_history.rs`
- **`collector_id`**: `"http"` (Tier: `Inventory`, Mode: `Poll`)
- **Trigger Mechanism**: SQLite DB copy+read (`History` / `places.sqlite`) + Managed Browser Extension IPC (`upload_attempt`, `confirmed_upload`, `paste`).
- **Exact Thresholds / Conditions**:
  - Visiting `mega.nz` or `wetransfer.com` increments `file_sharing_site_visits` / `file_sharing_visit_count`.
  - Visiting `linkedin.com` or `indeed.com` increments `job_search_site_visits`.
- **Expected Wait Time**: **60–180 seconds** (Inventory tier).

## 3. Step-by-Step "Do It Yourself" Attack Guide
1. Open **Chrome** or **Edge** on the test endpoint.
2. Navigate to `https://mega.nz` (or `https://wetransfer.com`) and `https://www.linkedin.com` (just load the landing page—no login or upload needed).
3. Close or leave the tab open so the browser flushes its SQLite `History` WAL.
- **Wait Timer**: Wait **180 seconds** (Inventory tier).
- **Cleanup / Rollback**: Clear test URLs from browser history if desired.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "http"`, `status: "success"`, `browser_db_found: true`, `http_request_count >= 2`, `file_sharing_visit_count >= 1`, `job_search_site_visits >= 1`.
  - `visit_events[]` contains `action: "web_visit"`, `category: "file_sharing"`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "http"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, username, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'http'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `file_sharing_visit_count >= 1`, `http_request_count >= 2`; `prob_CLOUD_EXFILTRATION_PRECURSOR` elevated.
