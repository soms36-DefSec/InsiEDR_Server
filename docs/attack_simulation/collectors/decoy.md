# Collector Playbook: `decoy-monitor` (Honeytoken / Canary)

## 1. Intention & ML Relevance
- **Intention**: Verify that `decoy-monitor` immediately detects tampering (`content_modified`, `deleted_tamper`, `oversized_tamper`) with the canary file `C:\Users\Public\Admin_Passwords.xlsx` and emits a `critical` alert.
- **Insider Threat Rationale**: Insiders snooping for privileged credentials or ransomware encrypting public shares touch decoy/canary files.
- **ML Model & Domain**: Consumed by **Model V3** `if_execution` (`decoy_access_count`), **HONEYTOKEN_TRIP** class & behavior head, and **Deterministic Heuristics** (`DECEPTION` / `HONEYTOKEN`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\decoy.rs`
- **`collector_id`**: `"decoy-monitor"` (Tier: `Routine`, Mode: `Poll`)
- **Trigger Mechanism**: File system poll + read/metadata check on `C:\Users\Public\Admin_Passwords.xlsx`.
- **Exact Thresholds / Conditions**:
  - Any modification away from `DECOY_CONTENT_V1`/`V2` (36 bytes), deletion, or size > 64 KiB triggers `status: "critical"`, `threat_triggered: true`, `decoy_access_count: 1`, `severity: 90`, `trigger_reason: "content_modified"` (or `"deleted_tamper"`).
- **Expected Wait Time**: **Immediate (< 10 seconds)** after the next poll (`WakeCritical`), or **180 seconds** under `Strict`.

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (appends a test string to the canary file, then lets `decoy-monitor` auto-restore it or restores it):
```powershell
$decoy = "C:\Users\Public\Admin_Passwords.xlsx"
# Backup original 36-byte canary content
$orig = [System.IO.File]::ReadAllBytes($decoy)
# Tamper with canary file
Add-Content -Path $decoy -Value "INSIDER_TAMPER_TEST"
Write-Host "Tampered with decoy file $decoy"
```
- **Wait Timer**: Wait **60 seconds** for the poll + `WakeCritical` delivery.
- **Cleanup / Rollback**:
```powershell
[System.IO.File]::WriteAllBytes("C:\Users\Public\Admin_Passwords.xlsx", $orig)
```

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "decoy-monitor"`, `status: "critical"`, `threat_triggered: true`, `decoy_access_count: 1`, `trigger_reason: "content_modified"`, `severity: 90`, `affected_object: "C:\\Users\\Public\\Admin_Passwords.xlsx"`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "decoy-monitor"` and `status = "critical"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, status, severity, file_path, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'decoy-monitor' AND status = 'critical'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `decoy_access_count >= 1`; `prob_HONEYTOKEN_TRIP` and `behavior_probability_HONEYTOKEN_TRIP` elevated.
