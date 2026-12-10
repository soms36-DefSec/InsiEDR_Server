# Collector Playbook: `short-Term_EDR_Feature` (Auth Velocity & Burst)

## 1. Intention & ML Relevance
- **Intention**: Verify that `short-Term_EDR_Feature` computes 300s and 3600s sliding-window authentication velocity (`auth_rate_300s`, `auth_fail_rate_300s`, `logon_velocity_zscore`) from Security Events `4624` and `4625`.
- **Insider Threat Rationale**: Rapid credential spraying or password-guessing bursts spike `edr_failed_auth_ratio_window` and `logon_velocity_zscore`.
- **ML Model & Domain**: Consumed by **Deterministic Heuristics** (`LOGON` / `detect_auth_burst`) and `server/risk/pipeline.py`.

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\short_term_edr.rs`
- **`collector_id`**: `"short-Term_EDR_Feature"` (Tier: `Routine`, Mode: `Replay`)
- **Trigger Mechanism**: Bookmarked Security Event Log replay (`4624`, `4625`) + 3600s in-memory `AUTH_RING`.
- **Exact Thresholds / Conditions**:
  - `logon_velocity_zscore = (auth_per_min_300 - 0.05) / 0.10`.
  - Any `4625` increments `edr_failed_auth_ratio_window` and `auth_fail_rate_300s`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (same safe single failed logon as `logon.md`, or 2 failed logons spaced 2 seconds apart):
```powershell
$secPass = ConvertTo-SecureString "WrongPasswordTest123!" -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$env:USERNAME", $secPass)
1..2 | ForEach-Object {
    Start-Process cmd.exe -ArgumentList "/c exit" -Credential $cred -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}
```
- **Wait Timer**: Wait **60 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**: None required.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "short-Term_EDR_Feature"`, `status: "success"`, `security_log_status: "available"`, `edr_auth_event_count_window >= 2`, `edr_failed_auth_ratio_window > 0`, `logon_velocity_zscore > 0`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "short-Term_EDR_Feature"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'short-Term_EDR_Feature'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `auth_fail_rate_300s > 0` and `fail_count_3600s >= 2`.
