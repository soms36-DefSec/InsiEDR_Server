# Collector Playbook: `logon` (Identity & Authentication)

## 1. Intention & ML Relevance
- **Intention**: Verify that `logon` replays Security Event Log authentication events (`4624`, `4625`, `4776`, `4778`, `4779`, `1102`) and tracks active WTS sessions (`WTSEnumerateSessionsW`).
- **Insider Threat Rationale**: Brute-force attempts (`4625`), off-hours logons, or RDP session hijacking (`4778`/`4779`) indicate account takeover or unauthorized access.
- **ML Model & Domain**: Consumed by **Model V3** `if_identity` (`successful_logons`, `failed_logons`, `after_hours_logon_ratio`, `unique_pc_count`, `pc_access_entropy`, `interactive_duration_seconds`, `mean_session_duration_seconds`, `weekend_activity`) and **Deterministic Heuristics** (`LOGON`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\logon.rs`
- **`collector_id`**: `"logon"` (Tier: `Routine`, Mode: `Replay`)
- **Trigger Mechanism**: Bookmarked Security Event Log replay (`4624`, `4625`, `4634`, `4647`, `4778`, `4779`, `4776`, `4740`, `1102`) + `WTSEnumerateSessionsW`.
- **Exact Thresholds / Conditions**:
  - Failed logon (`4625`) increments `failed_logons` and `failed_auth_total`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (triggers a harmless failed local logon `4625` using `runas` or `LogonUser` with a wrong password—**do not** exceed your account lockout threshold):
```powershell
# Single failed logon attempt (Event 4625)
$secPass = ConvertTo-SecureString "WrongPasswordTest123!" -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$env:USERNAME", $secPass)
Start-Process cmd.exe -ArgumentList "/c exit" -Credential $cred -ErrorAction SilentlyContinue
```
- **Wait Timer**: Wait **60 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**: None required (only 1 failed logon, safe from lockout).

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "logon"`, `status: "success"`, `security_log_status: "available"`, `failed_logons >= 1`, `failed_auth_total >= 1`.
  - `recent_events[]` contains `win_event_id: 4625`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "logon"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, username, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'logon'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `failed_logons >= 1` and `successful_logons >= 1` in Model V3 raw features.
