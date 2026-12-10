# Collector Playbook: `wmi-activity` (Fileless Lateral Movement & Persistence)

## 1. Intention & ML Relevance
- **Intention**: Verify that `wmi-activity` replays `Microsoft-Windows-WMI-Activity/Operational` (Events `5857`, `5858`, `5859`, `5860`, `5861`) and flags `Win32_Process.Create` or permanent WMI consumers as `lateral_movement_suspected: true`.
- **Insider Threat Rationale**: Insiders use WMI (`Win32_Process.Create`) for fileless remote execution or `CommandLineEventConsumer` for stealthy persistence.
- **ML Model & Domain**: Consumed by **Model V3** `if_execution` (`wmi_query_count`) and **Deterministic Heuristics** (`EXECUTION`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\wmi_activity.rs`
- **`collector_id`**: `"wmi-activity"` (Tier: `Routine`, Mode: `Replay`)
- **Trigger Mechanism**: Bookmarked Event Log replay via `wevtapi.dll` on `Microsoft-Windows-WMI-Activity/Operational`.
- **Exact Thresholds / Conditions**:
  - `suspicious_lateral` is `true` if:
    1. `Consumer` contains `"commandlineeventconsumer"` or `"activescripteventconsumer"`, OR
    2. `Operation`/`Query` contains `"win32_process"` AND (`"create"` OR `"execmethod"`), OR
    3. `win_event_id == 5858` with a non-local `ClientMachine`.
  - Sets `status: "critical"`, `lateral_movement_suspected: true`, `severity: 85`.
- **Expected Wait Time**: **Immediate (< 10 seconds)** under `Default` (`WakeCritical`), or **180 seconds** under `Strict`.

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (spawns a harmless `cmd.exe /c echo` via `Win32_Process.Create`):
```powershell
Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "cmd.exe /c echo insiedr_wmi_test" }
```
- **Wait Timer**: Wait **10 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**: Process exits immediately; no persistent artifacts.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "wmi-activity"`, `status: "critical"`, `coverage_status: "available"`, `lateral_movement_suspected: true`, `severity: 85`.
  - `events[]` contains `suspicious_lateral: true` and `operation` referencing `Win32_Process::Create`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "wmi-activity"` and `status = "critical"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, status, severity, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'wmi-activity' AND status = 'critical'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `wmi_query_count >= 1` in Model V3 raw features.
