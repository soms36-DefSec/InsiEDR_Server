# Collector Playbook: `process-watcher` (Execution & LOLBins)

## 1. Intention & ML Relevance
- **Intention**: Verify that `process-watcher` captures real-time ETW `Kernel-Process` starts/stops, parent-child (`ppid` -> `pid`) trees, Authenticode signature status, command-line redaction, and temp-folder/tunneling process flags.
- **Insider Threat Rationale**: Insiders and attackers abuse built-in Windows binaries (LOLBins like `powershell.exe`, `cmd.exe`, `rundll32.exe`) or stage tools in `%TEMP%` to execute scripts without dropping traditional malware.
- **ML Model & Domain**: Consumed by **Model V3** `if_execution` (`mean_process_count`, `peak_process_count`, `admin_process_count`, `temp_exec_count`) and **Deterministic Heuristics** (`EXECUTION` domain).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\process_watcher.rs`
- **`collector_id`**: `"process-watcher"` (Tier: `Routine`, Mode: `Subscription`)
- **Trigger Mechanism**: Real-time ETW `Kernel-Process` (`EtwCollectorHub::drain_process_events()`) + `ProcessRegistry` + `WinVerifyTrust` Authenticode cache + `CreateToolhelp32Snapshot` baseline.
- **Exact Thresholds / Conditions**:
  - `executables_from_temp_folder`: `image_path` contains `\temp\` or `\tmp\`.
  - `tunneling_process_count`: `name` matches `["ngrok", "ssh", "plink", "localtunnel", "chisel", "frpc"]`.
  - `admin_process_count`: `user_sid` is `S-1-5-18` (SYSTEM) or `S-1-5-32-544` (Administrators).
  - `cmd_redaction_enabled`: Redacts `--password`, `-p`, `--token`, `--secret`, `Bearer `, `Basic `, etc.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`) for routine events, or **180 seconds** for `WindowSummary`.

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (non-destructive):
```powershell
# 1. Copy a benign Windows binary (ping.exe) to %TEMP% and run it
$tempExe = "$env:TEMP\insiedr_test_ping.exe"
Copy-Item "$env:SystemRoot\System32\ping.exe" $tempExe -Force
& $tempExe 127.0.0.1 -n 2

# 2. Spawn a parent-child chain with a redacted secret flag
cmd.exe /c "powershell.exe -NoProfile -Command `"Write-Host 'InsiEDR_Test_Child' --token=SecretTest123`""
```
- **Wait Timer**: Wait **60 seconds** (or **180 seconds** under `Strict` egress profile).
- **Cleanup / Rollback**:
```powershell
Remove-Item "$env:TEMP\insiedr_test_ping.exe" -Force -ErrorAction SilentlyContinue
```

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - In `insiedr-service.log` / local payload: `collector: "process-watcher"`, `status: "success"`, `quality.exact: true`, `quality.elevated: true`, `etw_realtime_active: true`.
  - `processes` / `lifecycle_details.starts` contains `insiedr_test_ping.exe` with `source: "etw-kernel-realtime"`, and `cmd_redacted` masks `SecretTest123`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "process-watcher"` and `process_name = "insiedr_test_ping.exe"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, process_name, event_action, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'process-watcher' AND process_name LIKE '%insiedr_test_ping%'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `temp_exec_count` >= 1, `mean_process_count` and `peak_process_count` populated (`>= 0`, non-null).
