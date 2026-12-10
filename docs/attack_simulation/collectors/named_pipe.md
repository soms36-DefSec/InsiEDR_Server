# Collector Playbook: `named-pipe-monitor` (C2 & Lateral Movement Channels)

## 1. Intention & ML Relevance
- **Intention**: Verify that `named-pipe-monitor` enumerates `\\.\pipe\*` and flags suspicious C2/lateral-movement pipe names (`msagent_*`, `postex_*`, `status_*`, `*cobalt*`, `*meterpreter*`).
- **Insider Threat Rationale**: C2 frameworks (Cobalt Strike, Sliver) and PsExec-style lateral movement communicate over predictable SMB named pipes.
- **ML Model & Domain**: Consumed by **Model V3** `if_execution` (`named_pipe_event_count`) and **Deterministic Heuristics**.

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\named_pipe.rs`
- **`collector_id`**: `"named-pipe-monitor"` (Tier: `Routine`, Mode: `Poll`)
- **Trigger Mechanism**: Win32 `FindFirstFileW(r"\\.\pipe\*")` / `FindNextFileW` diffed against `PREV_PIPES`.
- **Exact Thresholds / Conditions**:
  - `is_suspicious_pipe_name` (lowercased): starts with `"msagent_"`, `"postex_"`, `"status_"`, or contains `"cobalt"` or `"meterpreter"`.
  - Increments `pipes_opened` and `suspicious_pipes_count`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (creates a harmless local named pipe `msagent_insiedr_test` for 70 seconds, then closes it):
```powershell
$pipe = New-Object System.IO.Pipes.NamedPipeServerStream("msagent_insiedr_test", [System.IO.Pipes.PipeDirection]::InOut)
Write-Host "Opened suspicious test pipe \\.\pipe\msagent_insiedr_test. Sleeping 70s..."
Start-Sleep -Seconds 70
$pipe.Dispose()
Write-Host "Closed test pipe."
```
- **Wait Timer**: Wait **70 seconds** while the pipe is open.
- **Cleanup / Rollback**: `$pipe.Dispose()` closes the named pipe cleanly.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "named-pipe-monitor"`, `status: "success"`, `quality.exact: true`, `pipes_opened >= 1`, `suspicious_pipes_count >= 1`.
  - `events[]` contains `action: "pipe_opened"`, `pipe_name: "msagent_insiedr_test"`, `suspicious: true`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "named-pipe-monitor"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, status, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'named-pipe-monitor'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `named_pipe_event_count >= 1` in Model V3 raw features.
