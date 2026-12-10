# Collector Playbook: `lsass-monitor` (Credential Access)

## 1. Intention & ML Relevance
- **Intention**: Verify that `lsass-monitor` detects non-allowlisted processes requesting dangerous access masks (`PROCESS_VM_READ`, `PROCESS_VM_OPERATION`, `PROCESS_DUP_HANDLE`) against `lsass.exe`.
- **Insider Threat Rationale**: Insiders escalating privileges or pivoting laterally attempt to dump credentials from `lsass.exe` memory.
- **ML Model & Domain**: Consumed by **Model V3** `if_execution` (`lsass_handle_request_count`), **CREDENTIAL_DUMP** class & behavior head, and **Deterministic Heuristics** (`CREDENTIAL` / `S1_CRED_DUMP`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\lsass.rs`
- **`collector_id`**: `"lsass-monitor"` (Tier: `Routine`, Mode: `Replay`)
- **Trigger Mechanism**: Dual source: Real-time ETW `Kernel-Audit-API-Calls` (`OpenProcess`) + bookmarked Security Event Log `4656` (`EVENT_OBJECT_HANDLE`) and `4663` (`EVENT_OBJECT_ACCESS`).
- **Exact Thresholds / Conditions**:
  - `LSASS_SUSPICIOUS_ACCESS_MASK = 0x0008 | 0x0010 | 0x0040` (`PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE`).
  - `BENIGN_LSASS_PROCESSES` allowlist: `svchost.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `msmpeng.exe`, `wmiprvse.exe`, `insiedr-service.exe`.
  - Any other `source_process` requesting `0x0010` (or `0x1FFFFF` `PROCESS_ALL_ACCESS`) on `lsass.exe` sets `credential_dumping_suspected: true` and `status: "critical"`, `severity: 95`.
- **Expected Wait Time**: **Immediate (< 10 seconds)** under `Default` egress (`WakeCritical` when `status == "critical"`), or next **180-second** slot under `Strict`.

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **Administrator PowerShell** (harmless `OpenProcess` handle request—does **not** read or dump memory):
```powershell
$code = @"
using System;
using System.Runtime.InteropServices;
public class LsassTest {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);
}
"@
Add-Type -TypeDefinition $code
$lsassPid = (Get-Process lsass).Id
# 0x0010 = PROCESS_VM_READ
$h = [LsassTest]::OpenProcess(0x0010, $false, $lsassPid)
if ($h -ne [IntPtr]::Zero) { [LsassTest]::CloseHandle($h) | Out-Null }
Write-Host "Harmless OpenProcess(PROCESS_VM_READ) attempted on lsass.exe (PID $lsassPid)"
```
- **Wait Timer**: Wait **10 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**: No persistent artifacts created; handle is closed immediately.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "lsass-monitor"`, `status: "critical"`, `coverage_status: "available"`, `credential_dumping_suspected: true`, `severity: 95`, `feature_quality.credential_dumping_suspected: "observed"`.
  - `events[]` contains `source_process` (`powershell.exe`), `target_object: "lsass.exe"`, `access_mask` (`0x10` / `0x0010`), `suspicious: true`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "lsass-monitor"` and `status = "critical"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, status, severity, process_name, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'lsass-monitor' AND status = 'critical'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `lsass_handle_request_count` >= 1; `prob_CREDENTIAL_DUMP` and `behavior_probability_CREDENTIAL_DUMP` elevated.
