# Collector Playbook: `memory-scanner` (In-Memory / Fileless Attacks)

## 1. Intention & ML Relevance
- **Intention**: Verify that `memory-scanner` detects unbacked `RWX` (`PAGE_EXECUTE_READWRITE`) memory allocations and reflective PE (`MZ`) headers in high-risk processes.
- **Insider Threat Rationale**: Advanced insiders or compromised sessions execute fileless payloads in memory (`powershell.exe`, `rundll32.exe`) to evade disk-based antivirus.
- **ML Model & Domain**: Consumed by **Model V3** `if_execution` (`memory_dump_attempt_count` / IOA-003) and **Deterministic Heuristics** (`EXECUTION` / `S1_INJECTION`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\memory_scanner.rs`
- **`collector_id`**: `"memory-scanner"` (Tier: `Memory`, Mode: `Poll`)
- **Trigger Mechanism**: Win32 `CreateToolhelp32Snapshot` -> `OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)` -> `VirtualQueryEx` + `ReadProcessMemory`.
- **Exact Thresholds / Conditions**:
  - Targets Tier 0 (`powershell`, `cmd.exe`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`, `explorer`, `winword`, `excel`) and Tier 1 (`svchost`, `spoolsv`), up to `MAX_SCANNED_PROCESSES = 25`.
  - Flags `MEM_COMMIT` + `MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE` (`0x40`) -> `"Unbacked RWX Shellcode Allocation"`.
  - **JIT Suppression**: For `powershell.exe`, `!has_mz && (!is_rwx || RegionSize <= 131_072)` is suppressed, so allocate **> 128 KiB** (e.g., `262144` bytes = 256 KiB) to guarantee detection.
  - Sets `status: "critical"` and `threats_detected > 0`.
- **Expected Wait Time**: **60–180 seconds** (Memory tier poll cycle).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (allocates a 256 KiB empty `RWX` region, sleeps 90s so the scanner catches it, then frees it—no shellcode is executed):
```powershell
$code = @"
using System;
using System.Runtime.InteropServices;
public class MemTest {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr VirtualAlloc(IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool VirtualFree(IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);
}
"@
Add-Type -TypeDefinition $code
# 0x3000 = MEM_COMMIT | MEM_RESERVE, 0x40 = PAGE_EXECUTE_READWRITE, 262144 = 256 KiB (> 128 KiB JIT threshold)
$ptr = [MemTest]::VirtualAlloc([IntPtr]::Zero, [UIntPtr]262144, 0x3000, 0x40)
Write-Host "Allocated 256 KiB RWX at $ptr. Sleeping 90s for memory-scanner..."
Start-Sleep -Seconds 90
[MemTest]::VirtualFree($ptr, [UIntPtr]0, 0x8000) | Out-Null
Write-Host "Freed test RWX region."
```
- **Wait Timer**: Wait **90 seconds** while the script sleeps, then **10 seconds** for `WakeCritical` delivery.
- **Cleanup / Rollback**: `VirtualFree` automatically cleans up the allocation at the end of the script.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "memory-scanner"`, `status: "critical"`, `threats_detected >= 1`, `unbacked_executable_regions >= 1`.
  - `sample_threats[]` contains `process_name: "powershell.exe"`, `threat_type: "Unbacked RWX Shellcode Allocation"`, `region_size: 262144`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "memory-scanner"` and `status = "critical"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, status, process_name, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'memory-scanner' AND status = 'critical'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `unbacked_executable_regions >= 1` in raw telemetry; `IOA-003` may also fire if `MZ` header is present.
