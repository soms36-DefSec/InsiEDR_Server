# Scenario 02: Credential Access & Lateral Movement

## 1. Intention & ML Relevance
- **Intention**: Execute a safe, non-destructive credential-access and lateral-movement chain triggering `process-watcher`, `short-Term_EDR_Feature`, `logon`, `lsass-monitor`, `memory-scanner`, `wmi-activity`, `named-pipe-monitor`, and `ioa-alerts`.
- **ML Labels**: `CREDENTIAL_DUMP`, `KILL_CHAIN_APT` (Model V3 + Deterministic Heuristics `S1_CRED_DUMP`, `S1_INJECTION`).

## 2. Timed Step-by-Step Script

### Minute 0: Discovery & Auth Burst (`process-watcher`, `logon`, `short-Term_EDR_Feature`, `ioa-alerts`)
1. Record `$t_start = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")`.
2. Run a harmless temp-folder binary (`collectors/process_watcher.md`), a single failed logon (`collectors/logon.md`), and the `IOA-005` echo string (`collectors/ioa_alerts.md`).

### Minute 1: Safe LSASS & Memory Access (`lsass-monitor`, `memory-scanner`)
1. Run the harmless `OpenProcess(0x0010)` snippet against `lsass.exe` (`collectors/lsass.md`).
2. Run the 256 KiB `VirtualAlloc(PAGE_EXECUTE_READWRITE)` 90s sleep snippet (`collectors/memory_scanner.md`).

### Minute 2: WMI & Named Pipe (`wmi-activity`, `named-pipe-monitor`)
1. Run `Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "cmd.exe /c echo insiedr_wmi_s2" }`.
2. Open `\\.\pipe\msagent_insiedr_s2` for 70 seconds (`collectors/named_pipe.md`).

### Minute 4–7: Wait & Cleanup
1. Wait **180 seconds** for `WindowSummary` to seal and flush.
2. Record `$t_end = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")`.
3. Cleanup: Remove `%TEMP%\insiedr_test_ping.exe` if created.

## 3. Confirmation & ML Export
Export `t_start`..`t_end` via `/api/export/logs?format=jsonl` and tag with `scenario: "CREDENTIAL_DUMP"` / `"KILL_CHAIN_APT"`.
