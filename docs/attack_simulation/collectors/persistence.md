# Collector Playbook: `persistence-monitor` (Surviving Reboots)

## 1. Intention & ML Relevance
- **Intention**: Verify that `persistence-monitor` detects additions, modifications, and removals in Registry `Run`/`RunOnce` keys, `Winlogon`, Services, and `C:\Windows\System32\Tasks`.
- **Insider Threat Rationale**: Insiders or persistent backdoors establish `Run` keys or Scheduled Tasks to survive reboots and maintain unauthorized access.
- **ML Model & Domain**: Consumed by **Deterministic Heuristics** (`EXECUTION` / `IT_SABOTAGE` persistence) and **WindowSummary**.

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\persistence.rs`
- **`collector_id`**: `"persistence-monitor"` (Tier: `Inventory`, Mode: `Poll`)
- **Trigger Mechanism**: Win32 Registry API (`RegOpenKeyExW`, `RegEnumValueW`) + `C:\Windows\System32\Tasks` scan, diffed against `PREV_PERSISTENCE`.
- **Exact Thresholds / Conditions**:
  - Monitors `HKLM\...\Run`, `RunOnce`, `Winlogon` (`Shell`, `Userinit`), `HKU\S-1-5-21-*\Software\Microsoft\Windows\CurrentVersion\{Run, RunOnce}` (or `HKCU`), `HKLM\SYSTEM\CurrentControlSet\Services` (`Start` 1 or 2), and `C:\Windows\System32\Tasks`.
  - Any delta sets `entries_added >= 1` (or `entries_modified` / `entries_removed`) and `modifications_detected: true`.
- **Expected Wait Time**: **60–180 seconds** (Inventory tier poll).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (creates a harmless `Run` key pointing to `notepad.exe` or `cmd.exe /c echo`):
```powershell
$regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
New-ItemProperty -Path $regPath -Name "InsiEDR_Test_Persist" -Value "C:\Windows\System32\cmd.exe /c echo persist_test" -PropertyType String -Force
```
- **Wait Timer**: Wait **180 seconds** (Inventory tier).
- **Cleanup / Rollback**:
```powershell
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "InsiEDR_Test_Persist" -ErrorAction SilentlyContinue
```

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "persistence-monitor"`, `status: "success"`, `quality.exact: true`, `entries_added >= 1`, `modifications_detected: true`.
  - `changes[]` contains `action: "added"`, `target` with `InsiEDR_Test_Persist`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "persistence-monitor"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, status, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'persistence-monitor'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `entries_added >= 1` and `modifications_detected = true` in `collector_results`.
