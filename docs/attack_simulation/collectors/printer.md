# Collector Playbook: `print-monitor` (Physical & Virtual Printing)

## 1. Intention & ML Relevance
- **Intention**: Verify that `print-monitor` enumerates installed printers (`EnumPrintersW`) and replays `Microsoft-Windows-PrintService/Operational` events (`307` completed, `800` submitted, `310` canceled).
- **Insider Threat Rationale**: Insiders print sensitive documents to physical printers or `Microsoft Print to PDF` to bypass digital DLP.
- **ML Model & Domain**: Consumed by **Deterministic Heuristics** (`FILE` / exfiltration) and **WindowSummary**.

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\printer.rs`
- **`collector_id`**: `"print-monitor"` (Tier: `Routine`, Mode: `Replay`)
- **Trigger Mechanism**: `winspool.drv!EnumPrintersW` + `wevtapi.dll` replay on `Microsoft-Windows-PrintService/Operational`.
- **Exact Thresholds / Conditions**:
  - Any print job (Event `307` / `800`) increments `print_jobs_completed` / `print_jobs_submitted` and `print_pages_total`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (prints a 1-page test file to `Microsoft Print to PDF` in `C:\Temp`):
```powershell
New-Item -ItemType Directory -Path "C:\Temp" -Force | Out-Null
"InsiEDR Print Exfil Test" | Out-File "C:\Temp\insiedr_print_src.txt"
# Or open Notepad on C:\Temp\insiedr_print_src.txt, press Ctrl+P, select "Microsoft Print to PDF", and save to C:\Temp\insiedr_print_out.pdf
Start-Process notepad.exe "C:\Temp\insiedr_print_src.txt"
```
1. In Notepad, press `Ctrl+P`, select **Microsoft Print to PDF**, click **Print**, and save to `C:\Temp\insiedr_print_out.pdf`.
- **Wait Timer**: Wait **60 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**:
```powershell
Remove-Item "C:\Temp\insiedr_print_src.txt", "C:\Temp\insiedr_print_out.pdf" -Force -ErrorAction SilentlyContinue
```

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "print-monitor"`, `status: "success"`, `print_operational_log_enabled: true`, `print_jobs_completed >= 1`, `print_pages_total >= 1`.
  - `events[]` contains `win_event_id: 307`, `outcome: "completed"`, `printer_kind: "virtual_pdf_xps"`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "print-monitor"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, username, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'print-monitor'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `print_jobs_completed >= 1` and `print_pages_total >= 1` in `collector_results`.
