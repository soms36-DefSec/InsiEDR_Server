# Collector Playbook: `clipboard-monitor` (Clipboard Exfiltration)

## 1. Intention & ML Relevance
- **Intention**: Verify that `clipboard-monitor` tracks `GetClipboardSequenceNumber()` deltas (via `insiedr-broker` IPC in Session 1+) and increments `clipboard_changes`.
- **Insider Threat Rationale**: Insiders copy-paste source code, customer PII, or credentials into personal webmail or AI chat tools.
- **ML Model & Domain**: Consumed by **Model V3** `if_execution` (`clipboard_copy_count`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\clipboard.rs`
- **`collector_id`**: `"clipboard-monitor"` (Tier: `Routine`, Mode: `Subscription`)
- **Trigger Mechanism**: Broker IPC (`BrokerSessionStore::drain_clipboard_sessions`) in Session 0, or `GetClipboardSequenceNumber()` in interactive sessions.
- **Exact Thresholds / Conditions**:
  - Any `SetClipboard` / `Ctrl+C` increments `clipboard_changes` (`sequence_delta >= 1`) and records `foreground_app`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (or press `Ctrl+C` 3 times on any text in Notepad):
```powershell
1..3 | ForEach-Object {
    Set-Clipboard -Value "InsiEDR_Secret_Clipboard_Test_$_"
    Start-Sleep -Milliseconds 500
}
```
- **Wait Timer**: Wait **60 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**:
```powershell
Set-Clipboard -Value " "
```

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "clipboard-monitor"`, `status: "success"`, `monitor_active: true`, `clipboard_changes >= 3`, `feature_quality.clipboard_changes` = `"observed_broker_sequence_delta"` (or `"observed_sequence_delta"`).
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "clipboard-monitor"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, username, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'clipboard-monitor'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `clipboard_copy_count >= 3` in Model V3 raw features.
