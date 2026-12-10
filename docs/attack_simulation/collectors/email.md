# Collector Playbook: `email-monitor` (Outbound Email & SMTP)

## 1. Intention & ML Relevance
- **Intention**: Verify that `email-monitor` detects installed email clients, active SMTP connections (`25`, `465`, `587`, `2525`), and outbound attachment/send events from `C:\ProgramData\InsiEDR\mail_audit.jsonl`.
- **Insider Threat Rationale**: Insiders email sensitive spreadsheets or source code to personal external addresses (`gmail.com`, `proton.me`).
- **ML Model & Domain**: Consumed by **Model V3** `if_web_network` (`outbound_attachment_count`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\email.rs`
- **`collector_id`**: `"email-monitor"` (Tier: `Routine`, Mode: `Poll`)
- **Trigger Mechanism**: Profile scan + TCP socket poll (`SMTP_PORTS = [25, 465, 587, 2525]`) + `C:\ProgramData\InsiEDR\mail_audit.jsonl` tailing.
- **Exact Thresholds / Conditions**:
  - Appending a JSONL record to `C:\ProgramData\InsiEDR\mail_audit.jsonl` increments `confirmed_sends` and `outbound_attachment_count`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **Administrator PowerShell** (appends a harmless test audit line to `mail_audit.jsonl` simulating an external email with 1 attachment):
```powershell
$auditPath = "C:\ProgramData\InsiEDR\mail_audit.jsonl"
$entry = @{
    event_id = [guid]::NewGuid().ToString()
    timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    sender = "$env:USERNAME@corp.local"
    recipients = @("personal_test@gmail.com")
    subject = "InsiEDR Test Exfil"
    attachment_count = 1
    attachments = @("confidential_test.xlsx")
} | ConvertTo-Json -Compress
Add-Content -Path $auditPath -Value $entry -Encoding utf8
```
- **Wait Timer**: Wait **60 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**: No rollback needed (or remove the test line if desired).

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "email-monitor"`, `status: "success"`, `coverage_status: "available"`, `confirmed_sends >= 1`, `outbound_attachment_count >= 1`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "email-monitor"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, username, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'email-monitor'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `outbound_attachment_count >= 1` in Model V3 raw features.
