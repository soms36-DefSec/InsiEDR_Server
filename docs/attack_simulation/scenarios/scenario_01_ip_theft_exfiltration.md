# Scenario 01: IP Theft & Multi-Channel Exfiltration

## 1. Intention & ML Relevance
- **Intention**: Execute a realistic, non-destructive end-to-end intellectual property theft chain across rolling 60s/180s windows, triggering `file-integrity-monitor`, `usn-monitor`, `data-movement`, `clipboard-monitor`, `http`, `email-monitor`, `print-monitor`, and `devices`.
- **ML Labels**: `DATA_HOARDING`, `CLOUD_EXFILTRATION_PRECURSOR`, `USB_EXFILTRATION_PRECURSOR` (Model V3 + Deterministic Heuristics).

## 2. Timed Step-by-Step Script

### Minute 0: Pre-Flight & Staging (`file-integrity-monitor`, `usn-monitor`, `data-movement`)
1. Record `$t_start = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")`.
2. In **PowerShell**, create a sensitive file in `Documents` and stage it into a `.zip` archive:
   ```powershell
   $doc = Join-Path ([Environment]::GetFolderPath("MyDocuments")) "confidential_ip_roadmap.txt"
   "Proprietary Source Code & Roadmap" | Out-File $doc -Encoding utf8
   New-Item -ItemType Directory -Path "C:\Temp\insiedr_s1" -Force | Out-Null
   Compress-Archive -Path $doc -DestinationPath "C:\Temp\insiedr_s1\ip_bundle.zip" -Force
   ```

### Minute 1: Clipboard & Cloud/Web Exfil (`clipboard-monitor`, `http`)
1. Copy sensitive text to the clipboard 3 times:
   ```powershell
   1..3 | ForEach-Object { Set-Clipboard -Value "API_KEY_SECRET_$_"; Start-Sleep -Milliseconds 400 }
   ```
2. Open Chrome/Edge and visit `https://mega.nz` and `https://www.linkedin.com`.

### Minute 2: Email, Print & USB Exfil (`email-monitor`, `print-monitor`, `devices`)
1. Append a test outbound email record to `C:\ProgramData\InsiEDR\mail_audit.jsonl` (see `collectors/email.md`).
2. Print `confidential_ip_roadmap.txt` to **Microsoft Print to PDF** (`C:\Temp\insiedr_s1\printed_ip.pdf`).
3. Plug in a test USB flash drive for 15 seconds, then safely eject it.

### Minute 3–6: Wait & Cleanup
1. Wait **180 seconds** for `WindowSummary` to seal and flush.
2. Record `$t_end = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")`.
3. Cleanup:
   ```powershell
   Remove-Item (Join-Path ([Environment]::GetFolderPath("MyDocuments")) "confidential_ip_roadmap.txt") -Force -ErrorAction SilentlyContinue
   Remove-Item "C:\Temp\insiedr_s1" -Recurse -Force -ErrorAction SilentlyContinue
   Set-Clipboard -Value " "
   ```

## 3. Confirmation & ML Export
Export `t_start`..`t_end` via `/api/export/logs?format=jsonl` and tag with `scenario: "CLOUD_EXFILTRATION_PRECURSOR"` / `"DATA_HOARDING"` / `"USB_EXFILTRATION_PRECURSOR"`.
