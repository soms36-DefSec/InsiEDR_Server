# Collector Playbook: `data-movement` (Exfiltration Staging & Channels)

## 1. Intention & ML Relevance
- **Intention**: Verify that `data-movement` correlates file copies/moves into archive staging (`.zip`, `.7z`, `.rar`), cloud sync folders (`OneDrive`, `Dropbox`, `Google Drive`), SMB shares (`\\server\share`), RDP drives (`\\tsclient\`), and USB volumes.
- **Insider Threat Rationale**: Insiders stage sensitive files into `.zip` archives or cloud-sync/USB/SMB folders before exfiltration.
- **ML Model & Domain**: Consumed by **Model V3** (`DATA_HOARDING`, `USB_EXFILTRATION_PRECURSOR`, `CLOUD_EXFILTRATION_PRECURSOR`) and **PolicyMatrix** DLP.

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\data_movement.rs`
- **`collector_id`**: `"data-movement"` (Tier: `Routine`, Mode: `Subscription`)
- **Trigger Mechanism**: ETW Kernel-File + `ReadDirectoryChangesW` watchers + USN Journal + `CopyFileExW`.
- **Exact Thresholds / Conditions**:
  - `is_archive_extension`: `[".zip", ".7z", ".rar", ".tar", ".tgz", ".tar.gz", ".gz"]` -> increments `archive_staged`.
  - `sensitivity_provenance`: filenames containing `confidential`, `secret`, `restricted`, `finance`, `hr_` are tagged `labeled_confidential` / `labeled_restricted` / `labeled_internal`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (creates a `confidential_roadmap.txt` and compresses it into a `.zip` archive):
```powershell
$dir = "C:\Temp\insiedr_dm_test"
New-Item -ItemType Directory -Path $dir -Force | Out-Null
"Top secret project data" | Out-File "$dir\confidential_roadmap.txt"
Compress-Archive -Path "$dir\confidential_roadmap.txt" -DestinationPath "$dir\exfil_stage.zip" -Force
```
- **Wait Timer**: Wait **60 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**:
```powershell
Remove-Item "C:\Temp\insiedr_dm_test" -Recurse -Force -ErrorAction SilentlyContinue
```

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "data-movement"`, `status: "success"`, `archive_staged >= 1`, `events_count >= 1`, `observed_bytes > 0`.
  - `events[]` contains `destination_channel: "archive_staging"`, `archive_staged: true`, `destination_path` ending in `exfil_stage.zip`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "data-movement"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, event_action, file_path, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'data-movement' AND file_path LIKE '%exfil_stage.zip%'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `archive_staged >= 1`; `prob_DATA_HOARDING` elevated.
