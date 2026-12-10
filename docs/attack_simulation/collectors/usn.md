# Collector Playbook: `usn-monitor` (NTFS USN Journal)

## 1. Intention & ML Relevance
- **Intention**: Verify that `usn-monitor` replays NTFS USN Journal records (`FSCTL_READ_USN_JOURNAL`) on fixed NTFS volumes and tracks `usn_records_captured`, `file_delete_count`, and `daily_file_deletes_utc`.
- **Insider Threat Rationale**: Insiders performing mass file deletion (IT sabotage) or staging/renaming files leave an indelible NTFS USN Journal trail.
- **ML Model & Domain**: Consumed by **Model V3** `if_device_file` (`file_delete_count`) and **IT_SABOTAGE** class.

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\usn.rs`
- **`collector_id`**: `"usn-monitor"` (Tier: `Routine`, Mode: `Replay`)
- **Trigger Mechanism**: `DeviceIoControl` (`FSCTL_QUERY_USN_JOURNAL` + `FSCTL_READ_USN_JOURNAL`) bookmarked per NTFS volume in `spool.db`.
- **Exact Thresholds / Conditions**:
  - Captures `create`, `write`, `rename_old`, `rename_new`, `delete` (`USN_REASON_FILE_DELETE`), `close`.
  - `journal_gap_detected: false` when journal cursor is continuous.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (creates, renames, and deletes 10 scratch files in `C:\Temp\insiedr_usn_test`):
```powershell
$dir = "C:\Temp\insiedr_usn_test"
New-Item -ItemType Directory -Path $dir -Force | Out-Null
1..10 | ForEach-Object {
    $f = "$dir\file_$_.txt"
    "test $_" | Out-File $f
    Rename-Item $f "renamed_$_.txt"
    Remove-Item "$dir\renamed_$_.txt" -Force
}
```
- **Wait Timer**: Wait **60 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**:
```powershell
Remove-Item "C:\Temp\insiedr_usn_test" -Recurse -Force -ErrorAction SilentlyContinue
```

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "usn-monitor"`, `status: "success"`, `usn_records_captured >= 10`, `file_delete_count >= 10`, `journal_gap_detected: false`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "usn-monitor"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, status, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'usn-monitor'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `file_delete_count >= 10` in Model V3 raw features.
