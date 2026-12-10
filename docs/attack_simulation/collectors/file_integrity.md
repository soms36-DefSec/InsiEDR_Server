# Collector Playbook: `file-integrity-monitor` (FIM)

## 1. Intention & ML Relevance
- **Intention**: Verify that `file-integrity-monitor` detects `CREATED`, `MODIFIED`, and `DELETED` operations with SHA-256 hashes on monitored user `Documents` and `%SystemRoot%\System32\drivers\etc\hosts`.
- **Insider Threat Rationale**: Insiders staging or tampering with sensitive documents—or modifying `hosts` to redirect traffic—leave file integrity deltas.
- **ML Model & Domain**: Consumed by **Model V3** `if_device_file` (`file_access_count`, `unique_filename_count`, `new_filename_count`, `file_access_entropy`) and **Deterministic Heuristics** (`FILE`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\file_integrity.rs`
- **`collector_id`**: `"file-integrity-monitor"` (Tier: `Routine`, Mode: `Poll`)
- **Trigger Mechanism**: SHA-256 polling (first 1 MiB) against `PREV_FIM_HASHES` baseline.
- **Exact Thresholds / Conditions**:
  - Monitors `%SystemRoot%\System32\drivers\etc\hosts` (`critical_system_file`) and `Documents` folders under `C:\Users\*` (up to 4 dirs, 20 files/dir, `user_document`).
  - Emits `integrity_events[]` with `op: "CREATED" | "MODIFIED" | "DELETED"` and `sha256` / `old_sha256`.
- **Expected Wait Time**: **60–120 seconds** (two poll cycles to observe `CREATED` -> `MODIFIED` -> `DELETED`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (creates, modifies, and deletes a harmless test file in your `Documents` folder):
```powershell
$docPath = Join-Path ([Environment]::GetFolderPath("MyDocuments")) "insiedr_fim_test.txt"
"Baseline content" | Out-File -FilePath $docPath -Encoding utf8
Start-Sleep -Seconds 65
"Modified sensitive content" | Out-File -FilePath $docPath -Encoding utf8 -Append
Start-Sleep -Seconds 65
Remove-Item $docPath -Force
```
- **Wait Timer**: Wait **65 seconds** between steps so each poll cycle captures `CREATED`, `MODIFIED`, and `DELETED`.
- **Cleanup / Rollback**: `Remove-Item $docPath -Force` at the end of the script removes the test file.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "file-integrity-monitor"`, `status: "success"`, `files_added >= 1`, `files_modified >= 1`, `files_deleted >= 1`.
  - `integrity_events[]` contains `op: "CREATED"`, `op: "MODIFIED"` (with `old_sha256` != `sha256`), and `op: "DELETED"`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "file-integrity-monitor"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, event_action, file_path, file_hash
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'file-integrity-monitor' AND file_path LIKE '%insiedr_fim_test%'
    ORDER BY event_time DESC LIMIT 10;
    ```
- **ML Dataset Proof**:
  - `file_access_count`, `unique_filename_count`, `new_filename_count` incremented.
