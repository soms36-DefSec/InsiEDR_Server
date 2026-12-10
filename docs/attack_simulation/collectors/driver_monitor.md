# Collector Playbook: `driver-monitor` (Kernel & BYOVD)

## 1. Intention & ML Relevance
- **Intention**: Verify that `driver-monitor` enumerates loaded kernel drivers via `EnumDeviceDrivers` and detects `drivers_loaded` / `drivers_unloaded` deltas.
- **Insider Threat Rationale**: Bring Your Own Vulnerable Driver (BYOVD) attacks load signed-but-vulnerable drivers to disable EDR or gain kernel read/write.
- **ML Model & Domain**: Consumed by **Deterministic Heuristics** (`EXECUTION` / kernel tampering) and endpoint inventory telemetry.

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\driver_monitor.rs`
- **`collector_id`**: `"driver-monitor"` (Tier: `Routine`, Mode: `Poll`)
- **Trigger Mechanism**: Win32 `EnumDeviceDrivers` + `GetDeviceDriverBaseNameW`, diffed against in-memory `PREV_DRIVERS` baseline.
- **Exact Thresholds / Conditions**:
  - Any new driver appearing in `EnumDeviceDrivers` increments `drivers_loaded` and emits `action: "driver_loaded"`.
  - Any removed driver increments `drivers_unloaded` and emits `action: "driver_unloaded"`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Safely trigger a built-in signed Microsoft driver load/unload (e.g., `fltmc` or `sc` with a harmless built-in driver, or `pnputil`) in **Administrator PowerShell**:
```powershell
# Load and unload a harmless built-in Windows minifilter/driver (e.g. wof or luafv)
# Note: Only run if not already loaded; otherwise inspect driver_count baseline
fltmc instances
# Safe simulation: create and start a dummy kernel-driver-less check or use a signed inbox driver like 'tdx' / 'beep' if stopped:
sc.exe query beep
```
*(If no safe test driver is available to load/unload on your lab VM, verify `driver_count > 0` and `running_drivers > 0` in the baseline poll.)*
- **Wait Timer**: Wait **60 seconds**.
- **Cleanup / Rollback**: If you started a stopped inbox driver, stop it with `sc.exe stop <driver_name>`.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "driver-monitor"`, `status: "success"`, `quality.exact: true`, `quality.elevated: true`, `driver_count > 0`, `drivers_sample` populated.
  - On load/unload: `drivers_loaded >= 1` or `drivers_unloaded >= 1`, `events[]` has `action: "driver_loaded"`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "driver-monitor"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, status, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'driver-monitor'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `driver_count` and `running_drivers` non-null; `drivers_loaded` delta captured.
