# Collector Playbook: `sensor-health` (ETW & Collector Telemetry Health)

## 1. Intention & ML Relevance
- **Intention**: Verify that `sensor-health` reports active ETW providers (`kernel_process_etw_active`, `dns_client_etw_active`, `kernel_file_etw_active`), zero dropped events (`total_dropped_events == 0`), and `coverage_gap: false`.
- **Insider Threat Rationale**: Ensures attackers have not blinded ETW or caused telemetry drops; also proves to the ML Team that the dataset has `sensor_coverage_verified = 1`.
- **ML Model & Domain**: Consumed by **Model V3** `observed_contract.py` (`sensor_coverage_verified == 1`, `missing_sensors_json == []`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\sensor_health.rs`
- **`collector_id`**: `"sensor-health"` (Tier: `Routine`, Mode: `Poll`)
- **Trigger Mechanism**: Atomic counter poll via `EtwCollectorHub::global().drain_health_snapshot()`.
- **Exact Thresholds / Conditions**:
  - `etw_active: true`, `coverage_gap: false`, `quality.exact: true`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run `insiedr-service.exe --self-check` or simply let the agent run for 60 seconds during any other playbook.
- **Wait Timer**: Wait **60 seconds**.
- **Cleanup / Rollback**: None required.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "sensor-health"`, `status: "success"`, `etw_active: true`, `kernel_process_etw_active: true`, `dns_client_etw_active: true`, `kernel_file_etw_active: true`, `coverage_gap: false`, `total_dropped_events: 0`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "sensor-health"`.
- **ML Dataset Proof**:
  - `sensor_coverage_verified = 1` in `endpoint_daily_feature_rollups`.
