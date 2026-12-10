# Collector Playbook: `keystroke-collector` (Keystroke Biometrics)

## 1. Intention & ML Relevance
- **Intention**: Verify that `keystroke-collector` captures privacy-preserving keystroke timing dynamics (`mean_dwell_time_ms`, `std_dwell_time_ms`, `mean_flight_time_ms`, `typing_speed_cpm`, `backspace_ratio`) via `insiedr-broker` when `policy_enabled: true`.
- **Insider Threat Rationale**: Detects session hijacking or an impostor typing in an unlocked interactive session with a different cadence.
- **ML Model & Domain**: Consumed by **Keystroke Biometrics** pipeline (`/api/export/keystrokes`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\keystroke_biometrics.rs`
- **`collector_id`**: `"keystroke-collector"` (Tier: `Routine`, Mode: `Subscription`)
- **Trigger Mechanism**: Broker IPC (`ingest_broker_keystroke_telemetry`) from `insiedr-broker` (`WH_KEYBOARD_LL`), gated by `policy_enabled`.
- **Exact Thresholds / Conditions**:
  - Valid dwell: `1.0..=500.0` ms; valid flight: `0.0..=2000.0` ms.
  - If `policy_enabled == false`, emits `status: "unsupported"`, `coverage_status: "policy_disabled"`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
1. Ensure `keystroke_biometrics` policy is enabled on your test endpoint (if disabled, the collector cleanly reports `policy_disabled`).
2. Open **Notepad** and type 2–3 sentences normally (including a few Backspace presses) for ~15 seconds.
- **Wait Timer**: Wait **60 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**: Close Notepad without saving.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - When enabled: `collector: "keystroke-collector"`, `status: "success"`, `policy_enabled: true`, `coverage_status: "active"`, `total_keys_sampled > 0`, `mean_dwell_time_ms > 0`.
  - When disabled: `status: "unsupported"`, `coverage_status: "policy_disabled"`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "keystroke-collector"`.
- **ML Dataset Proof**:
  - Export via `GET /api/export/keystrokes` and verify `mean_dwell_time_ms`, `mean_flight_time_ms`, `typing_speed_cpm` are populated.
