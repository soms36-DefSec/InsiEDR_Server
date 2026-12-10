# Collector Playbook: `ioa-alerts` (Real-Time Indicator of Attack Engine)

## 1. Intention & ML Relevance
- **Intention**: Verify that `AutonomousEngine` (`src/engine/evaluator.rs`, `src/engine/rules.rs`) evaluates real-time ETW command lines and emits `ioa-alerts` (`IOA-001`..`IOA-006`) with `status: "critical"`.
- **Insider Threat Rationale**: Catches immediate high-severity tradecraft (web cradles, credential dumpers, tunneling tools, shadow copy deletion) in < 5 seconds.
- **ML Model & Domain**: Feeds **Deterministic Heuristics** and `SecurityAlert` telemetry.

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\engine\rules.rs`, `src\engine\evaluator.rs`
- **`collector_id`**: `"ioa-alerts"` (Virtual collector emitted by `store_ioa_alerts` every 5s checkpoint)
- **Exact Thresholds / Conditions**:
  - **`IOA-005` (Dynamic Web Cradle Execution, `T1059.001`, High)**: `cmd` contains (`downloadstring` OR `downloadfile` OR `"iwr "`) AND (`"iex "` OR `invoke-expression` OR `"iex("`).
  - **`IOA-006` (Covert Tunneling Backdoor, `T1572`, Medium)**: First token is `ngrok`/`chisel`/`frpc`/`localtunnel`.
- **Expected Wait Time**: **< 10 seconds** under `Default` (`WakeCritical`), or **180 seconds** under `Strict`.

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (harmlessly echoes a string that matches `IOA-005` without downloading or executing anything):
```powershell
cmd.exe /c "echo iwr http://127.0.0.1/test | iex "
```
- **Wait Timer**: Wait **10 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**: None required.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "ioa-alerts"`, `status: "critical"`, `alert_count >= 1`, `threats_detected >= 1`.
  - `alerts[]` contains `rule_id: "IOA-005"`, `mitre_technique: "T1059.001"`, `action_taken: "audit"` (in default dry-run mode).
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "ioa-alerts"` and `status = "critical"`.
- **ML Dataset Proof**:
  - `ioa-alerts` row present in `telemetry_events` with `severity >= 70`.
