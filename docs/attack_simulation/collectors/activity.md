# Collector Playbook: `activity-monitor` (User Activity & Idle State)

## 1. Intention & ML Relevance
- **Intention**: Verify that `activity-monitor` tracks interactive user idle/active state via `insiedr-broker` IPC (Session 1+) or `GetLastInputInfo` and reports `is_user_active`, `active_seconds_delta`, and `idle_seconds_delta`.
- **Insider Threat Rationale**: Distinguishes unattended/automated session activity from live interactive user presence.
- **ML Model & Domain**: Consumed by **Model V3** `if_identity` (`interactive_duration_seconds`, `mean_session_duration_seconds`) and `WindowSummary`.

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\activity.rs`
- **`collector_id`**: `"activity-monitor"` (Tier: `Routine`, Mode: `Subscription`)
- **Trigger Mechanism**: Broker IPC (`BrokerSessionStore::drain_activity_sessions`, 240s staleness) in Session 0; `GetLastInputInfo` in interactive sessions.
- **Exact Thresholds / Conditions**:
  - `is_user_active: true` when `idle_seconds < 300.0`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
1. Move your mouse or type in any window on the test endpoint for 5 seconds (`is_user_active: true`).
2. (Optional) Leave the endpoint completely untouched for > 300 seconds to observe `is_user_active: false` and `idle_seconds_delta` increasing.
- **Wait Timer**: Wait **60 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**: None required.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "activity-monitor"`, `status: "success"`, `is_user_active: true`, `active_seconds_delta > 0`, `session_context: "multi_session_broker"` (or `"interactive"`).
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "activity-monitor"`.
- **ML Dataset Proof**:
  - `interactive_duration_seconds > 0` in Model V3 raw features.
