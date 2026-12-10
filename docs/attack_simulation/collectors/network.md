# Collector Playbook: `network` (Command & Control / Exfiltration)

## 1. Intention & ML Relevance
- **Intention**: Verify that `network` tracks active IPv4/IPv6 TCP connections, `connection_opened` / `connection_closed` flow diffs, external IP counts, and hardware interface `rx_bytes_delta` / `tx_bytes_delta`.
- **Insider Threat Rationale**: Insiders or malware establish outbound C2 beacons, reverse shells, or large HTTPS/SMB data transfers to external IPs.
- **ML Model & Domain**: Consumed by **Model V3** `if_web_network` (`bytes_sent`, `bytes_received`, `external_connection_count`, `unique_remote_ip_count`) and **Deterministic Heuristics** (`NETWORK_TUNNELING`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\network.rs`
- **`collector_id`**: `"network"` (Tier: `Routine`, Mode: `Poll`)
- **Trigger Mechanism**: Win32 `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` (IPv4 + IPv6) + `GetIfTable2` (64-bit hardware adapter counters), diffed in `NetworkFlowTracker`.
- **Exact Thresholds / Conditions**:
  - `external_connection_count`: Excludes loopback, private (`10.*`, `192.168.*`, `172.16-31.*`), link-local, and multicast.
  - `flow_events[]`: Emits `connection_opened` / `connection_closed` with `pid`, `process_name`, `remote_addr`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (opens a benign external HTTPS connection so `external_connection_count` and `tx_bytes_delta` / `rx_bytes_delta` increment):
```powershell
Invoke-WebRequest -Uri "https://example.com" -UseBasicParsing | Select-Object StatusCode
```
- **Wait Timer**: Wait **60 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**: None required.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "network"`, `status: "success"`, `external_connection_count >= 1`, `unique_remote_ip_count >= 1`, `bytes_sent > 0`, `bytes_received > 0`.
  - `flow_events[]` or `connections_sample[]` shows `process_name: "powershell.exe"` with external `remote_addr`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "network"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, process_name, dest_ip, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'network'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `bytes_sent`, `bytes_received`, `external_connection_count`, `unique_remote_ip_count` all non-null and `>= 1`.
