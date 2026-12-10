# Collector Playbook: `dns-monitor` (C2 / Tunneling / Recon)

## 1. Intention & ML Relevance
- **Intention**: Verify that `dns-monitor` captures real-time ETW `Microsoft-Windows-DNS-Client` queries and flags suspicious TLDs (`.tk`, `.xyz`, `.top`, `.buzz`, `.onion`) and tunneling keywords (`ngrok.io`, `localtunnel.me`, `duckdns.org`, `tunnel.me`, `chisel`).
- **Insider Threat Rationale**: Attackers use DNS tunneling or dynamic DNS / suspicious TLDs for covert C2 channels and data exfiltration.
- **ML Model & Domain**: Consumed by **Model V3** `if_web_network` (`dns_query_count`) and **Deterministic Heuristics** (`NETWORK_TUNNELING`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\dns.rs`
- **`collector_id`**: `"dns-monitor"` (Tier: `Routine`, Mode: `Subscription`)
- **Trigger Mechanism**: Real-time ETW `Microsoft-Windows-DNS-Client` drained via `EtwCollectorHub::drain_dns_queries()`.
- **Exact Thresholds / Conditions**:
  - `suspicious_tlds`: `[".tk", ".xyz", ".top", ".buzz", ".onion"]`
  - `suspicious_keywords`: `["ngrok.io", "localtunnel.me", "duckdns.org", "tunnel.me", "chisel"]`
  - Matching queries increment `suspicious_queries_count` and set `suspicious: true` in `recent_queries[]`.
- **Expected Wait Time**: **60 seconds** (`collect_cycle`).

## 3. Step-by-Step "Do It Yourself" Attack Guide
Run in **PowerShell** (performs a harmless DNS lookup for a `.xyz` / `duckdns.org` test domain):
```powershell
Resolve-DnsName -Name "insiedr-test-beacon.duckdns.org" -ErrorAction SilentlyContinue
Resolve-DnsName -Name "insiedr-test-c2.xyz" -ErrorAction SilentlyContinue
```
- **Wait Timer**: Wait **60 seconds** (`Default`) or **180 seconds** (`Strict`).
- **Cleanup / Rollback**: None required.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "dns-monitor"`, `status: "success"`, `etw_realtime_active: true`, `total_queries_captured >= 2`, `suspicious_queries_count >= 2`.
  - `recent_queries[]` contains `name: "insiedr-test-beacon.duckdns.org"` with `suspicious: true`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "dns-monitor"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, process_name, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'dns-monitor'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `dns_query_count >= 2` in Model V3 raw features.
