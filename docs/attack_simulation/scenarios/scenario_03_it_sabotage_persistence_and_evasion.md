# Scenario 03: IT Sabotage, Persistence & C2 Evasion

## 1. Intention & ML Relevance
- **Intention**: Execute a safe, reversible IT sabotage and persistence chain triggering `persistence-monitor`, `wmi-activity`, `decoy-monitor`, `usn-monitor`, `dns-monitor`, and `network`.
- **ML Labels**: `IT_SABOTAGE`, `HONEYTOKEN_TRIP` (Model V3 + Deterministic Heuristics `HONEYTOKEN`, `NETWORK_TUNNELING`).

## 2. Timed Step-by-Step Script

### Minute 0: Persistence (`persistence-monitor`, `wmi-activity`)
1. Record `$t_start = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")`.
2. Add `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\InsiEDR_Test_Persist` (`collectors/persistence.md`).
3. Run `Win32_Process.Create` (`collectors/wmi_activity.md`).

### Minute 1: Decoy Tamper & Mass Rename/Delete (`decoy-monitor`, `usn-monitor`)
1. Backup and append `"INSIDER_TAMPER_TEST"` to `C:\Users\Public\Admin_Passwords.xlsx` (`collectors/decoy.md`).
2. Create, rename, and delete 10 scratch files in `C:\Temp\insiedr_usn_test` (`collectors/usn.md`).

### Minute 2: DNS & Network Beaconing (`dns-monitor`, `network`)
1. Run `Resolve-DnsName -Name "insiedr-test-beacon.duckdns.org" -ErrorAction SilentlyContinue` and `insiedr-test-c2.xyz`.
2. Run `Invoke-WebRequest -Uri "https://example.com" -UseBasicParsing | Out-Null`.

### Minute 3–6: Wait & Cleanup
1. Wait **180 seconds** for `WindowSummary` to seal and flush.
2. Record `$t_end = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")`.
3. Cleanup:
   - Restore `C:\Users\Public\Admin_Passwords.xlsx` from `$orig`.
   - Remove `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\InsiEDR_Test_Persist`.
   - Remove `C:\Temp\insiedr_usn_test`.

## 3. Confirmation & ML Export
Export `t_start`..`t_end` via `/api/export/logs?format=jsonl` and tag with `scenario: "IT_SABOTAGE"` / `"HONEYTOKEN_TRIP"`.
