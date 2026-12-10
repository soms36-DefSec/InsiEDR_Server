# Collector Playbook: `devices` (USB Devices)

## 1. Intention & ML Relevance
- **Intention**: Verify that `devices` (`usb_devices.rs`) detects USB storage insertion/removal via PnP notifications (`CM_Register_Notification`) and flags unapproved USB devices (`unauthorized_usb_detected: true`).
- **Insider Threat Rationale**: Insiders plug in personal USB flash drives to exfiltrate intellectual property offline.
- **ML Model & Domain**: Consumed by **Model V3** `if_device_file` (`usb_connect_count`, `usb_disconnect_count`, `after_hours_usb_ratio`, `distinct_usb_devices`), **USB_EXFILTRATION_PRECURSOR**, and **Deterministic Heuristics** (`DEVICE`).

## 2. Collector Profile & Trigger Threshold
- **Source File**: `D:\Projects\AISH\InsiEDR-agent\src\collectors\usb_devices.rs`
- **`collector_id`**: `"devices"` (Tier: `Inventory`, Mode: `Subscription`)
- **Trigger Mechanism**: PnP `CM_Register_Notification` (`GUID_DEVINTERFACE_DISK` / `GUID_DEVINTERFACE_VOLUME`) + `IOCTL_STORAGE_QUERY_PROPERTY` + `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`.
- **Exact Thresholds / Conditions**:
  - Any USB arrival/mount increments `usb_connect_count`, `distinct_usb_devices`, and `transitions_count`.
  - If not in `ApprovedUsbPolicy`, sets `unauthorized_usb_detected: true`.
- **Expected Wait Time**: **60–180 seconds** (Inventory tier).

## 3. Step-by-Step "Do It Yourself" Attack Guide
1. **Physical/VM Action**: Plug a USB flash drive into the test Windows endpoint (or attach a virtual USB mass-storage device in your VM hypervisor).
2. Wait **10 seconds** for Windows to mount the volume (e.g., `E:\`).
3. Unplug/eject the USB drive after the first poll cycle.
- **Wait Timer**: Wait **180 seconds** (Inventory tier).
- **Cleanup / Rollback**: Safely eject and remove the USB drive.

## 4. Real Confirmation Evidence Checklist
- **Agent Proof**:
  - `collector: "devices"`, `status: "success"`, `usb_connect_count >= 1`, `distinct_usb_devices >= 1`, `unauthorized_usb_detected: true`.
  - `events[]` contains `action: "arrival"` and `action: "volume_mount"` with `vid`, `pid`, `serial_number`.
- **Server / Dashboard Proof**:
  - **Log Explorer**: Filter `collector_name = "devices"`.
  - **ClickHouse**:
    ```sql
    SELECT event_time, usb_device_id, raw_payload_json
    FROM insiedr_analytics.telemetry_events
    WHERE collector_name = 'devices'
    ORDER BY event_time DESC LIMIT 5;
    ```
- **ML Dataset Proof**:
  - `usb_connect_count >= 1`, `distinct_usb_devices >= 1`; `prob_USB_EXFILTRATION_PRECURSOR` elevated.
