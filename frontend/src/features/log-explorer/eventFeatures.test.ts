import { describe, expect, it } from 'vitest';
import {
  extractParameterBreakdown,
  extractStructuredParameterGroups,
} from './eventFeatures';
import type { EventDetail, SecurityEvent } from '../../types/soc';

function baseEvent(overrides: Partial<SecurityEvent> = {}): SecurityEvent {
  return {
    event_id: 'evt-1',
    payload_id: 'pay-1',
    event_time: '2026-11-29T08:00:00.000Z',
    ingest_time: '2026-11-29T08:00:01.000Z',
    ingest_seq: 1,
    endpoint_id: 'ep-1',
    hostname: 'WIN-01',
    user_name: 'alice',
    event_type: 'auth',
    event_action: 'logon',
    severity: 25,
    process_name: '',
    status: 'success',
    summary_preview: '',
    ...overrides,
  };
}

describe('eventFeatures domain segregation', () => {
  it('segregates Auth, Device, and Network events into clean [Key=Value] parameter breakdowns', () => {
    const auth = extractParameterBreakdown(
      baseEvent({
        event_type: 'auth',
        summary_preview: 'LogonType=Interactive, LogonID=0x3E7',
      }),
    );
    expect(auth.domain).toBe('Auth');
    expect(auth.summaryText).toContain('Auth: [LogonType=Interactive, LogonID=0x3E7');

    const device = extractParameterBreakdown(
      baseEvent({
        event_type: 'usb',
        usb_device_id: 'A198B',
        summary_preview: 'USB_Class=Storage, Serial=A198B, Status=Mounted',
      }),
    );
    expect(device.domain).toBe('Device');
    expect(device.summaryText).toBe('Device: [USB_Class=Storage, Serial=A198B, Status=Mounted]');

    const net = extractParameterBreakdown(
      baseEvent({
        event_type: 'network',
        dest_ip: '203.0.113.10',
        summary_preview: 'Protocol=TLS, DestPort=443, Bytes=4096',
      }),
    );
    expect(net.domain).toBe('Network');
    expect(net.summaryText).toContain('Protocol=TLS, DestPort=443, Bytes=4096');
  });

  it('never dumps full directory paths in inline Parameter Breakdown for file events', () => {
    const fileEv = extractParameterBreakdown(
      baseEvent({
        event_type: 'file',
        event_action: 'file_write',
        file_path: 'C:\\Users\\alice\\Documents\\Secrets\\payroll_2026.xlsx',
        summary_preview: 'File write: C:\\Users\\alice\\Documents\\Secrets\\payroll_2026.xlsx',
      }),
    );
    expect(fileEv.domain).toBe('File');
    expect(fileEv.summaryText).toContain('Artifact=payroll_2026.xlsx');
    expect(fileEv.summaryText).not.toContain('C:\\Users\\alice');
  });

  it('organizes EventDetail payload and features into structured groups and filters out ML nomenclature', () => {
    const detail: EventDetail = {
      ...baseEvent({ event_type: 'network', dest_ip: '198.51.100.25' }),
      payload: { protocol: 'TLS', dest_port: 443, bytes_sent: 4096 },
      features: { logon_type: 'Interactive' },
      risk: { heuristic_score: 72, ml_model_v3_score: 0.9 },
      related_events: [],
    };
    const groups = extractStructuredParameterGroups(detail);
    expect(groups.some((g) => g.domain === 'Network')).toBe(true);
    expect(groups.some((g) => g.domain === 'Auth')).toBe(true);
    const riskGroup = groups.find((g) => g.domain === 'Risk');
    expect(riskGroup?.entries.map((e) => e.key)).toEqual(['heuristic_score']);
  });
});
