import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { EventTable } from './EventTable';
import { useWorkspaceStore } from '../../stores/workspace.store';
import type { SecurityEvent } from '../../types/soc';

function makeEvents(count: number): SecurityEvent[] {
  return Array.from({ length: count }, (_, idx) => ({
    event_id: `evt-${idx}`,
    payload_id: `pay-${idx}`,
    event_time: '2026-11-25T10:00:00.000Z',
    ingest_time: '2026-11-25T10:00:01.000Z',
    ingest_seq: idx + 1,
    endpoint_id: `EP-${idx}`,
    hostname: `HOST-${idx}`,
    user_name: `alice-${idx}`,
    event_type: 'network',
    event_action: 'connect',
    severity: idx % 2 === 0 ? 75 : 20,
    process_name: 'powershell.exe',
    file_path: `C:\\work\\script-${idx}.ps1`,
    dest_ip: '203.0.113.10',
    status: 'success',
    summary_preview: `Protocol=TLS, DestPort=443, Bytes=4096`,
  }));
}

describe('EventTable', () => {
  it('renders Username identity, Parameter Breakdown, excludes removed columns, and supports column toggles', () => {
    useWorkspaceStore.getState().resetColumns();
    const events = makeEvents(25);
    const onSelectEvent = vi.fn();

    render(
      <EventTable
        events={events}
        selectedEventId={null}
        isLoading={false}
        onSelectEvent={onSelectEvent}
        onScrollPositionChange={() => {}}
      />,
    );

    expect(screen.getByText(/6 \/ 13 columns visible/)).toBeInTheDocument();
    expect(screen.getByText('Username')).toBeInTheDocument();
    expect(screen.getByText('Parameter Breakdown')).toBeInTheDocument();
    expect(screen.queryByText('Endpoint Hostname')).not.toBeInTheDocument();
    expect(screen.queryByText('Process Name')).not.toBeInTheDocument();
    expect(screen.queryByText('Target File / Resource')).not.toBeInTheDocument();

    // Open column customizer: verify removed columns are absent and optional Destination IP can be toggled
    fireEvent.click(screen.getByRole('button', { name: /Customize columns/i }));
    expect(screen.queryByLabelText('Endpoint Hostname')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Process Name')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Target File / Resource')).not.toBeInTheDocument();

    const destIpCheckbox = screen.getByLabelText('Destination IP');
    fireEvent.click(destIpCheckbox);
    expect(screen.getByText(/7 \/ 13 columns visible/)).toBeInTheDocument();

    const row = document.querySelector('[data-event-id="evt-0"]');
    if (row) {
      fireEvent.click(row);
      expect(onSelectEvent).toHaveBeenCalledWith(events[0]);
    }
  });
});
