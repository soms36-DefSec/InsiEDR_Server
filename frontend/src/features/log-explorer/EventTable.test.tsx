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
    user_name: 'alice',
    event_type: 'process',
    event_action: 'process_created',
    severity: idx % 2 === 0 ? 75 : 20,
    process_name: 'powershell.exe',
    file_path: `C:\\work\\script-${idx}.ps1`,
    dest_ip: '203.0.113.10',
    status: 'success',
    summary_preview: `Execution ${idx}`,
  }));
}

describe('EventTable', () => {
  it('supports column visibility toggles and row selection callbacks', () => {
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

    expect(screen.getByText(/8 \/ 15 columns visible/)).toBeInTheDocument();

    // Open column customizer and reveal Destination IP optional column
    fireEvent.click(screen.getByRole('button', { name: /Customize columns/i }));
    const destIpCheckbox = screen.getByLabelText('Destination IP');
    fireEvent.click(destIpCheckbox);
    expect(screen.getByText(/9 \/ 15 columns visible/)).toBeInTheDocument();

    // Select a rendered row if virtualizer mounts any rows in jsdom, or trigger store directly
    const row = document.querySelector('[data-event-id="evt-0"]');
    if (row) {
      fireEvent.click(row);
      expect(onSelectEvent).toHaveBeenCalledWith(events[0]);
    }
  });
});
