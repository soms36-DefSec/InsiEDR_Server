import { describe, expect, it, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { EventDetailsDrawer } from './EventDetailsDrawer';

vi.mock('../../services/api.client', async () => {
  const actual = await vi.importActual<typeof import('../../services/api.client')>('../../services/api.client');
  return {
    ...actual,
    fetchEventDetail: vi.fn().mockResolvedValue({
      event_id: 'evt-xss-1',
      payload_id: 'pid-1',
      event_time: '2026-11-25T10:00:00.000Z',
      ingest_time: '2026-11-25T10:00:01.500Z',
      ingest_seq: 42,
      endpoint_id: 'WIN-042',
      hostname: 'WIN-042',
      user_name: 'alice',
      event_type: 'process',
      event_action: 'process_created',
      severity: 75,
      process_name: 'powershell.exe',
      file_path: 'C:\\Windows\\System32\\cmd.exe',
      dest_ip: '198.51.100.25',
      file_hash: 'deadbeef',
      process_guid: 'guid-1',
      usb_device_id: null,
      correlation_id: 'corr-1',
      status: 'warning',
      summary_preview: 'Process creation',
      payload: {
        command_line: '<img src=x onerror=window.__xss=true><script>alert(1)</script>',
        dest_port: 443,
      },
      features: { logon_type: 'Interactive' },
      risk: {},
      related_events: [],
    }),
  };
});

describe('EventDetailsDrawer', () => {
  it('renders searchable structured key-value cards safely without XSS and supports pivots', async () => {
    const onPivotFilter = vi.fn();
    const onClose = vi.fn();
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    render(
      <QueryClientProvider client={qc}>
        <EventDetailsDrawer
          selectedEventId="evt-xss-1"
          previewEvent={null}
          onClose={onClose}
          onSelectRelatedEvent={() => {}}
          onPivotFilter={onPivotFilter}
        />
      </QueryClientProvider>,
    );

    const xssValue = await screen.findByText(/<script>alert\(1\)<\/script>/);
    expect(xssValue).toBeInTheDocument();
    expect((window as unknown as { __xss?: boolean }).__xss).toBeUndefined();
    expect(document.querySelector('img[src="x"]')).toBeNull();

    // Filter parameter search box narrows visible parameter cards
    const searchInput = screen.getByLabelText('Filter event parameters');
    fireEvent.change(searchInput, { target: { value: 'dest_port' } });
    expect(screen.getByText('443')).toBeInTheDocument();
    expect(screen.queryByText('Interactive')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Filter User/i }));
    expect(onPivotFilter).toHaveBeenCalledWith({ user_name: 'alice' });
  });
});
