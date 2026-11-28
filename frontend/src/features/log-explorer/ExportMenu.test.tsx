import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ExportMenu } from './ExportMenu';
import { formatBytes } from './exportFormat';
import type { EventQueryState } from './event.types';
import * as api from '../../services/api.client';

vi.mock('../../services/api.client', async () => {
  const actual = await vi.importActual<typeof import('../../services/api.client')>('../../services/api.client');
  return { ...actual, fetchExports: vi.fn(), startEventExport: vi.fn(), cancelExport: vi.fn() };
});

const baseJob = {
  tenant_id: 't',
  actor: 'dashboard',
  error_message: null,
  created_at: '2026-11-28T10:00:00Z',
  completed_at: null,
  download_url: null,
  notice: null,
};

const queryState: EventQueryState = {
  timePreset: '24h',
  startTime: null,
  endTime: null,
  filters: {
    endpoint_ids: [],
    event_types: ['process'],
    severity_min: 0,
    statuses: [],
    user_name: 'alice',
    hostname: null,
    process_name: null,
  },
  search: 'cmd',
  searchScope: 'metadata',
  sort: 'event_time_desc',
};

function renderMenu() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <ExportMenu queryState={queryState} />
    </QueryClientProvider>,
  );
}

describe('ExportMenu', () => {
  beforeEach(() => {
    vi.mocked(api.fetchExports).mockReset();
    vi.mocked(api.startEventExport).mockReset();
  });

  it('shows progress, then a download link, failures and notices for recent exports', async () => {
    vi.mocked(api.fetchExports).mockResolvedValue({
      ttl_hours: 24,
      xlsx_max_rows: 200000,
      max_rows: 2000000,
      items: [
        { ...baseJob, export_id: 'a', status: 'running', format: 'csv', row_count: 12500 },
        {
          ...baseJob,
          export_id: 'b',
          status: 'completed',
          format: 'xlsx',
          row_count: 200000,
          file_size_bytes: 3 * 1024 * 1024,
          download_url: '/api/v1/exports/b/download',
          notice: 'XLSX exports stop at 200,000 rows. Export as CSV or NDJSON for larger results',
        },
        { ...baseJob, export_id: 'c', status: 'failed', format: 'ndjson', row_count: 0, error_message: 'Not enough free disk space' },
      ],
    });
    renderMenu();
    expect(await screen.findByTestId('export-status-chip')).toHaveTextContent(`Exporting… ${(12500).toLocaleString()} rows`);

    fireEvent.click(screen.getByTestId('export-menu-button'));
    const list = await screen.findByTestId('export-recent-list');
    expect(list).toHaveTextContent(`${(200000).toLocaleString()} rows · 3.0 MB`);
    expect(list).toHaveTextContent('Export as CSV');
    expect(screen.getByRole('alert')).toHaveTextContent('Not enough free disk space');
    expect(screen.getByLabelText('Download xlsx export')).toHaveAttribute('href', '/api/v1/exports/b/download');
  });

  it('starts an export with the current filters, chosen format, row cap and payload option', async () => {
    vi.mocked(api.fetchExports).mockResolvedValue({ ttl_hours: 24, xlsx_max_rows: 200000, max_rows: 2000000, items: [] });
    vi.mocked(api.startEventExport).mockResolvedValue({
      export_id: 'n',
      status: 'pending',
      format: 'xlsx',
      status_url: '/api/v1/exports/n',
    });
    renderMenu();
    fireEvent.click(screen.getByTestId('export-menu-button'));
    fireEvent.click(screen.getByTestId('export-format-xlsx'));
    fireEvent.change(screen.getByTestId('export-max-rows'), { target: { value: '1000000' } });
    expect(await screen.findByTestId('export-xlsx-cap')).toHaveTextContent('Choose CSV or NDJSON');
    fireEvent.click(screen.getByTestId('export-include-payload'));
    fireEvent.click(screen.getByTestId('export-start'));

    await waitFor(() => expect(api.startEventExport).toHaveBeenCalledTimes(1));
    const body = vi.mocked(api.startEventExport).mock.calls[0][0];
    expect(body.format).toBe('xlsx');
    expect(body.max_rows).toBe(200000);
    expect(body.include_payload).toBe(true);
    expect(body.search.search).toBe('cmd');
    expect(body.search.filters?.event_types).toEqual(['process']);
  });

  it('reports a failure to start', async () => {
    vi.mocked(api.fetchExports).mockResolvedValue({ ttl_hours: 24, xlsx_max_rows: 200000, max_rows: 2000000, items: [] });
    vi.mocked(api.startEventExport).mockRejectedValue(new Error('time_range cannot exceed 90 days'));
    renderMenu();
    fireEvent.click(screen.getByTestId('export-menu-button'));
    fireEvent.click(screen.getByTestId('export-start'));
    expect(await screen.findByTestId('export-start-error')).toHaveTextContent('time_range cannot exceed 90 days');
  });

  it('formats sizes', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(formatBytes(null)).toBe('');
  });
});
