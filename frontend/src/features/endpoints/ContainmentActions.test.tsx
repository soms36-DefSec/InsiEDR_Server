import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ContainmentActions } from './ContainmentActions';

const ROLLBACK_PATH = String.raw`C:\Work\a.docx`;

function renderActions() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <ContainmentActions endpointId="ep-42" hostname="WIN-LAB-42" />
    </QueryClientProvider>,
  );
}

describe('ContainmentActions', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    fetchMock.mockReset();
    fetchMock.mockResolvedValue(
      new Response(
        JSON.stringify({ ok: true, agent_id: 'ep-42', task_id: 't-1', command: 'isolate_host', status: 'queued' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it.each([
    ['Isolate host', 'isolate'],
    ['Release isolation', 'unisolate'],
    ['Lock workstation', 'lock'],
  ])('asks before %s and names the host and action', async (label, action) => {
    renderActions();
    fireEvent.click(screen.getByRole('button', { name: label }));

    const dialog = screen.getByRole('alertdialog', { name: `${label}?` });
    expect(dialog).toHaveTextContent('WIN-LAB-42');
    expect(fetchMock).not.toHaveBeenCalled();

    fireEvent.click(within(dialog).getByRole('button', { name: `${label} on WIN-LAB-42` }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`/api/v1/agents/ep-42/${action}`);
    expect(init.method).toBe('POST');
    await screen.findByRole('status');
  });

  it('cancel sends nothing', () => {
    renderActions();
    fireEvent.click(screen.getByRole('button', { name: 'Isolate host' }));
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('terminate needs a PID and shows it in the confirmation', async () => {
    renderActions();
    const terminate = screen.getByRole('button', { name: 'Terminate process' });
    expect(terminate).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Process ID to terminate'), { target: { value: '4242' } });
    fireEvent.click(terminate);
    const dialog = screen.getByRole('alertdialog', { name: 'Terminate process?' });
    expect(dialog).toHaveTextContent('WIN-LAB-42');
    expect(dialog).toHaveTextContent('PID 4242');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Terminate process on WIN-LAB-42' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/v1/agents/ep-42/terminate');
    expect(JSON.parse(String(init.body))).toEqual({ pid: 4242 });
  });

  it('rollback needs a path and shows it in the confirmation', async () => {
    renderActions();
    fireEvent.change(screen.getByLabelText('File path to roll back'), { target: { value: ROLLBACK_PATH } });
    fireEvent.click(screen.getByRole('button', { name: 'Roll back file' }));
    const dialog = screen.getByRole('alertdialog', { name: 'Roll back file?' });
    expect(dialog).toHaveTextContent(ROLLBACK_PATH);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Roll back file on WIN-LAB-42' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(JSON.parse(String((fetchMock.mock.calls[0] as [string, RequestInit])[1].body))).toEqual({
      path: ROLLBACK_PATH,
    });
  });
});
