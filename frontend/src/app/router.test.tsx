import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { Outlet } from 'react-router-dom';
import { AppRouter } from './router';
import { useOperator } from '../features/session/session';

vi.mock('../layouts/SOCLayout', () => ({ SOCLayout: () => <Outlet/> }));
vi.mock('../features/log-explorer/LogExplorerPage', () => ({
  LogExplorerPage: () => <span>{useOperator()?.actor}</span>,
}));

function openExplorer() {
  window.history.replaceState({}, '', '/dashboard/log-explorer?host=alpha#detail');
  const client = new QueryClient();
  return render(<QueryClientProvider client={client}><AppRouter/></QueryClientProvider>);
}
afterEach(() => vi.unstubAllGlobals());

it('restores the original deep link after cookie-session authentication', async () => {
  const fetch = vi.fn().mockResolvedValueOnce(Response.json({ authenticated: false, auth_required: true }))
    .mockResolvedValueOnce(Response.json({ authenticated: true, auth_required: true, actor: 'case-review',
      roles: ['auditor'], permissions: ['events:read'] }));
  vi.stubGlobal('fetch', fetch);
  openExplorer();
  const input = await screen.findByLabelText('Password');
  expect(window.location.pathname).toBe('/dashboard/login');
  fireEvent.change(input, { target: { value: 'test-key' } });
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  await screen.findByText('case-review');
  expect(fetch).toHaveBeenCalledWith('/api/auth/session', expect.objectContaining({
    method: 'POST', body: JSON.stringify({ username: 'admin', operator_key: 'test-key' }),
  }));
  expect(window.location.href).toContain('/dashboard/log-explorer?host=alpha#detail');
});

it('keeps protected routes closed when the deployment lacks the session endpoint', async () => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 404 })));
  openExplorer();
  await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('unavailable'));
  expect(screen.getByRole('button', { name: 'Sign in' })).toBeDisabled();
});
