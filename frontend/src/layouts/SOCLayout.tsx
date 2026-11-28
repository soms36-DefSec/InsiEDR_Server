import React, { useEffect, useState } from 'react';
import { Outlet } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Lock } from 'lucide-react';
import { TopNavbar } from './TopNavbar';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { ErrorBoundary } from '../components/ui/ErrorBoundary';
import {
  fetchAlerts,
  fetchSystemHealth,
  loginWithOperatorKey,
  logoutAuthSession,
} from '../services/api.client';
import { socWebSocket } from '../services/websocket.client';
import { invalidateForRiskMessage } from '../services/socInvalidation';
import { useSessionStore } from '../stores/session.store';

export const SOCLayout: React.FC = () => {
  const session = useSessionStore((s) => s.session);
  const authenticated = Boolean(session?.authenticated);
  const authExpired = useSessionStore((s) => s.authExpired);

  const [reauthKey, setReauthKey] = useState('');
  const [reauthError, setReauthError] = useState('');
  const [reauthBusy, setReauthBusy] = useState(false);

  useEffect(() => {
    if (!authenticated || authExpired) {
      return;
    }
    socWebSocket.acquire();
    return () => {
      socWebSocket.release();
    };
  }, [authenticated, authExpired]);

  // Live risk updates refresh endpoint and alert views on every page.
  const queryClient = useQueryClient();
  useEffect(() => socWebSocket.subscribe((msg) => {
    invalidateForRiskMessage(queryClient, msg);
  }), [queryClient]);

  const healthQuery = useQuery({
    queryKey: ['system-health'],
    queryFn: ({ signal }) => fetchSystemHealth(signal),
    refetchInterval: 20_000,
    staleTime: 10_000,
  });

  const alertsQuery = useQuery({
    queryKey: ['alerts-nav'],
    queryFn: ({ signal }) => fetchAlerts({ status: 'open', limit: 1 }, signal),
    refetchInterval: 25_000,
    staleTime: 15_000,
  });

  const handleSignOut = async () => {
    try {
      await logoutAuthSession();
    } catch {
      // Clear client session state even if network sign-out fails
    } finally {
      socWebSocket.forceDisconnect();
      useSessionStore.getState().setSession({
        authenticated: false,
        auth_required: true,
        roles: [],
        permissions: [],
      });
      useSessionStore.getState().clearAuthExpired();
    }
  };

  const handleReauthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!reauthKey.trim()) return;
    setReauthBusy(true);
    setReauthError('');
    try {
      const next = await loginWithOperatorKey(reauthKey.trim());
      useSessionStore.getState().setSession(next);
      useSessionStore.getState().clearAuthExpired();
      setReauthKey('');
    } catch (err) {
      setReauthError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setReauthBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col bg-white text-black">
      <TopNavbar
        health={healthQuery.data}
        healthError={healthQuery.isError}
        alerts={alertsQuery.data}
        actor={session?.actor || 'operator'}
        onSignOut={() => void handleSignOut()}
      />

      <main className="mx-auto w-full max-w-[1800px] flex-1 px-4 py-4 sm:px-6">
        <ErrorBoundary>
          <Outlet />
        </ErrorBoundary>
      </main>

      {/* Non-destructive session expiry modal so open investigations are never lost */}
      {authExpired && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="session-expired-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
        >
          <form
            onSubmit={(e) => void handleReauthSubmit(e)}
            className="w-full max-w-md space-y-4 rounded-md border border-black bg-white p-6"
          >
            <div className="flex items-center gap-2 text-black">
              <Lock className="h-4 w-4 shrink-0" aria-hidden="true" />
              <h2 id="session-expired-title" className="text-base font-semibold">
                Session Expired — Re-authenticate
              </h2>
            </div>
            <p className="text-xs leading-relaxed text-neutral-700">
              Your open Log Explorer filters, loaded rows, and investigation state are preserved.
              Sign in again to resume queries and live notifications.
            </p>
            {reauthError && (
              <div
                role="alert"
                className="rounded border border-black bg-neutral-50 px-3 py-2 text-xs font-medium text-black"
              >
                {reauthError}
              </div>
            )}
            <Input
              type="password"
              value={reauthKey}
              onChange={(e) => setReauthKey(e.target.value)}
              placeholder="Enter operator API key..."
              aria-label="Operator API Key"
              className="h-9 w-full"
              autoFocus
            />
            <div className="flex justify-end gap-2">
              <Button type="button" variant="secondary" size="sm" onClick={() => void handleSignOut()}>
                Sign out
              </Button>
              <Button type="submit" variant="primary" size="sm" isLoading={reauthBusy} disabled={!reauthKey.trim()}>
                Restore Session
              </Button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
