import React, { useEffect, useState } from 'react';
import { Outlet } from 'react-router-dom';
import { Lock } from 'lucide-react';
import { ErrorBoundary } from '../components/ui/ErrorBoundary';
import { Button } from '../components/ui/Button';
import { loginWithOperatorKey } from '../services/api.client';
import { socWebSocket } from '../services/websocket.client';
import { useSessionStore } from '../stores/session.store';
import { GlobalStatusBar } from './GlobalStatusBar';
import { Sidebar } from './Sidebar';

export const SOCLayout: React.FC = () => {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const authenticated = useSessionStore((s) => Boolean(s.session?.authenticated));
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
    <div className="flex min-h-screen bg-[#f8fafc] text-slate-900">
      <Sidebar mobileOpen={mobileNavOpen} onCloseMobile={() => setMobileNavOpen(false)} />

      <div className="flex min-w-0 flex-1 flex-col">
        <GlobalStatusBar onToggleMobileNav={() => setMobileNavOpen((o) => !o)} />

        <main className="mx-auto w-full max-w-[1600px] flex-1 p-4 lg:p-6">
          <ErrorBoundary>
            <Outlet />
          </ErrorBoundary>
        </main>
      </div>

      {/* Non-destructive session expiry modal so open investigations are never lost */}
      {authExpired && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4">
          <form
            onSubmit={(e) => void handleReauthSubmit(e)}
            className="w-full max-w-md space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-2xl"
          >
            <div className="flex items-center gap-2.5 text-slate-900">
              <Lock className="h-5 w-5 text-amber-600" />
              <h2 className="text-base font-semibold">Session Expired — Re-authenticate</h2>
            </div>
            <p className="text-xs text-slate-600">
              Your open Log Explorer filters, loaded rows, and investigation state are preserved.
              Sign in again to resume queries and live notifications.
            </p>
            <input
              type="password"
              value={reauthKey}
              onChange={(e) => setReauthKey(e.target.value)}
              placeholder="Enter operator API key"
              autoComplete="current-password"
              required
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
            {reauthError && (
              <div role="alert" className="text-xs font-medium text-red-700">
                {reauthError}
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button type="submit" variant="primary" isLoading={reauthBusy}>
                Resume SOC Session
              </Button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
