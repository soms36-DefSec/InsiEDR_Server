import React, { useEffect, useState } from 'react';
import { Shield } from 'lucide-react';
import { AppProviders } from './providers';
import { AppRouter } from './router';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { fetchAuthSession, loginWithOperatorKey } from '../services/api.client';
import { useSessionStore } from '../stores/session.store';

const OperatorLoginScreen: React.FC = () => {
  const [operatorKey, setOperatorKey] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!operatorKey.trim()) return;
    setSubmitting(true);
    setErrorMsg('');
    try {
      const next = await loginWithOperatorKey(operatorKey.trim());
      useSessionStore.getState().setSession(next);
      useSessionStore.getState().clearAuthExpired();
      setOperatorKey('');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Sign in failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center bg-white px-4">
      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="w-full max-w-md space-y-5 rounded-md border border-neutral-300 bg-white p-7"
      >
        <div className="flex items-center gap-3 border-b border-neutral-200 pb-4">
          <div className="flex h-9 w-9 items-center justify-center rounded border border-black bg-black text-white">
            <Shield className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight text-black">InsiEDR SOC Console</h1>
            <p className="text-xs text-neutral-600">Authenticated endpoint telemetry and threat workspace</p>
          </div>
        </div>

        <label className="block space-y-1.5">
          <span className="text-xs font-medium text-neutral-800">Operator API Key</span>
          <Input
            type="password"
            value={operatorKey}
            onChange={(e) => setOperatorKey(e.target.value)}
            autoComplete="current-password"
            placeholder="Enter your analyst or admin token"
            required
            className="h-9 w-full"
            autoFocus
          />
        </label>

        {errorMsg && (
          <div
            role="alert"
            className="rounded border border-black bg-neutral-50 px-3 py-2 text-xs font-medium text-black"
          >
            {errorMsg}
          </div>
        )}

        <Button type="submit" variant="primary" className="w-full" isLoading={submitting}>
          Sign In
        </Button>
      </form>
    </main>
  );
};

export const App: React.FC = () => {
  const session = useSessionStore((s) => s.session);
  const loading = useSessionStore((s) => s.loading);
  const authExpired = useSessionStore((s) => s.authExpired);

  useEffect(() => {
    const controller = new AbortController();
    fetchAuthSession(controller.signal)
      .then((res) => {
        useSessionStore.getState().setSession(res);
      })
      .catch(() => {
        useSessionStore.getState().setSession({
          authenticated: false,
          auth_required: true,
          roles: [],
          permissions: [],
        });
      });
    return () => controller.abort();
  }, []);

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-white text-xs text-neutral-700">
        Verifying SOC session…
      </div>
    );
  }

  // Only show full-page login when initially unauthenticated (authExpired preserves open workspace in-place).
  if (!session?.authenticated && !authExpired) {
    return <OperatorLoginScreen />;
  }

  return (
    <AppProviders>
      <AppRouter />
    </AppProviders>
  );
};

export default App;
