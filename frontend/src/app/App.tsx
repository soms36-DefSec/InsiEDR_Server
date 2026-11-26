import React, { useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { AppProviders } from './providers';
import { AppRouter } from './router';
import { Button } from '../components/ui/Button';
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
    <main className="flex min-h-screen items-center justify-center bg-[#f8fafc] px-4">
      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="w-full max-w-md space-y-5 rounded-xl border border-slate-200 bg-white p-8 shadow-sm"
      >
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-600 text-white">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight text-slate-900">InsiEDR SOC Console</h1>
            <p className="text-xs text-slate-500">Authenticated multi-tenant workspace</p>
          </div>
        </div>

        <label className="block space-y-1.5">
          <span className="text-xs font-semibold text-slate-700">Operator API Key</span>
          <input
            type="password"
            value={operatorKey}
            onChange={(e) => setOperatorKey(e.target.value)}
            autoComplete="current-password"
            placeholder="Enter your analyst or admin token"
            required
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
          />
        </label>

        {errorMsg && (
          <div role="alert" className="text-xs font-medium text-red-700">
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
      <div className="flex min-h-screen items-center justify-center bg-[#f8fafc] text-sm text-slate-600">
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
