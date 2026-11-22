import React, { useEffect, useState } from 'react';
import { AppLayout } from './components/layout/AppLayout';
import { fetchApi } from './services/api';

type Session = { authenticated: boolean; auth_required?: boolean };

export const App: React.FC = () => {
  const [session, setSession] = useState<Session>();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    void fetchApi<Session>('/api/auth/session', { signal: controller.signal })
      .then(setSession).catch(() => {
        if (!controller.signal.aborted) setError('Could not check the operator session. Reload to try again.');
      });
    return () => controller.abort();
  }, []);

  if (session?.authenticated) {
    return <AppLayout onSignOut={session.auth_required === false ? undefined : async () => {
      const response = await fetchApi<Session>('/api/auth/session', { method: 'DELETE' });
      setSession(response);
    }} />;
  }
  if (!session) return <p className="p-6" role="status">{error || 'Checking operator session…'}</p>;

  return (
    <main className="mx-auto mt-20 max-w-sm rounded-xl border border-slate-200 p-6">
      <h1 className="text-xl font-semibold">Operator sign in</h1>
      <form className="mt-4 space-y-4" onSubmit={async event => {
        event.preventDefault();
        const form = event.currentTarget;
        const key = new FormData(form).get('operator_key');
        setBusy(true);
        setError('');
        try {
          setSession(await fetchApi<Session>('/api/auth/session', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ operator_key: key }),
          }));
        } catch {
          setError('Sign-in failed. Check your operator key and try again.');
        } finally {
          form.reset();
          setBusy(false);
        }
      }}>
        <label className="block text-sm font-medium">
          Operator key
          <input className="mt-1 block w-full rounded border border-slate-300 p-2"
            type="password" name="operator_key" required maxLength={4096} />
        </label>
        {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
        <button className="rounded bg-slate-900 px-4 py-2 text-white" disabled={busy}>Sign in</button>
      </form>
    </main>
  );
};

export default App;
