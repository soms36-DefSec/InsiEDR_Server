import { useState } from 'react';
import { Eye, EyeOff, Lock, User } from 'lucide-react';
import { useQueryClient } from '@tanstack/react-query';
import logo from '../../assets/logo.png';
import { requestSession } from './session';

export function LoginPage({ unavailable, checking, retry }: { unavailable: boolean; checking: boolean; retry: () => void }) {
  const [visible, setVisible] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const [username, setUsername] = useState('admin');
  const client = useQueryClient();

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const key = String(new FormData(form).get('key') ?? '');
    setPending(true);
    setError('');
    try {
      await client.cancelQueries({ queryKey: ['operator-session'] });
      const session = await requestSession('POST', key, undefined, username.trim());
      if (!session.authenticated) throw new Error('Sign-in was unsuccessful.');
      form.reset();
      client.removeQueries({ predicate: query => query.queryKey[0] !== 'operator-session' });
      client.setQueryData(['operator-session'], session);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Unable to sign in.');
    } finally {
      setPending(false);
    }
  }

  return (
    <main className="login-shell bg-white text-zinc-900">
      <section className="login-brand">
        <img src={logo} alt="InsiEDR" className="w-28 h-auto object-contain" />
        <div aria-hidden="true" className="my-8 flex flex-col items-center justify-center gap-2 select-none">
          <div className="relative flex w-full max-w-md items-center justify-between px-2 pt-7">
            <div className="pointer-events-none absolute left-[14%] right-[12%] top-0 h-7 rounded-t-md border-x border-t border-dashed border-teal-600/60">
              <span className="absolute -top-4 left-1/2 -translate-x-1/2 bg-[#f7f7f7] px-2 text-[10px] font-medium text-zinc-500">
                live telemetry
              </span>
            </div>
            <div className="flex flex-col items-center gap-1.5">
              <div className="flex h-10 w-12 items-center justify-center rounded-full border border-zinc-800 bg-white text-[10px] font-semibold">Agent</div>
              <span className="text-[10px] text-zinc-500">Endpoint</span>
            </div>
            <div className="h-px flex-1 bg-zinc-300" />
            <div className="flex flex-col items-center gap-1.5">
              <div className="flex h-10 w-12 items-center justify-center rounded-md border border-zinc-800 bg-white text-[10px] font-semibold">Stream</div>
              <span className="text-[10px] text-zinc-500">Ingest</span>
            </div>
            <div className="h-px flex-1 bg-zinc-300" />
            <div className="flex flex-col items-center gap-1.5">
              <div className="flex h-10 w-12 items-center justify-center rounded-md border border-zinc-800 bg-white text-[10px] font-semibold">UEBA</div>
              <span className="text-[10px] text-zinc-500">ML Engine</span>
            </div>
            <div className="h-px flex-1 bg-zinc-300" />
            <div className="flex flex-col items-center gap-1.5">
              <div className="flex h-10 w-12 items-center justify-center rounded-md bg-zinc-900 text-[10px] font-semibold text-white">SOC</div>
              <span className="text-[10px] text-zinc-500">InsiEDR</span>
            </div>
          </div>
        </div>
        <div>
          <h1 className="text-3xl font-semibold tracking-tight text-zinc-900">
            Securing critical<br />infrastructure
          </h1>
          <p className="mt-2 text-xs font-medium tracking-wide text-zinc-500">
            Insider Intelligence and Response
          </p>
        </div>
      </section>

      <section className="login-panel">
        <form onSubmit={submit} className="w-full max-w-[380px]">
          <h2 className="text-2xl font-semibold tracking-tight text-zinc-900">Sign in</h2>
          <p className="mt-1.5 mb-6 text-sm text-zinc-500">Use your console account to continue.</p>

          <label htmlFor="operator-username" className="mb-1.5 block text-xs font-semibold text-zinc-700">
            Username
          </label>
          <div className="mb-4 flex items-center rounded-xl border border-zinc-300 bg-white px-3 focus-within:border-teal-600 focus-within:ring-2 focus-within:ring-teal-600/20">
            <User size={16} className="mr-2.5 text-zinc-400" />
            <input
              id="operator-username"
              name="username"
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              className="w-full py-2.5 text-sm text-zinc-900 outline-none"
            />
          </div>

          <label htmlFor="operator-key" className="mb-1.5 block text-xs font-semibold text-zinc-700">
            Password
          </label>
          <div className="flex items-center rounded-xl border border-zinc-300 bg-white px-3 focus-within:border-teal-600 focus-within:ring-2 focus-within:ring-teal-600/20">
            <Lock size={16} className="mr-2.5 text-zinc-400" />
            <input
              id="operator-key"
              name="key"
              type={visible ? 'text' : 'password'}
              required
              maxLength={4096}
              autoComplete="current-password"
              placeholder="Enter your password"
              className="w-full py-2.5 text-sm text-zinc-900 outline-none"
            />
            <button
              type="button"
              aria-label={visible ? 'Hide password' : 'Show password'}
              onClick={() => setVisible(!visible)}
              className="ml-2 text-zinc-400 hover:text-zinc-700"
            >
              {visible ? <EyeOff size={16} /> : <Eye size={16} />}
            </button>
          </div>

          {error && <p role="alert" className="mt-3 text-xs font-medium text-red-600">{error}</p>}
          {unavailable && (
            <p role="alert" className="mt-3 text-xs text-red-600">
              The operator session service is unavailable.{' '}
              <button type="button" onClick={retry} className="underline">Retry connection</button>
            </p>
          )}

          <button
            className="mt-6 w-full cursor-pointer rounded-full bg-zinc-900 py-3 text-sm font-medium text-white transition hover:bg-zinc-800 disabled:cursor-default disabled:opacity-55"
            disabled={pending || checking || unavailable}
          >
            {checking ? 'Checking session…' : pending ? 'Signing in…' : 'Sign in'}
          </button>

          <p className="mt-4 text-center text-xs text-zinc-400">
            Authorized personnel only. Access is logged.
          </p>
        </form>
      </section>
    </main>
  );
}
