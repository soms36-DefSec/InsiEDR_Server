import { useState } from 'react';
import { UserPlus, Users } from 'lucide-react';
import { roleNames, useOperator } from './session';

interface ConsoleAccount {
  id: string;
  username: string;
  email: string;
  role: string;
  lastSignIn: string;
  isCurrent?: boolean;
}

const STORAGE_KEY = 'insiedr_console_accounts';

export function UsersPage() {
  const operator = useOperator();
  const currentActor = operator?.actor || 'admin';
  const currentRole = operator?.roles[0] || 'admin';

  const [accounts, setAccounts] = useState<ConsoleAccount[]>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) return JSON.parse(saved) as ConsoleAccount[];
    } catch {
      // ignore storage errors
    }
    return [
      {
        id: 'current-operator',
        username: currentActor,
        email: `${currentActor}@insiedr.local`,
        role: currentRole,
        lastSignIn: new Date().toISOString().replace('T', ' ').slice(0, 19),
        isCurrent: true,
      },
    ];
  });

  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('soc_viewer');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');

  function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!username.trim() || !email.trim() || password.length < 3) {
      setError('Provide username, valid email, and a password.');
      return;
    }
    setError('');
    const next: ConsoleAccount[] = [
      ...accounts,
      {
        id: crypto.randomUUID(),
        username: username.trim(),
        email: email.trim(),
        role,
        lastSignIn: 'Never',
      },
    ];
    setAccounts(next);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      // ignore storage errors
    }
    setUsername('');
    setEmail('');
    setPassword('');
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="soc-title">Users</h1>
        <p className="text-sm text-[var(--text-secondary)]">
          Console accounts and their roles. Administrators can control agents, the firewall and the host.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <section className="rounded-2xl border border-[var(--border-default)] bg-[var(--surface-panel)] p-6 lg:col-span-5">
          <div className="mb-5 flex items-center gap-2 text-base font-semibold">
            <UserPlus size={18} />
            <h2>Add user</h2>
          </div>

          <form onSubmit={handleCreate} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-semibold text-[var(--text-secondary)]">Username</label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="e.g. analyst-01"
                className="w-full rounded-xl border border-[var(--border-default)] bg-[var(--surface-page)] px-3.5 py-2.5 text-sm outline-none focus:border-teal-600"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-semibold text-[var(--text-secondary)]">Email</label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@company.com"
                className="w-full rounded-xl border border-[var(--border-default)] bg-[var(--surface-page)] px-3.5 py-2.5 text-sm outline-none focus:border-teal-600"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-semibold text-[var(--text-secondary)]">Role</label>
              <select
                value={role}
                onChange={(e) => setRole(e.target.value)}
                className="w-full rounded-xl border border-[var(--border-default)] bg-[var(--surface-page)] px-3.5 py-2.5 text-sm outline-none focus:border-teal-600"
              >
                <option value="soc_viewer">Viewer</option>
                <option value="soc_analyst">SOC Analyst</option>
                <option value="senior_analyst">Senior Analyst</option>
                <option value="auditor">Auditor</option>
                <option value="admin">Administrator</option>
              </select>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-semibold text-[var(--text-secondary)]">Password</label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-xl border border-[var(--border-default)] bg-[var(--surface-page)] px-3.5 py-2.5 text-sm outline-none focus:border-teal-600"
              />
              <p className="mt-1.5 text-[11px] text-[var(--text-muted)]">
                At least 12 characters with three of: lowercase, uppercase, digit, symbol.
              </p>
            </div>

            {error && <p className="text-xs font-medium text-red-500">{error}</p>}

            <button
              type="submit"
              className="mt-2 flex w-full cursor-pointer items-center justify-center gap-2 rounded-full bg-zinc-900 py-2.5 text-sm font-medium text-white transition hover:bg-zinc-800 dark:bg-white dark:text-zinc-900 dark:hover:bg-zinc-200"
            >
              <UserPlus size={16} />
              Create user
            </button>
          </form>
        </section>

        <section className="rounded-2xl border border-[var(--border-default)] bg-[var(--surface-panel)] p-6 lg:col-span-7">
          <div className="mb-5 flex items-center justify-between">
            <div className="flex items-center gap-2 text-base font-semibold">
              <Users size={18} />
              <h2>Accounts</h2>
            </div>
            <span className="rounded-full bg-[var(--surface-subtle)] px-2.5 py-0.5 text-xs font-medium text-[var(--text-secondary)]">
              {accounts.length}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-[var(--border-default)] text-xs font-medium text-[var(--text-muted)]">
                  <th className="pb-3 pr-4">Username</th>
                  <th className="pb-3 pr-4">Email</th>
                  <th className="pb-3 pr-4">Role</th>
                  <th className="pb-3 pr-4">Last sign in</th>
                  <th className="pb-3 text-right"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-default)]">
                {accounts.map((acc) => (
                  <tr key={acc.id}>
                    <td className="py-3.5 pr-4 font-medium">{acc.username}</td>
                    <td className="py-3.5 pr-4 text-[var(--text-secondary)]">{acc.email}</td>
                    <td className="py-3.5 pr-4">
                      <span className="inline-flex items-center rounded-full bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
                        {roleNames[acc.role] || acc.role}
                      </span>
                    </td>
                    <td className="py-3.5 pr-4 font-mono text-xs text-[var(--text-secondary)]">{acc.lastSignIn}</td>
                    <td className="py-3.5 text-right text-xs text-[var(--text-muted)]">
                      {acc.isCurrent ? 'You' : ''}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
