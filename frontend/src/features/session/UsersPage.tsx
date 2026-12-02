import { useState } from 'react';
import { Trash2, UserPlus, Users } from 'lucide-react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { createAccount, deleteAccount, fetchAccounts, roleNames, useOperator } from './session';

const FIELD_CLASS =
  'w-full rounded-xl border border-[var(--border-default)] bg-[var(--surface-page)] px-3.5 py-2.5 text-sm outline-none focus:border-teal-600';
const LABEL_CLASS = 'mb-1.5 block text-xs font-semibold text-[var(--text-secondary)]';
const PANEL_CLASS = 'rounded-2xl border border-[var(--border-default)] bg-[var(--surface-panel)] p-6';

export function UsersPage() {
  const operator = useOperator();
  const client = useQueryClient();
  const isAdmin = operator?.permissions.includes('admin') ?? false;
  const accounts = useQuery({ queryKey: ['dashboard-users'], queryFn: fetchAccounts, enabled: isAdmin });
  const [created, setCreated] = useState('');
  const refresh = () => client.invalidateQueries({ queryKey: ['dashboard-users'] });
  const create = useMutation({ mutationFn: createAccount, onSuccess: refresh });
  const remove = useMutation({ mutationFn: deleteAccount, onSuccess: refresh });

  function handleCreate(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    const text = (name: string) => String(values.get(name) ?? '');
    setCreated('');
    create.mutate(
      { username: text('username'), email: text('email'), role: text('role'), password: text('password') },
      {
        onSuccess: (account) => {
          setCreated(account.username);
          form.reset();
        },
      },
    );
  }

  if (!isAdmin) {
    return <p role="alert" className="text-sm">Only administrators can manage users.</p>;
  }

  const items = accounts.data ?? [];
  const problem = create.error ?? remove.error ?? accounts.error;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="soc-title">Users</h1>
        <p className="text-sm text-[var(--text-secondary)]">Dashboard accounts and their roles.</p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <section className={`${PANEL_CLASS} lg:col-span-5`}>
          <div className="mb-5 flex items-center gap-2 text-base font-semibold">
            <UserPlus size={18} />
            <h2>Add user</h2>
          </div>
          <form onSubmit={handleCreate} className="space-y-4">
            <div>
              <label htmlFor="new-username" className={LABEL_CLASS}>Username</label>
              <input id="new-username" name="username" required minLength={3} maxLength={32} autoComplete="off"
                placeholder="e.g. analyst-01" className={FIELD_CLASS} />
            </div>
            <div>
              <label htmlFor="new-email" className={LABEL_CLASS}>Email</label>
              <input id="new-email" name="email" type="email" required autoComplete="off"
                placeholder="analyst@company.com" className={FIELD_CLASS} />
            </div>
            <div>
              <label htmlFor="new-role" className={LABEL_CLASS}>Role</label>
              <select id="new-role" name="role" defaultValue="soc_viewer" className={FIELD_CLASS}>
                <option value="soc_viewer">Viewer</option>
                <option value="soc_analyst">SOC Analyst</option>
                <option value="senior_analyst">Senior Analyst</option>
                <option value="auditor">Auditor</option>
                <option value="admin">Administrator</option>
              </select>
            </div>
            <div>
              <label htmlFor="new-password" className={LABEL_CLASS}>Password</label>
              <input id="new-password" name="password" type="password" required minLength={12}
                autoComplete="new-password" className={FIELD_CLASS} />
              <p className="mt-1.5 text-[11px] text-[var(--text-muted)]">
                At least 12 characters with three of: lowercase, uppercase, digit, symbol.
              </p>
            </div>
            {problem && <p role="alert" className="text-xs font-medium text-red-500">{problem.message}</p>}
            {created && <p role="status" className="text-xs font-medium text-emerald-600">Created {created}.</p>}
            <button type="submit" disabled={create.isPending}
              className="mt-2 flex w-full cursor-pointer items-center justify-center gap-2 rounded-full bg-zinc-900 py-2.5 text-sm font-medium text-white transition hover:bg-zinc-800 disabled:opacity-55">
              <UserPlus size={16} />
              {create.isPending ? 'Creating…' : 'Create user'}
            </button>
          </form>
        </section>

        <section className={`${PANEL_CLASS} lg:col-span-7`}>
          <div className="mb-5 flex items-center justify-between">
            <div className="flex items-center gap-2 text-base font-semibold">
              <Users size={18} />
              <h2>Accounts</h2>
            </div>
            <span className="rounded-full bg-[var(--surface-subtle)] px-2.5 py-0.5 text-xs font-medium text-[var(--text-secondary)]">
              {items.length}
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
                  <th className="pb-3 text-right"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-default)]">
                {items.map((account) => (
                  <tr key={account.username}>
                    <td className="py-3.5 pr-4 font-medium">{account.username}</td>
                    <td className="py-3.5 pr-4 text-[var(--text-secondary)]">{account.email}</td>
                    <td className="py-3.5 pr-4">
                      <span className="inline-flex rounded-full bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-600">
                        {roleNames[account.role] || account.role}
                      </span>
                    </td>
                    <td className="py-3.5 pr-4 font-mono text-xs text-[var(--text-secondary)]">
                      {account.last_sign_in ? new Date(account.last_sign_in).toLocaleString() : 'Never'}
                    </td>
                    <td className="py-3.5 text-right text-xs text-[var(--text-muted)]">
                      {account.username === operator?.actor ? 'You' : (
                        <button type="button" aria-label={`Delete ${account.username}`} disabled={remove.isPending}
                          className="cursor-pointer p-1 hover:text-red-600"
                          onClick={() => {
                            if (window.confirm(`Delete the account "${account.username}"?`)) remove.mutate(account.username);
                          }}>
                          <Trash2 size={15} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {accounts.isSuccess && items.length === 0 && (
              <p className="pt-4 text-sm text-[var(--text-secondary)]">
                No accounts yet. The built-in "admin" sign-in uses the server's operator key.
              </p>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
