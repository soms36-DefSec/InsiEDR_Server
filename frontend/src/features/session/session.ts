import { createContext, useContext } from 'react';
import { z } from 'zod';

const sessionSchema = z.discriminatedUnion('authenticated', [
  z.object({ authenticated: z.literal(false), auth_required: z.boolean() }),
  z.object({
    authenticated: z.literal(true), auth_required: z.boolean(), actor: z.string(),
    roles: z.array(z.string()), permissions: z.array(z.string()), expires_at: z.number().optional(),
  }),
]);

export type Session = z.infer<typeof sessionSchema>;
export const OperatorContext = createContext<Extract<Session, { authenticated: true }> | null>(null);
export function useOperator() {
  return useContext(OperatorContext);
}
export const roleNames: Record<string, string> = {
  admin: 'Administrator', administrator: 'Administrator', soc_viewer: 'SOC Viewer',
  soc_analyst: 'SOC Analyst', analyst: 'SOC Analyst', senior_analyst: 'Senior Analyst', auditor: 'Auditor',
};
export async function requestSession(
  method: 'GET' | 'POST' | 'DELETE', key?: string, signal?: AbortSignal, username?: string,
) {
  const response = await fetch('/api/auth/session', {
    method, credentials: 'same-origin', cache: 'no-store', signal,
    ...(method === 'POST' && { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, operator_key: key }) }),
  });
  if (response.status === 401 && method === 'GET') return { authenticated: false, auth_required: true } as const;
  if (response.status === 401) throw new Error('Incorrect username or password.');
  if (response.status === 429) throw new Error('Too many failed sign-ins. Try again in a few minutes.');
  if (!response.ok || !response.headers.get('content-type')?.includes('application/json'))
    throw new Error('The operator session service is unavailable.');
  return sessionSchema.parse(await response.json());
}

const accountSchema = z.object({
  username: z.string(), email: z.string(), role: z.string(),
  created_at: z.string(), last_sign_in: z.string().nullable(),
});
export interface NewAccount { username: string; email: string; role: string; password: string }

async function requestAccounts(path: string, init?: RequestInit): Promise<unknown> {
  const response = await fetch(`/api/auth/users${path}`, {
    credentials: 'same-origin', cache: 'no-store', headers: { 'Content-Type': 'application/json' }, ...init,
  });
  const body = (await response.json().catch(() => null)) as { detail?: unknown } | null;
  if (!response.ok) throw new Error(typeof body?.detail === 'string' ? body.detail : 'The account request failed.');
  return body;
}
export async function fetchAccounts() {
  return z.object({ items: z.array(accountSchema) }).parse(await requestAccounts('')).items;
}
export async function createAccount(account: NewAccount) {
  const body = await requestAccounts('', { method: 'POST', body: JSON.stringify(account) });
  return z.object({ username: z.string() }).parse(body);
}
export async function deleteAccount(username: string) {
  await requestAccounts(`/${encodeURIComponent(username)}`, { method: 'DELETE' });
}
