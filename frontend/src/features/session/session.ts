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
export async function requestSession(method: 'GET' | 'POST' | 'DELETE', key?: string, signal?: AbortSignal) {
  const response = await fetch('/api/auth/session', {
    method, credentials: 'same-origin', cache: 'no-store', signal,
    ...(method === 'POST' && { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ operator_key: key }) }),
  });
  if (response.status === 401 && method === 'GET') return { authenticated: false, auth_required: true } as const;
  if (response.status === 401) throw new Error('The operator key was rejected.');
  if (!response.ok || !response.headers.get('content-type')?.includes('application/json'))
    throw new Error('The operator session service is unavailable.');
  return sessionSchema.parse(await response.json());
}
