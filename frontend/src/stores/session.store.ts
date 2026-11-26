import { create } from 'zustand';
import type { AuthSession } from '../types/soc';

interface SessionState {
  session: AuthSession | null;
  loading: boolean;
  authExpired: boolean;
  setSession: (session: AuthSession | null) => void;
  setLoading: (loading: boolean) => void;
  markSessionExpired: () => void;
  clearAuthExpired: () => void;
  hasPermission: (permission: string) => boolean;
}

export const useSessionStore = create<SessionState>((set, get) => ({
  session: null,
  loading: true,
  authExpired: false,
  setSession: (session) =>
    set({
      session,
      loading: false,
      authExpired: false,
    }),
  setLoading: (loading) => set({ loading }),
  markSessionExpired: () =>
    set((state) => ({
      authExpired: true,
      session: state.session ? { ...state.session, authenticated: false } : state.session,
    })),
  clearAuthExpired: () => set({ authExpired: false }),
  hasPermission: (permission) => {
    const session = get().session;
    if (!session || !session.authenticated) return false;
    const perms = session.permissions || [];
    return perms.includes('*') || perms.includes(permission);
  },
}));
