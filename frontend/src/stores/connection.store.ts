import { create } from 'zustand';
import type { WSConnectionState } from '../types/soc';

interface ConnectionState {
  status: WSConnectionState;
  lastSequence: number;
  lastMessageAt: number | null;
  reconnectAttempt: number;
  resyncCount: number;
  lastError: string | null;
  setStatus: (status: WSConnectionState) => void;
  recordSequence: (sequence: number) => void;
  incrementResync: () => void;
  setReconnectAttempt: (attempt: number) => void;
  setError: (error: string | null) => void;
  reset: () => void;
}

export const useConnectionStore = create<ConnectionState>((set) => ({
  status: 'disconnected',
  lastSequence: 0,
  lastMessageAt: null,
  reconnectAttempt: 0,
  resyncCount: 0,
  lastError: null,
  setStatus: (status) => set({ status }),
  recordSequence: (sequence) =>
    set((state) => ({
      lastSequence: Math.max(state.lastSequence, sequence),
      lastMessageAt: Date.now(),
    })),
  incrementResync: () =>
    set((state) => ({
      resyncCount: state.resyncCount + 1,
    })),
  setReconnectAttempt: (reconnectAttempt) => set({ reconnectAttempt }),
  setError: (lastError) => set({ lastError }),
  reset: () =>
    set({
      status: 'disconnected',
      lastSequence: 0,
      lastMessageAt: null,
      reconnectAttempt: 0,
      resyncCount: 0,
      lastError: null,
    }),
}));
