import { create } from 'zustand';
import { createJSONStorage, persist } from 'zustand/middleware';
import {
  DEFAULT_COLUMN_ORDER,
  DEFAULT_COLUMN_SIZING,
  DEFAULT_COLUMN_VISIBILITY,
} from '../features/log-explorer/event.types';
import type { ExplorerMode } from '../types/soc';

export interface ColumnPinningConfig {
  start: string[];
  end: string[];
}

interface WorkspaceState {
  mode: ExplorerMode;
  selectedEventId: string | null;
  pendingEvents: number;
  lastWatermark: string | null;
  lastCommittedSeq: number;
  columnVisibility: Record<string, boolean>;
  columnOrder: string[];
  columnPinning: ColumnPinningConfig;
  columnSizing: Record<string, number>;
  setMode: (mode: ExplorerMode) => void;
  pauseForInvestigation: () => void;
  setSelectedEventId: (eventId: string | null) => void;
  addPendingEvents: (count: number, watermark?: string | null) => void;
  clearPendingEvents: (watermark?: string | null, committedSeq?: number) => void;
  setColumnVisibility: (visibility: Record<string, boolean>) => void;
  toggleColumnVisibility: (columnId: string) => void;
  setColumnOrder: (order: string[]) => void;
  setColumnPinning: (pinning: ColumnPinningConfig) => void;
  togglePinColumn: (columnId: string) => void;
  setColumnSizing: (sizing: Record<string, number>) => void;
  resetColumns: () => void;
}

export const useWorkspaceStore = create<WorkspaceState>()(
  persist(
    (set) => ({
      mode: 'live',
      selectedEventId: null,
      pendingEvents: 0,
      lastWatermark: null,
      lastCommittedSeq: 0,
      columnVisibility: { ...DEFAULT_COLUMN_VISIBILITY },
      columnOrder: [...DEFAULT_COLUMN_ORDER],
      columnPinning: { start: ['event_time'], end: [] },
      columnSizing: { ...DEFAULT_COLUMN_SIZING },
      setMode: (mode) =>
        set((state) => ({
          mode,
          pendingEvents: mode === 'live' ? 0 : state.pendingEvents,
        })),
      pauseForInvestigation: () =>
        set((state) => ({
          mode: state.mode === 'live' ? 'paused' : state.mode,
        })),
      setSelectedEventId: (selectedEventId) =>
        set((state) => ({
          selectedEventId,
          mode: selectedEventId && state.mode === 'live' ? 'paused' : state.mode,
        })),
      addPendingEvents: (count, watermark) =>
        set((state) => ({
          pendingEvents: state.pendingEvents + Math.max(1, count),
          lastWatermark: watermark ?? state.lastWatermark,
        })),
      clearPendingEvents: (watermark, committedSeq) =>
        set((state) => ({
          pendingEvents: 0,
          lastWatermark: watermark ?? state.lastWatermark,
          lastCommittedSeq: committedSeq ?? state.lastCommittedSeq,
        })),
      setColumnVisibility: (columnVisibility) => set({ columnVisibility }),
      toggleColumnVisibility: (columnId) =>
        set((state) => ({
          columnVisibility: {
            ...state.columnVisibility,
            [columnId]: !(state.columnVisibility[columnId] ?? true),
          },
        })),
      setColumnOrder: (columnOrder) => set({ columnOrder }),
      setColumnPinning: (columnPinning) => set({ columnPinning }),
      togglePinColumn: (columnId) =>
        set((state) => {
          const start = state.columnPinning.start || [];
          const nextStart = start.includes(columnId)
            ? start.filter((id) => id !== columnId)
            : [...start, columnId];
          return { columnPinning: { ...state.columnPinning, start: nextStart } };
        }),
      setColumnSizing: (columnSizing) => set({ columnSizing }),
      resetColumns: () =>
        set({
          columnVisibility: { ...DEFAULT_COLUMN_VISIBILITY },
          columnOrder: [...DEFAULT_COLUMN_ORDER],
          columnPinning: { start: ['event_time'], end: [] },
          columnSizing: { ...DEFAULT_COLUMN_SIZING },
        }),
    }),
    {
      name: 'insiedr.soc.workspace.columns.v1',
      storage: createJSONStorage(() => window.localStorage),
      // Persist column layout preferences only — never store telemetry rows or temporary modes.
      partialize: (state) => ({
        columnVisibility: state.columnVisibility,
        columnOrder: state.columnOrder,
        columnPinning: state.columnPinning,
        columnSizing: state.columnSizing,
      }),
    },
  ),
);
