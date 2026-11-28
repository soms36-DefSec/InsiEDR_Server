import { act, renderHook, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { useLiveEvents } from './useLiveEvents';
import { useWorkspaceStore } from '../../stores/workspace.store';
import { socWebSocket } from '../../services/websocket.client';
import type { WSMessage } from '../../types/soc';

vi.mock('../../services/api.client', async () => {
  const actual = await vi.importActual<typeof import('../../services/api.client')>('../../services/api.client');
  return {
    ...actual,
    fetchEventsWatermark: vi.fn().mockResolvedValue({
      tenant_id: 't1',
      watermark: 'commit-150',
      ingest_seq: 150,
      committed_seq: 150,
      replicated_seq: 150,
      backend: 'postgres',
    }),
  };
});

describe('useLiveEvents state machine', () => {
  let listener: ((msg: WSMessage) => void) | null = null;

  beforeEach(() => {
    listener = null;
    useWorkspaceStore.setState({
      mode: 'live',
      selectedEventId: null,
      pendingEvents: 0,
      lastWatermark: null,
      lastCommittedSeq: 0,
    });
    vi.spyOn(socWebSocket, 'subscribe').mockImplementation((fn) => {
      listener = fn;
      return () => {
        listener = null;
      };
    });
  });

  function makeWrapper() {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    return function Wrapper({ children }: { children: ReactNode }) {
      return <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    };
  }

  it('queues pending events while paused without refreshing and clears on jumpToLatest', () => {
    const onRefresh = vi.fn();
    const onScrollTop = vi.fn();

    const { result, rerender } = renderHook(
      ({ isAtTop }: { isAtTop: boolean }) =>
        useLiveEvents({
          isAtTop,
          loadedPagesCount: 1,
          isHistoricalRange: false,
          onLiveRefreshNeeded: onRefresh,
          onScrollToTop: onScrollTop,
        }),
      {
        wrapper: makeWrapper(),
        initialProps: { isAtTop: true },
      },
    );

    // Pause explicitly
    act(() => {
      result.current.toggleLivePause();
    });
    rerender({ isAtTop: true });
    expect(useWorkspaceStore.getState().mode).toBe('paused');

    act(() => {
      listener?.({
        version: 1,
        type: 'telemetry.available',
        sequence: 10,
        scope: 'tenant',
        tenant_id: 't1',
        server_time: '2026-11-25T10:00:00Z',
        committed_events: 12,
        watermark: 'commit-12',
      });
    });

    expect(onRefresh).not.toHaveBeenCalled();
    expect(useWorkspaceStore.getState().pendingEvents).toBe(12);

    // Jump to latest restores live mode and refreshes
    act(() => {
      result.current.jumpToLatest();
    });
    expect(useWorkspaceStore.getState().mode).toBe('live');
    expect(useWorkspaceStore.getState().pendingEvents).toBe(0);
    expect(onScrollTop).toHaveBeenCalledTimes(1);
    expect(onRefresh).toHaveBeenCalledTimes(1);
  });

  it('queues notifications when scrolled away from top', () => {
    const onRefresh = vi.fn();
    renderHook(
      () =>
        useLiveEvents({
          isAtTop: false,
          loadedPagesCount: 1,
          isHistoricalRange: false,
          onLiveRefreshNeeded: onRefresh,
        }),
      { wrapper: makeWrapper() },
    );

    act(() => {
      listener?.({
        version: 1,
        type: 'telemetry.available',
        sequence: 11,
        scope: 'tenant',
        tenant_id: 't1',
        server_time: '2026-11-25T10:00:01Z',
        committed_events: 5,
        watermark: 'commit-17',
      });
    });

    expect(onRefresh).not.toHaveBeenCalled();
    expect(useWorkspaceStore.getState().pendingEvents).toBe(5);
  });
  const telemetryMsg = (sequence: number): WSMessage => ({
    version: 1,
    type: 'telemetry.available',
    sequence,
    scope: 'tenant',
    tenant_id: 't1',
    server_time: '2026-11-25T10:00:02Z',
    committed_events: 3,
    watermark: `commit-${sequence}`,
  });

  it('uses the incremental tail instead of a full refresh when live mode can auto-apply', async () => {
    const onRefresh = vi.fn();
    const onTail = vi.fn().mockResolvedValue(true);
    renderHook(
      () =>
        useLiveEvents({
          isAtTop: true,
          loadedPagesCount: 1,
          isHistoricalRange: false,
          onLiveRefreshNeeded: onRefresh,
          onLiveTail: onTail,
        }),
      { wrapper: makeWrapper() },
    );

    act(() => {
      listener?.(telemetryMsg(20));
    });

    await waitFor(() => expect(onTail).toHaveBeenCalledTimes(1));
    expect(onRefresh).not.toHaveBeenCalled();
    expect(useWorkspaceStore.getState().pendingEvents).toBe(0);
  });

  it('falls back to the full refresh when the tail reports a gap or fails', async () => {
    const onRefresh = vi.fn();
    const onTail = vi.fn().mockResolvedValue(false);
    renderHook(
      () =>
        useLiveEvents({
          isAtTop: true,
          loadedPagesCount: 1,
          isHistoricalRange: false,
          onLiveRefreshNeeded: onRefresh,
          onLiveTail: onTail,
        }),
      { wrapper: makeWrapper() },
    );

    act(() => {
      listener?.(telemetryMsg(21));
    });

    await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(1));
    expect(onTail).toHaveBeenCalledTimes(1);
  });

  it('keeps the pending pill and skips the tail while the user has a row open', () => {
    useWorkspaceStore.setState({ selectedEventId: '42' });
    const onRefresh = vi.fn();
    const onTail = vi.fn().mockResolvedValue(true);
    renderHook(
      () =>
        useLiveEvents({
          isAtTop: true,
          loadedPagesCount: 1,
          isHistoricalRange: false,
          onLiveRefreshNeeded: onRefresh,
          onLiveTail: onTail,
        }),
      { wrapper: makeWrapper() },
    );

    act(() => {
      listener?.(telemetryMsg(22));
    });

    expect(onTail).not.toHaveBeenCalled();
    expect(onRefresh).not.toHaveBeenCalled();
    expect(useWorkspaceStore.getState().pendingEvents).toBe(3);
  });

  it('refreshes histogram and facets at most every 15 s in live mode, with one trailing refresh', async () => {
    vi.useFakeTimers();
    try {
      const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      const invalidate = vi.spyOn(qc, 'invalidateQueries').mockResolvedValue(undefined);
      const wrapper = ({ children }: { children: ReactNode }) => (
        <QueryClientProvider client={qc}>{children}</QueryClientProvider>
      );
      const onTail = vi.fn().mockResolvedValue(true);
      renderHook(
        () =>
          useLiveEvents({
            isAtTop: true,
            loadedPagesCount: 1,
            isHistoricalRange: false,
            onLiveRefreshNeeded: vi.fn(),
            onLiveTail: onTail,
          }),
        { wrapper },
      );
      const aggregateCalls = () =>
        invalidate.mock.calls.filter(([filters]) => {
          const key = (filters as { queryKey?: readonly unknown[] } | undefined)?.queryKey ?? [];
          return key[0] === 'events' && (key[1] === 'histogram' || key[1] === 'facets');
        }).length;

      // Live refreshes every 1.5 s for 12 s: rows update each time, aggregates not at all yet.
      for (let i = 0; i < 8; i++) {
        act(() => {
          listener?.(telemetryMsg(100 + i));
        });
        await act(async () => {
          await vi.advanceTimersByTimeAsync(1_500);
        });
      }
      expect(onTail.mock.calls.length).toBeGreaterThanOrEqual(7);
      expect(aggregateCalls()).toBe(0);

      // The window ends (15 s after mount): one trailing refresh of both, even with no new notification.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3_100);
      });
      expect(aggregateCalls()).toBe(2);

      // Another burst inside the next window does not refresh them again immediately.
      act(() => {
        listener?.(telemetryMsg(200));
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(2_000);
      });
      expect(aggregateCalls()).toBe(2);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(14_000);
      });
      expect(aggregateCalls()).toBe(4);
    } finally {
      vi.useRealTimers();
    }
  });
});
