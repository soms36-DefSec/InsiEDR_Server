import { useCallback, useEffect, useRef } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { fetchEventsWatermark } from '../../services/api.client';
import { socWebSocket } from '../../services/websocket.client';
import { useConnectionStore } from '../../stores/connection.store';
import { useWorkspaceStore } from '../../stores/workspace.store';
import type { WSMessage } from '../../types/soc';
import { EVENT_FACETS_QUERY_KEY, EVENT_HISTOGRAM_QUERY_KEY, LIVE_AGGREGATE_REFRESH_MS } from './useEventQuery';

const LIVE_THROTTLE_MS = 1_500;

interface UseLiveEventsOptions {
  isAtTop: boolean;
  loadedPagesCount: number;
  isHistoricalRange: boolean;
  onLiveRefreshNeeded: () => void;
  /**
   * Incremental live update (prepend rows from /events/tail). Resolves false when the caller must fall back to
   * the full refresh (`onLiveRefreshNeeded`), e.g. a gap (`has_more`) or a failed request.
   */
  onLiveTail?: () => Promise<boolean>;
  onScrollToTop?: () => void;
}

export function useLiveEvents({
  isAtTop,
  loadedPagesCount,
  isHistoricalRange,
  onLiveRefreshNeeded,
  onLiveTail,
  onScrollToTop,
}: UseLiveEventsOptions) {
  const qc = useQueryClient();
  const mode = useWorkspaceStore((s) => s.mode);
  const selectedEventId = useWorkspaceStore((s) => s.selectedEventId);
  const pendingEvents = useWorkspaceStore((s) => s.pendingEvents);
  const wsStatus = useConnectionStore((s) => s.status);

  const throttleTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastRefreshAtRef = useRef<number>(0);
  const hiddenDirtyRef = useRef<boolean>(false);
  const tailInFlightRef = useRef<boolean>(false);
  const tailRerunRef = useRef<boolean>(false);
  const lastAggregateRefreshRef = useRef<number>(0);
  const aggregateTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const latestPropsRef = useRef({
    mode,
    isAtTop,
    loadedPagesCount,
    selectedEventId,
    isHistoricalRange,
    onLiveRefreshNeeded,
    onLiveTail,
  });

  useEffect(() => {
    latestPropsRef.current = {
      mode,
      isAtTop,
      loadedPagesCount,
      selectedEventId,
      isHistoricalRange,
      onLiveRefreshNeeded,
      onLiveTail,
    };
  }, [mode, isAtTop, loadedPagesCount, selectedEventId, isHistoricalRange, onLiveRefreshNeeded, onLiveTail]);

  const canAutoApply = useCallback(() => {
    const p = latestPropsRef.current;
    const isVisible = typeof document === 'undefined' ? true : document.visibilityState === 'visible';
    return (
      isVisible &&
      p.mode === 'live' &&
      !p.isHistoricalRange &&
      p.isAtTop &&
      p.loadedPagesCount <= 1 &&
      !p.selectedEventId
    );
  }, []);

  useEffect(() => {
    // The histogram and facets were just fetched with the page; the first live refresh comes a full window later.
    lastAggregateRefreshRef.current = Date.now();
    return () => {
      if (aggregateTimerRef.current) {
        clearTimeout(aggregateTimerRef.current);
        aggregateTimerRef.current = null;
      }
    };
  }, []);

  /**
   * Live updates refresh the histogram and facets at most every LIVE_AGGREGATE_REFRESH_MS. An update inside the
   * window schedules one trailing refresh at its end, so the counts still catch up once ingestion goes quiet.
   */
  const refreshAggregatesThrottled = useCallback(() => {
    const refresh = () => {
      lastAggregateRefreshRef.current = Date.now();
      void qc.invalidateQueries({ queryKey: EVENT_HISTOGRAM_QUERY_KEY });
      void qc.invalidateQueries({ queryKey: EVENT_FACETS_QUERY_KEY });
    };
    const elapsed = Date.now() - lastAggregateRefreshRef.current;
    if (elapsed >= LIVE_AGGREGATE_REFRESH_MS) {
      if (aggregateTimerRef.current) {
        clearTimeout(aggregateTimerRef.current);
        aggregateTimerRef.current = null;
      }
      refresh();
      return;
    }
    if (!aggregateTimerRef.current) {
      aggregateTimerRef.current = setTimeout(() => {
        aggregateTimerRef.current = null;
        if (latestPropsRef.current.mode === 'live') refresh();
      }, LIVE_AGGREGATE_REFRESH_MS - elapsed);
    }
  }, [qc]);

  /** Apply a live update: the incremental tail when available, else (or on its failure) the full refresh. */
  const runLiveUpdate = useCallback(() => {
    refreshAggregatesThrottled();
    const props = latestPropsRef.current;
    if (!props.onLiveTail) {
      props.onLiveRefreshNeeded();
      return;
    }
    if (tailInFlightRef.current) {
      tailRerunRef.current = true;
      return;
    }
    tailInFlightRef.current = true;
    void (async () => {
      try {
        do {
          tailRerunRef.current = false;
          const tail = latestPropsRef.current.onLiveTail;
          const applied = tail ? await tail().catch(() => false) : false;
          if (!applied) {
            latestPropsRef.current.onLiveRefreshNeeded();
            return;
          }
        } while (tailRerunRef.current && canAutoApply());
      } finally {
        tailInFlightRef.current = false;
        tailRerunRef.current = false;
      }
    })();
  }, [canAutoApply, refreshAggregatesThrottled]);

  const scheduleThrottledRefresh = useCallback(() => {
    const elapsed = Date.now() - lastRefreshAtRef.current;
    if (elapsed >= LIVE_THROTTLE_MS && !throttleTimerRef.current) {
      lastRefreshAtRef.current = Date.now();
      runLiveUpdate();
      return;
    }
    if (!throttleTimerRef.current) {
      const waitMs = Math.max(150, LIVE_THROTTLE_MS - elapsed);
      throttleTimerRef.current = setTimeout(() => {
        throttleTimerRef.current = null;
        if (canAutoApply()) {
          lastRefreshAtRef.current = Date.now();
          runLiveUpdate();
        }
      }, waitMs);
    }
  }, [canAutoApply, runLiveUpdate]);

  const reconcileWatermark = useCallback(async () => {
    try {
      const wm = await fetchEventsWatermark();
      const ws = useWorkspaceStore.getState();
      if (wm.ingest_seq > ws.lastCommittedSeq) {
        if (canAutoApply()) {
          ws.clearPendingEvents(wm.watermark, wm.ingest_seq);
          scheduleThrottledRefresh();
        } else {
          ws.addPendingEvents(Math.max(1, wm.ingest_seq - ws.lastCommittedSeq), wm.watermark);
        }
      }
    } catch {
      // Watermark fetch failure is non-fatal; existing view remains intact
    }
  }, [canAutoApply, scheduleThrottledRefresh]);

  useEffect(() => {
    if (isHistoricalRange && useWorkspaceStore.getState().mode === 'live') {
      useWorkspaceStore.getState().setMode('historical');
    }
  }, [isHistoricalRange]);

  useEffect(() => {
    const unsubscribe = socWebSocket.subscribe((msg: WSMessage) => {
      if (msg.type === 'telemetry.available') {
        const count = msg.committed_events ?? 1;
        if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
          hiddenDirtyRef.current = true;
          useWorkspaceStore.getState().addPendingEvents(count, msg.watermark);
          return;
        }

        if (canAutoApply()) {
          useWorkspaceStore.getState().clearPendingEvents(msg.watermark);
          scheduleThrottledRefresh();
        } else {
          useWorkspaceStore.getState().addPendingEvents(count, msg.watermark);
        }
      } else if (msg.type === 'alert.created' || msg.type === 'alert.updated') {
        void qc.invalidateQueries({ queryKey: ['alerts'] });
      } else if (msg.type === 'endpoint.status') {
        void qc.invalidateQueries({ queryKey: ['endpoints'] });
      } else if (msg.type === 'system.health') {
        void qc.invalidateQueries({ queryKey: ['system-health'] });
      } else if (msg.type === 'export.completed') {
        void qc.invalidateQueries({ queryKey: ['exports'] });
      } else if (msg.type === 'resync.required') {
        void reconcileWatermark();
        void qc.invalidateQueries({ queryKey: ['alerts'] });
        void qc.invalidateQueries({ queryKey: ['endpoints'] });
      }
    });

    const handleVisibility = () => {
      if (document.visibilityState === 'visible' && hiddenDirtyRef.current) {
        hiddenDirtyRef.current = false;
        void reconcileWatermark();
      }
    };
    document.addEventListener('visibilitychange', handleVisibility);

    return () => {
      unsubscribe();
      document.removeEventListener('visibilitychange', handleVisibility);
      if (throttleTimerRef.current) {
        clearTimeout(throttleTimerRef.current);
        throttleTimerRef.current = null;
      }
    };
  }, [canAutoApply, qc, reconcileWatermark, scheduleThrottledRefresh]);

  const jumpToLatest = useCallback(() => {
    const store = useWorkspaceStore.getState();
    store.clearPendingEvents();
    store.setSelectedEventId(null);
    store.setMode('live');
    onScrollToTop?.();
    onLiveRefreshNeeded();
  }, [onLiveRefreshNeeded, onScrollToTop]);

  const toggleLivePause = useCallback(() => {
    const store = useWorkspaceStore.getState();
    if (store.mode === 'live') {
      store.setMode('paused');
    } else {
      jumpToLatest();
    }
  }, [jumpToLatest]);

  return {
    mode,
    wsStatus,
    pendingEvents,
    jumpToLatest,
    toggleLivePause,
  };
}
