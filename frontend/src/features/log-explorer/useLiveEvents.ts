import { useCallback, useEffect, useRef } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { fetchEventsWatermark } from '../../services/api.client';
import { socWebSocket } from '../../services/websocket.client';
import { useConnectionStore } from '../../stores/connection.store';
import { useWorkspaceStore } from '../../stores/workspace.store';
import type { WSMessage } from '../../types/soc';

const LIVE_THROTTLE_MS = 1_500;

interface UseLiveEventsOptions {
  isAtTop: boolean;
  loadedPagesCount: number;
  isHistoricalRange: boolean;
  onLiveRefreshNeeded: () => void;
  onScrollToTop?: () => void;
}

export function useLiveEvents({
  isAtTop,
  loadedPagesCount,
  isHistoricalRange,
  onLiveRefreshNeeded,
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

  const latestPropsRef = useRef({
    mode,
    isAtTop,
    loadedPagesCount,
    selectedEventId,
    isHistoricalRange,
    onLiveRefreshNeeded,
  });

  useEffect(() => {
    latestPropsRef.current = {
      mode,
      isAtTop,
      loadedPagesCount,
      selectedEventId,
      isHistoricalRange,
      onLiveRefreshNeeded,
    };
  }, [mode, isAtTop, loadedPagesCount, selectedEventId, isHistoricalRange, onLiveRefreshNeeded]);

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

  const scheduleThrottledRefresh = useCallback(() => {
    const elapsed = Date.now() - lastRefreshAtRef.current;
    if (elapsed >= LIVE_THROTTLE_MS && !throttleTimerRef.current) {
      lastRefreshAtRef.current = Date.now();
      latestPropsRef.current.onLiveRefreshNeeded();
      return;
    }
    if (!throttleTimerRef.current) {
      const waitMs = Math.max(150, LIVE_THROTTLE_MS - elapsed);
      throttleTimerRef.current = setTimeout(() => {
        throttleTimerRef.current = null;
        if (canAutoApply()) {
          lastRefreshAtRef.current = Date.now();
          latestPropsRef.current.onLiveRefreshNeeded();
        }
      }, waitMs);
    }
  }, [canAutoApply]);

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
