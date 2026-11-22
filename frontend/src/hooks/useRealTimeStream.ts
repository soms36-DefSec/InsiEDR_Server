import { useState, useEffect, useCallback, useRef } from 'react';
import type { DashboardSummary, SystemHealth, RiskEvent, TelemetryLog } from '../types/telemetry';
import { fetchApi, fetchDashboardSummary, fetchHealth, fetchTelemetry } from '../services/api';
import { notifyTelemetry } from '../services/telemetryStream';
import { useDashboardWebSocket, type DashboardEvent } from './useDashboardWebSocket';

// Multiplex dashboard events and recover durable state from REST snapshots.
export function useRealTimeStream() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [logs, setLogs] = useState<TelemetryLog[]>([]);
  const [liveThreats, setLiveThreats] = useState<RiskEvent[]>([]);
  const [fallbackMode, setFallbackMode] = useState<'sse' | 'polling'>('polling');
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const inFlight = useRef<Promise<void> | null>(null);
  const controller = useRef<AbortController | null>(null);
  const requestSeq = useRef(0);
  const latestAppliedSeq = useRef(0);
  const eventRefresh = useRef<number | undefined>(undefined);

  const refreshAll = useCallback((): Promise<void> => {
    if (inFlight.current) return inFlight.current;
    setIsLoading(true);
    const abort = new AbortController();
    controller.current = abort;
    const seq = ++requestSeq.current;
    const run = async () => {
      try {
        await Promise.allSettled([
          fetchDashboardSummary(abort.signal).then(value => {
            if (abort.signal.aborted || seq < latestAppliedSeq.current) return;
            latestAppliedSeq.current = seq;
            setSummary(previous => ({ ...value, stats: previous?.stats ?? value.stats }));
            setLastUpdated(value.freshness?.generated_at ? new Date(value.freshness.generated_at) : new Date());
            const isOverdue = Boolean(value.freshness?.stale && (value.freshness.age_seconds ?? 0) > 60);
            setError(isOverdue ? 'Fleet metrics are temporarily delayed; refreshing.' : null);
            setIsLoading(false);
          }).catch((reason: unknown) => {
            if (!abort.signal.aborted) {
              console.warn('Fleet refresh deferred', reason);
              setError(reason instanceof Error ? reason.message : 'Fleet refresh failed');
              setIsLoading(false);
            }
          }),
          fetchHealth(abort.signal).then(value => {
            if (!abort.signal.aborted) setHealth(value);
          }).catch(() => {}),
        ]);
      } catch (err) {
        if (!abort.signal.aborted && seq >= latestAppliedSeq.current) console.warn('Telemetry sync deferred', err);
      } finally {
        if (!abort.signal.aborted && seq >= latestAppliedSeq.current) setIsLoading(false);
      }
    };
    const promise = run().finally(() => {
      if (inFlight.current === promise) inFlight.current = null;
    });
    inFlight.current = promise;
    return promise;
  }, []);

  // Large historical aggregates refresh independently of the fleet cards.
  useEffect(() => {
    const abort = new AbortController();
    let running = false;
    const refreshStats = async () => {
      if (running || document.visibilityState !== 'visible') return;
      running = true;
      try {
        const stats = await fetchApi<NonNullable<DashboardSummary['stats']>>('/api/stats', { signal: abort.signal });
        if (!abort.signal.aborted && stats.ok !== false) setSummary(previous => previous ? { ...previous, stats } : previous);
      } catch (reason) { if (!abort.signal.aborted) console.warn('Statistics refresh deferred', reason); }
      finally { running = false; }
    };
    void refreshStats();
    // Refresh stats every 10 seconds for dynamic live updates
    const timer = autoRefresh ? window.setInterval(() => { void refreshStats(); }, 10000) : undefined;
    return () => { abort.abort(); window.clearInterval(timer); };
  }, [autoRefresh]);

  const refreshLogs = useCallback(async (collector?: string | null, username?: string | null) => {
    const response = await fetchTelemetry(50, 0, collector, username);
    if (response.ok) setLogs(response.logs);
  }, []);

  const handleEvent = useCallback((event: DashboardEvent) => {
    if (event.type === 'resync' || event.type === 'telemetry_changed') notifyTelemetry();
    if (event.type === 'threat_alert') {
      const { data } = event;
      if (typeof data.username === 'string' &&
          (typeof data.risk_score === 'number' || typeof data.risk_score === 'string')) {
        const threat: RiskEvent = {
          ...data, username: data.username, risk_score: data.risk_score,
          id: typeof data.id === 'string' || typeof data.id === 'number' ? data.id : event.id,
          created_at: typeof data.created_at === 'string' ? data.created_at : new Date().toISOString(),
        };
        setLiveThreats(previous => [threat, ...previous.filter(item => threat.id === undefined || item.id !== threat.id)].slice(0, 50));
      }
    }
    if (eventRefresh.current === undefined) {
      eventRefresh.current = window.setTimeout(() => {
        eventRefresh.current = undefined;
        // A change during a REST snapshot requires a follow-up snapshot.
        const pendingRefresh = inFlight.current;
        const signal = controller.current?.signal;
        if (pendingRefresh) void pendingRefresh.then(() => { if (!signal?.aborted) void refreshAll(); });
        else void refreshAll();
      }, 80);
    }
  }, [refreshAll]);
  const websocket = useDashboardWebSocket(autoRefresh, handleEvent);
  const websocketConnected = websocket.state === 'connected';
  const useSseFallback = websocket.state === 'reconnecting' || websocket.state === 'failed';

  useEffect(() => {
    void refreshAll();
    return () => {
      controller.current?.abort();
      inFlight.current = null;
      window.clearTimeout(eventRefresh.current);
      eventRefresh.current = undefined;
    };
  }, [refreshAll]);

  useEffect(() => {
    if (!autoRefresh || !useSseFallback) return;
    setFallbackMode('polling');
    let source: EventSource | undefined;
    try {
      source = new EventSource('/api/v1/stream/dashboard');
      source.onopen = () => {
        setFallbackMode('sse');
        handleEvent({ type: 'resync' });
      };
      source.onerror = () => setFallbackMode('polling');
      source.addEventListener('resync', () => handleEvent({ type: 'resync' }));
      for (const type of ['telemetry_changed', 'agent_status', 'threat_alert', 'review_changed'] as const) {
        source.addEventListener(type, (event) => {
          try {
            const data = JSON.parse((event as MessageEvent).data);
            if (data && typeof data === 'object' && !Array.isArray(data)) handleEvent({ type, data });
          } catch { /* Ignore malformed legacy frames. */ }
        });
      }
    } catch {
      setFallbackMode('polling');
    }
    return () => source?.close();
  }, [autoRefresh, useSseFallback, handleEvent]);

  useEffect(() => {
    if (!autoRefresh) return;
    // Bounded fast polling in both modes (5s for quick responsiveness)
    const timer = window.setInterval(() => { void refreshAll(); }, 5000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, refreshAll]);

  return {
    summary, health, logs, liveThreats, lastUpdated, isLoading, error, autoRefresh,
    isConnected: autoRefresh && (websocketConnected || (useSseFallback && fallbackMode === 'sse')),
    connectionMode: !autoRefresh ? 'disconnected' as const : websocketConnected ? 'websocket' as const : useSseFallback ? fallbackMode : 'polling' as const,
    websocket,
    toggleAutoRefresh: useCallback(() => setAutoRefresh((previous) => !previous), []),
    refreshAll, refreshLogs,
  };
}
