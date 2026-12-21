import React, { useMemo, useState } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Activity, Monitor, RefreshCw, Wifi, WifiOff } from 'lucide-react';
import {
  fetchAlerts,
  fetchEndpoints,
  fetchEventsFacets,
  fetchEventsHistogram,
  isRateLimitError,
} from '../../services/api.client';
import { useConnectionStore } from '../../stores/connection.store';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import { formatDateTime } from '../../utils/formatters';
import { timePresetToRange, type TimePreset } from '../log-explorer/event.types';
import { EventTimeline } from '../log-explorer/EventTimeline';
import { FleetStatusChart } from './FleetStatusChart';
import { CategoryBreakdownChart } from './CategoryBreakdownChart';
import { EndpointTable } from './EndpointTable';
import { SeverityChart } from './SeverityChart';
import { FlaggedUsersPanel } from './FlaggedUsersPanel';

const TIME_PRESETS: Array<{ id: Exclude<TimePreset, 'custom'>; label: string }> = [
  { id: '15m', label: '15m' },
  { id: '1h', label: '1h' },
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
];

export const SocDashboardPage: React.FC = () => {
  const [timePreset, setTimePreset] = useState<Exclude<TimePreset, 'custom'>>('24h');
  const wsStatus = useConnectionStore((s) => s.status);

  const timeRange = useMemo(() => timePresetToRange(timePreset), [timePreset]);

  const endpointsQuery = useQuery({
    queryKey: ['soc-endpoints'],
    queryFn: ({ signal }) => fetchEndpoints(signal),
    refetchInterval: 30_000,
    staleTime: 15_000,
    placeholderData: keepPreviousData,
  });

  const histogramQuery = useQuery({
    queryKey: ['soc-histogram', timePreset],
    queryFn: ({ signal }) =>
      fetchEventsHistogram({ time_range: timeRange }, signal),
    staleTime: 20_000,
    placeholderData: keepPreviousData,
  });

  const facetsQuery = useQuery({
    queryKey: ['soc-facets', timePreset],
    queryFn: ({ signal }) =>
      fetchEventsFacets({ time_range: timeRange }, signal),
    enabled: histogramQuery.isFetched,
    staleTime: 20_000,
    placeholderData: keepPreviousData,
  });

  const alertsQuery = useQuery({
    queryKey: ['soc-alerts'],
    queryFn: ({ signal }) => fetchAlerts(signal),
    refetchInterval: 30_000,
    staleTime: 15_000,
    placeholderData: keepPreviousData,
  });

  const endpoints = endpointsQuery.data?.items ?? [];
  const summary = endpointsQuery.data?.summary ?? { total: 0, online: 0, offline: 0 };
  const alerts = alertsQuery.data?.items ?? [];
  const alertCounts = alertsQuery.data?.counts ?? {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    open: 0,
  };

  const eventCountByHost = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of facetsQuery.data?.hostnames ?? []) {
      if (item.value) {
        map.set(item.value, item.count);
      }
    }
    return map;
  }, [facetsQuery.data?.hostnames]);

  const recentActivity = useMemo(() => {
    return [...endpoints]
      .filter((ep) => ep.last_seen_at)
      .sort((a, b) => b.last_seen_at.localeCompare(a.last_seen_at))
      .slice(0, 6);
  }, [endpoints]);

  const handleRefresh = () => {
    void endpointsQuery.refetch();
    void histogramQuery.refetch();
    void facetsQuery.refetch();
    void alertsQuery.refetch();
  };

  const isRefreshing =
    endpointsQuery.isFetching ||
    histogramQuery.isFetching ||
    facetsQuery.isFetching ||
    alertsQuery.isFetching;

  const endpointsError =
    endpointsQuery.isError && !isRateLimitError(endpointsQuery.error)
      ? endpointsQuery.error
      : null;

  const alertsError =
    alertsQuery.isError && !isRateLimitError(alertsQuery.error)
      ? alertsQuery.error
      : null;

  return (
    <div className="space-y-3">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-baseline gap-2.5">
          <h1 className="soc-title">SOC Dashboard</h1>
          <p className="text-xs text-slate-600">
            Endpoint fleet health, live connectivity, and security telemetry overview
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            className="inline-flex items-center gap-1.5 rounded border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700"
            title={`WebSocket status: ${wsStatus}`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                wsStatus === 'connected' ? 'bg-emerald-600' : 'bg-amber-500'
              }`}
              aria-hidden="true"
            />
            {wsStatus === 'connected' ? 'Live' : wsStatus}
          </span>

          <div className="inline-flex overflow-hidden rounded border border-slate-300 bg-white">
            {TIME_PRESETS.map((p) => {
              const active = timePreset === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setTimePreset(p.id)}
                  className={`h-7 px-2.5 text-xs font-medium transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
                    active
                      ? 'bg-violet-800 text-white'
                      : 'text-slate-700 hover:bg-violet-50 hover:text-violet-950'
                  }`}
                >
                  {p.label}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={handleRefresh}
            disabled={isRefreshing}
            className={`inline-flex h-7 items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 text-xs font-medium text-slate-800 hover:border-violet-400 hover:bg-violet-50 hover:text-violet-950 disabled:opacity-60 cursor-pointer ${FOCUS_RING_CLASS}`}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Section A — Fleet Overview KPI Cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-md border border-slate-200 bg-white px-4 py-3 shadow-xs">
          <div className="flex items-center justify-between text-xs text-slate-600">
            <span>Total Registered PCs</span>
            <Monitor className="h-4 w-4 text-slate-400" aria-hidden="true" />
          </div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {endpointsQuery.isLoading ? '—' : summary.total.toLocaleString()}
          </div>
        </div>

        <div className="rounded-md border border-slate-200 bg-white px-4 py-3 shadow-xs">
          <div className="flex items-center justify-between text-xs text-slate-600">
            <span>Online PCs</span>
            <Wifi className="h-4 w-4 text-emerald-600" aria-hidden="true" />
          </div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-emerald-700 tabular-nums">
            {endpointsQuery.isLoading ? '—' : summary.online.toLocaleString()}
          </div>
        </div>

        <div className="rounded-md border border-slate-200 bg-white px-4 py-3 shadow-xs">
          <div className="flex items-center justify-between text-xs text-slate-600">
            <span>Offline PCs</span>
            <WifiOff className="h-4 w-4 text-slate-400" aria-hidden="true" />
          </div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {endpointsQuery.isLoading ? '—' : summary.offline.toLocaleString()}
          </div>
        </div>

        <div className="rounded-md border border-slate-200 bg-white px-4 py-3 shadow-xs">
          <div className="flex items-center justify-between text-xs text-slate-600">
            <span>Events ({timePreset})</span>
            <Activity className="h-4 w-4 text-violet-700" aria-hidden="true" />
          </div>
          <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {histogramQuery.isLoading
              ? '—'
              : (histogramQuery.data?.total_events ?? 0).toLocaleString()}
          </div>
        </div>
      </div>

      {/* Section B — Event Activity Histogram */}
      <EventTimeline
        histogram={histogramQuery.data}
        isLoading={histogramQuery.isFetching}
        error={histogramQuery.error}
      />

      {/* Section C — Connectivity & Telemetry Distribution */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <div className="lg:col-span-1">
          <FleetStatusChart
            total={summary.total}
            online={summary.online}
            offline={summary.offline}
            isLoading={endpointsQuery.isFetching}
          />
        </div>
        <div className="lg:col-span-2">
          <CategoryBreakdownChart
            facets={facetsQuery.data}
            isLoading={facetsQuery.isFetching}
          />
        </div>
      </div>

      {/* Section C2 — ML & Heuristic Severity Overview + Flagged Users */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <div className="lg:col-span-1">
          <SeverityChart
            counts={alertCounts}
            isLoading={alertsQuery.isFetching}
            error={alertsError}
          />
        </div>
        <div className="lg:col-span-2">
          <FlaggedUsersPanel
            alerts={alerts}
            isLoading={alertsQuery.isLoading}
            error={alertsError}
          />
        </div>
      </div>

      {/* Section D — Endpoint Monitoring Table */}
      <EndpointTable
        endpoints={endpoints}
        eventCountByHost={eventCountByHost}
        isLoading={endpointsQuery.isLoading}
        error={endpointsError}
      />

      {/* Section E — Recent Endpoint Activity */}
      <div className="rounded-md border border-slate-200 bg-white px-4 py-3 shadow-xs">
        <div className="mb-2 flex items-center justify-between text-xs">
          <span className="font-semibold text-slate-900">Recent Endpoint Activity</span>
          <span className="text-[11px] text-slate-500">Latest heartbeats &amp; telemetry volume ({timePreset})</span>
        </div>

        {recentActivity.length === 0 ? (
          <p className="py-4 text-center text-xs text-slate-500">
            {endpointsQuery.isLoading ? 'Loading recent activity…' : 'No endpoint heartbeat activity recorded yet.'}
          </p>
        ) : (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {recentActivity.map((ep) => {
              const evCount =
                eventCountByHost.get(ep.hostname) ??
                eventCountByHost.get(ep.endpoint_id) ??
                0;
              return (
                <div
                  key={ep.agent_id}
                  className="flex items-center justify-between rounded border border-slate-200 bg-slate-50 px-3 py-2 text-xs"
                >
                  <div className="min-w-0 pr-2">
                    <div className="truncate font-mono font-medium text-slate-900">
                      {ep.hostname || ep.agent_id}
                    </div>
                    <div className="truncate text-[11px] text-slate-500">
                      {ep.user_name || '—'} · {formatDateTime(ep.last_seen_at)}
                    </div>
                  </div>
                  <div className="shrink-0 text-right">
                    <div className="font-mono font-semibold text-slate-900 tabular-nums">
                      {evCount.toLocaleString()}
                    </div>
                    <div className="text-[10px] text-slate-500">events</div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
