import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { ArrowRight, HardDrive, Monitor, ShieldAlert, Zap } from 'lucide-react';
import { Card } from '../../components/ui/Card';
import { fetchAlerts, fetchEventsFacets, fetchEventsHistogram, fetchSystemHealth } from '../../services/api.client';
import { EventTimeline } from '../log-explorer/EventTimeline';

export const OverviewPage: React.FC = () => {
  const navigate = useNavigate();

  const healthQuery = useQuery({
    queryKey: ['system-health'],
    queryFn: ({ signal }) => fetchSystemHealth(signal),
    staleTime: 15_000,
  });

  const alertsQuery = useQuery({
    queryKey: ['alerts', 'overview'],
    queryFn: ({ signal }) => fetchAlerts({ limit: 8 }, signal),
    staleTime: 15_000,
  });

  const windowStart = React.useMemo(() => new Date(Date.now() - 24 * 3600_000).toISOString(), []);
  const windowEnd = React.useMemo(() => new Date().toISOString(), []);

  const histQuery = useQuery({
    queryKey: ['events', 'histogram', 'overview-24h'],
    queryFn: ({ signal }) =>
      fetchEventsHistogram({ time_range: { start: windowStart, end: windowEnd } }, signal),
    staleTime: 30_000,
  });

  const facetsQuery = useQuery({
    queryKey: ['events', 'facets', 'overview-24h'],
    queryFn: ({ signal }) =>
      fetchEventsFacets({ time_range: { start: windowStart, end: windowEnd } }, signal),
    staleTime: 30_000,
  });

  const health = healthQuery.data;
  const counts = alertsQuery.data?.counts;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">SOC Overview</h1>
          <p className="text-xs text-slate-500">
            Fleet posture, ingestion pipeline latency, active detections, and telemetry pivots
          </p>
        </div>
        <button
          type="button"
          onClick={() => navigate('/log-explorer')}
          className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-700 transition-colors cursor-pointer"
        >
          Open Log Explorer
          <ArrowRight className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Online Endpoints</span>
            <Monitor className="h-4 w-4 text-blue-600" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-slate-900">
            {health ? `${health.endpoints.online} / ${health.endpoints.total}` : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {health ? `${health.endpoints.offline} offline` : 'Checking inventory…'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Committed Ingestion</span>
            <Zap className="h-4 w-4 text-emerald-600" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-slate-900">
            {health ? health.ingestion.committed_events_total.toLocaleString() : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Seq #{health ? health.watermark.ingest_seq.toLocaleString() : '0'} ·{' '}
            {health ? `${health.ingestion.oldest_queued_seconds.toFixed(1)}s lag` : '—'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Open Detections</span>
            <ShieldAlert className="h-4 w-4 text-amber-600" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-slate-900">
            {counts ? counts.open : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {counts ? `${counts.critical} critical · ${counts.high} high` : 'Loading queue…'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Disk / Storage Health</span>
            <HardDrive className="h-4 w-4 text-slate-600" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-slate-900">
            {health ? `${health.resources.disk_used_percent.toFixed(1)}%` : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Backend: {health?.telemetry_backend ?? '—'} · Outbox {health?.ingestion.pending_outbox ?? 0}
          </div>
        </div>
      </div>

      <EventTimeline
        histogram={histQuery.data}
        isLoading={histQuery.isLoading}
        error={histQuery.error}
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card title="Top Telemetry Categories (24h)" subtitle="Click any category to pivot into Log Explorer">
          <div className="space-y-2">
            {(facetsQuery.data?.event_types || []).length === 0 ? (
              <p className="text-xs text-slate-500">No telemetry categories recorded in the past 24 hours.</p>
            ) : (
              (facetsQuery.data?.event_types || []).slice(0, 8).map((item) => (
                <button
                  key={item.value}
                  type="button"
                  onClick={() => navigate(`/log-explorer?event_type=${encodeURIComponent(item.value)}&time=24h`)}
                  className="flex w-full items-center justify-between rounded border border-slate-100 bg-slate-50/70 px-3 py-2 text-xs hover:border-blue-200 hover:bg-blue-50/50 cursor-pointer"
                >
                  <span className="font-mono font-medium text-slate-800">{item.value}</span>
                  <span className="font-mono text-slate-600">{item.count.toLocaleString()} events</span>
                </button>
              ))
            )}
          </div>
        </Card>

        <Card title="Recent Detections" subtitle="Jump straight into filtered host telemetry">
          <div className="space-y-2">
            {(alertsQuery.data?.items || []).length === 0 ? (
              <p className="text-xs text-slate-500">No open detections recorded.</p>
            ) : (
              (alertsQuery.data?.items || []).slice(0, 6).map((alert) => (
                <div
                  key={alert.alert_id}
                  className="flex items-center justify-between gap-3 rounded border border-slate-100 bg-slate-50/70 px-3 py-2 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <div className="font-medium text-slate-900 truncate">
                      {alert.severity} · {alert.hostname} ({alert.user_name || 'system'})
                    </div>
                    <div className="text-slate-500 truncate">{alert.summary || 'Correlated risk alert'}</div>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      navigate(`/log-explorer?hostname=${encodeURIComponent(alert.hostname)}&time=24h`)
                    }
                    className="shrink-0 rounded border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-blue-700 hover:bg-blue-50 cursor-pointer"
                  >
                    Investigate
                  </button>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>
    </div>
  );
};
