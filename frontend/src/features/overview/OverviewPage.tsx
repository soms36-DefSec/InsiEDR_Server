import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { ArrowRight, HardDrive, Monitor, ShieldAlert, Zap } from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import {
  fetchAlerts,
  fetchEventsFacets,
  fetchEventsHistogram,
  fetchSystemHealth,
} from '../../services/api.client';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import { EventTimeline } from '../log-explorer/EventTimeline';

export const OverviewPage: React.FC = () => {
  const navigate = useNavigate();

  const healthQuery = useQuery({
    queryKey: ['system-health'],
    queryFn: ({ signal }) => fetchSystemHealth(signal),
    refetchInterval: 20_000,
  });

  const alertsQuery = useQuery({
    queryKey: ['overview-alerts'],
    queryFn: ({ signal }) => fetchAlerts({ limit: 8 }, signal),
    refetchInterval: 20_000,
  });

  const windowStart = React.useMemo(() => new Date(Date.now() - 24 * 3600_000).toISOString(), []);
  const windowEnd = React.useMemo(() => new Date().toISOString(), []);

  const histQuery = useQuery({
    queryKey: ['overview-histogram'],
    queryFn: ({ signal }) =>
      fetchEventsHistogram({ time_range: { start: windowStart, end: windowEnd }, interval: '1h' }, signal),
    refetchInterval: 30_000,
  });

  const facetsQuery = useQuery({
    queryKey: ['overview-facets'],
    queryFn: ({ signal }) =>
      fetchEventsFacets({ time_range: { start: windowStart, end: windowEnd } }, signal),
    refetchInterval: 30_000,
  });

  const health = healthQuery.data;
  const counts = alertsQuery.data?.counts;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-baseline gap-2.5">
          <h1 className="text-base font-semibold tracking-tight text-black">SOC Overview</h1>
          <p className="text-xs text-neutral-600">
            Fleet posture, ingestion volume, open detections, and storage health
          </p>
        </div>

        <Button
          type="button"
          variant="primary"
          size="sm"
          onClick={() => navigate('/log-explorer')}
        >
          <span>Open Log Explorer</span>
          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
        </Button>
      </div>

      {/* Consolidated Border-Divided Summary Strip */}
      <section
        aria-label="Fleet Key Metrics"
        className="grid grid-cols-1 divide-y divide-neutral-200 rounded-md border border-neutral-200 bg-white sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0"
      >
        <div className="p-4">
          <div className="flex items-center justify-between text-xs text-neutral-600">
            <span>Online Endpoints</span>
            <Monitor className="h-4 w-4 text-black" aria-hidden="true" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-black tabular-nums">
            {health ? `${health.endpoints.online} / ${health.endpoints.total}` : '—'}
          </div>
          <div className="mt-1 text-xs text-neutral-600 tabular-nums">
            {health ? `${health.endpoints.offline} offline` : 'Checking inventory…'}
          </div>
        </div>

        <div className="p-4">
          <div className="flex items-center justify-between text-xs text-neutral-600">
            <span>Ingestion Committed</span>
            <Zap className="h-4 w-4 text-black" aria-hidden="true" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-black tabular-nums">
            {health ? health.ingestion.committed_events_total.toLocaleString() : '—'}
          </div>
          <div className="mt-1 font-mono text-xs text-neutral-600 tabular-nums">
            {health ? `Watermark #${health.watermark.replicated_seq}` : 'Awaiting heartbeat…'}
          </div>
        </div>

        <div className="p-4">
          <div className="flex items-center justify-between text-xs text-neutral-600">
            <span>Open Detections</span>
            <ShieldAlert className="h-4 w-4 text-black" aria-hidden="true" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-black tabular-nums">
            {counts ? counts.open : '—'}
          </div>
          <div className="mt-1 text-xs text-neutral-600 tabular-nums">
            {counts ? `${counts.critical} critical · ${counts.high} high` : 'Loading queue…'}
          </div>
        </div>

        <div className="p-4">
          <div className="flex items-center justify-between text-xs text-neutral-600">
            <span>Disk / Storage Health</span>
            <HardDrive className="h-4 w-4 text-black" aria-hidden="true" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-black tabular-nums">
            {health ? `${health.resources.disk_used_percent.toFixed(1)}%` : '—'}
          </div>
          <div className="mt-1 font-mono text-xs text-neutral-600 tabular-nums">
            Backend: {health?.telemetry_backend ?? '—'} · Outbox {health?.ingestion.pending_outbox ?? 0}
          </div>
        </div>
      </section>

      <EventTimeline
        histogram={histQuery.data}
        isLoading={histQuery.isLoading}
        error={histQuery.error}
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card
          title="Top Telemetry Categories (24h)"
          subtitle="Select any category to filter Log Explorer"
        >
          <div className="space-y-1.5">
            {(facetsQuery.data?.event_types || []).length === 0 ? (
              <p className="text-xs text-neutral-600">
                No telemetry categories recorded in the past 24 hours.
              </p>
            ) : (
              (facetsQuery.data?.event_types || []).slice(0, 8).map((item) => (
                <button
                  key={item.value}
                  type="button"
                  onClick={() =>
                    navigate(`/log-explorer?event_type=${encodeURIComponent(item.value)}&time=24h`)
                  }
                  className={`flex w-full items-center justify-between rounded border border-neutral-200 bg-white px-3 py-2 text-xs hover:border-black hover:bg-neutral-50 cursor-pointer ${FOCUS_RING_CLASS}`}
                >
                  <span className="font-mono font-medium text-black">{item.value}</span>
                  <span className="font-mono text-neutral-700 tabular-nums">
                    {item.count.toLocaleString()} events
                  </span>
                </button>
              ))
            )}
          </div>
        </Card>

        <Card
          title="Recent Detections"
          subtitle="Pivot directly into filtered host telemetry"
        >
          <div className="space-y-1.5">
            {(alertsQuery.data?.items || []).length === 0 ? (
              <p className="text-xs text-neutral-600">No open detections recorded.</p>
            ) : (
              (alertsQuery.data?.items || []).slice(0, 6).map((alert) => (
                <div
                  key={alert.alert_id}
                  className="flex items-center justify-between gap-3 rounded border border-neutral-200 bg-white px-3 py-2 text-xs"
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex items-center gap-2">
                      <Badge variant="risk" level={alert.severity} size="sm" />
                      <span className="truncate font-mono font-medium text-black">
                        {alert.hostname} ({alert.user_name || 'system'})
                      </span>
                    </div>
                    <div className="truncate text-neutral-600">
                      {alert.summary || 'Correlated risk alert'}
                    </div>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    onClick={() =>
                      navigate(`/log-explorer?hostname=${encodeURIComponent(alert.hostname)}&time=24h`)
                    }
                  >
                    Investigate
                  </Button>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>
    </div>
  );
};
