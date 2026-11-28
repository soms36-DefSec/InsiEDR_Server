import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { fetchSystemHealth } from '../../services/api.client';

export const StorageHealthPage: React.FC = () => {
  const healthQuery = useQuery({
    queryKey: ['system-health'],
    queryFn: ({ signal }) => fetchSystemHealth(signal),
    refetchInterval: 20_000,
  });

  const data = healthQuery.data;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-baseline gap-2.5">
          <h1 className="text-base font-semibold tracking-tight text-black">Storage & Pipeline Health</h1>
          <p className="text-xs text-neutral-600">
            Outbox lag, replication watermarks, HDD query scheduler budgets, and coverage gaps
          </p>
        </div>

        <Button
          type="button"
          size="sm"
          variant="secondary"
          isLoading={healthQuery.isFetching}
          icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
          onClick={() => void healthQuery.refetch()}
        >
          Refresh Diagnostics
        </Button>
      </div>

      {healthQuery.isError && (
        <div role="alert" className="flex items-center gap-2 rounded-md border border-black bg-white p-4 text-xs text-black">
          <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>Could not load storage health diagnostics: {healthQuery.error.message}</span>
        </div>
      )}

      {data && (
        <>
          <section
            aria-label="Storage Diagnostics Summary"
            className="grid grid-cols-1 divide-y divide-neutral-200 rounded-md border border-neutral-200 bg-white md:grid-cols-3 md:divide-x md:divide-y-0"
          >
            <div className="p-4">
              <h2 className="mb-3 text-xs font-semibold uppercase tracking-wide text-neutral-700">
                Databases & Broker
              </h2>
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">Telemetry Read Backend</dt>
                  <dd className="font-mono font-semibold text-black">{data.telemetry_backend}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">PostgreSQL</dt>
                  <dd>
                    <Badge variant="status" level={String(data.databases.postgres.status || 'unknown')} size="sm" />
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">ClickHouse</dt>
                  <dd>
                    <Badge variant="status" level={String(data.databases.clickhouse.status || 'unknown')} size="sm" />
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">Redis L2 Cache</dt>
                  <dd>
                    <Badge variant="status" level={String(data.databases.redis.status || 'unknown')} size="sm" />
                  </dd>
                </div>
              </dl>
            </div>

            <div className="p-4">
              <h2 className="mb-3 text-xs font-semibold uppercase tracking-wide text-neutral-700">
                Ingestion & Watermarks
              </h2>
              <dl className="space-y-2 text-xs tabular-nums">
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">Committed Events</dt>
                  <dd className="font-mono font-semibold text-black">
                    {data.ingestion.committed_events_total.toLocaleString()}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">Committed / Replicated Seq</dt>
                  <dd className="font-mono text-black">
                    #{data.watermark.committed_seq} / #{data.watermark.replicated_seq}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">Pending Outbox & Age</dt>
                  <dd className="font-mono text-black">
                    {data.ingestion.pending_outbox} ({data.ingestion.oldest_queued_seconds.toFixed(1)}s)
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">DLQ Spool Files</dt>
                  <dd className="font-mono text-black">{data.ingestion.dlq.files}</dd>
                </div>
              </dl>
            </div>

            <div className="p-4">
              <h2 className="mb-3 text-xs font-semibold uppercase tracking-wide text-neutral-700">
                Host Hardware & Endpoints
              </h2>
              <dl className="space-y-2 text-xs tabular-nums">
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">Disk Used</dt>
                  <dd className="font-mono font-semibold text-black">
                    {data.resources.disk_used_percent.toFixed(1)}%
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">RAM Used</dt>
                  <dd className="font-mono text-black">
                    {data.resources.ram_used_percent != null
                      ? `${data.resources.ram_used_percent.toFixed(1)}%`
                      : 'N/A'}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">Endpoints Online / Offline</dt>
                  <dd className="font-mono text-black">
                    {data.endpoints.online} / {data.endpoints.offline}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-neutral-600">Active Scheduler Queries</dt>
                  <dd className="font-mono text-black">
                    {data.query_scheduler.global_active} / {data.query_scheduler.global_budget}
                  </dd>
                </div>
              </dl>
            </div>
          </section>

          <Card
            title="HDD-Aware Query Scheduler Budgets"
            subtitle="Concurrent slot allocation protecting single-HDD seek throughput"
          >
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {Object.entries(data.query_scheduler.limits_by_class).map(([cls, limit]) => {
                const active = data.query_scheduler.active_by_class[cls] ?? 0;
                return (
                  <div
                    key={cls}
                    className="flex items-center justify-between rounded border border-neutral-200 bg-white px-3 py-2 text-xs"
                  >
                    <span className="truncate font-mono text-neutral-800">{cls}</span>
                    <span className="font-mono font-semibold text-black tabular-nums">
                      {active} / {limit}
                    </span>
                  </div>
                );
              })}
            </div>
          </Card>

          {data.alerts.length > 0 && (
            <Card title="Active Storage & Coverage Alerts">
              <div className="flex flex-wrap gap-2">
                {data.alerts.map((al) => (
                  <span
                    key={al}
                    className="inline-flex items-center gap-1.5 rounded border border-black bg-neutral-100 px-2.5 py-1 font-mono text-xs font-semibold text-black"
                  >
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    {al}
                  </span>
                ))}
              </div>
            </Card>
          )}
        </>
      )}
    </div>
  );
};
