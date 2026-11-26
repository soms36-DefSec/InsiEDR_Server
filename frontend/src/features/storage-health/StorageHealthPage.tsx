import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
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
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">Storage & Pipeline Health</h1>
          <p className="text-xs text-slate-500">
            Outbox lag, PostgreSQL & ClickHouse replication watermarks, HDD query scheduler budgets, and coverage gaps
          </p>
        </div>

        <Button
          type="button"
          size="sm"
          variant="secondary"
          isLoading={healthQuery.isFetching}
          icon={<RefreshCw className="h-3.5 w-3.5" />}
          onClick={() => void healthQuery.refetch()}
        >
          Refresh Diagnostics
        </Button>
      </div>

      {healthQuery.isError && (
        <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-4 text-xs text-red-800">
          Could not load storage health diagnostics: {healthQuery.error.message}
        </div>
      )}

      {data && (
        <>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <Card title="Databases & Broker">
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between">
                  <dt className="text-slate-500">Telemetry Read Backend</dt>
                  <dd className="font-mono font-semibold text-slate-900">{data.telemetry_backend}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">PostgreSQL</dt>
                  <dd className="font-mono text-slate-800">{String(data.databases.postgres.status || 'unknown')}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">ClickHouse</dt>
                  <dd className="font-mono text-slate-800">{String(data.databases.clickhouse.status || 'unknown')}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">Redis L2 Cache</dt>
                  <dd className="font-mono text-slate-800">{String(data.databases.redis.status || 'unknown')}</dd>
                </div>
              </dl>
            </Card>

            <Card title="Ingestion & Watermarks">
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between">
                  <dt className="text-slate-500">Committed Events</dt>
                  <dd className="font-mono font-semibold text-slate-900">
                    {data.ingestion.committed_events_total.toLocaleString()}
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">Committed / Replicated Seq</dt>
                  <dd className="font-mono text-slate-800">
                    #{data.watermark.committed_seq} / #{data.watermark.replicated_seq}
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">Pending Outbox & Oldest Age</dt>
                  <dd className="font-mono text-slate-800">
                    {data.ingestion.pending_outbox} ({data.ingestion.oldest_queued_seconds.toFixed(1)}s)
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">DLQ Spool Files</dt>
                  <dd className="font-mono text-slate-800">{data.ingestion.dlq.files}</dd>
                </div>
              </dl>
            </Card>

            <Card title="Host Hardware & Endpoints">
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between">
                  <dt className="text-slate-500">Disk Used</dt>
                  <dd className="font-mono font-semibold text-slate-900">
                    {data.resources.disk_used_percent.toFixed(1)}%
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">RAM Used</dt>
                  <dd className="font-mono text-slate-800">
                    {data.resources.ram_used_percent != null
                      ? `${data.resources.ram_used_percent.toFixed(1)}%`
                      : 'N/A'}
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">Endpoints Online / Offline</dt>
                  <dd className="font-mono text-slate-800">
                    {data.endpoints.online} / {data.endpoints.offline}
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">Active Scheduler Queries</dt>
                  <dd className="font-mono text-slate-800">
                    {data.query_scheduler.global_active} / {data.query_scheduler.global_budget}
                  </dd>
                </div>
              </dl>
            </Card>
          </div>

          <Card title="HDD-Aware Query Scheduler Budgets" subtitle="Concurrent slot allocation protecting single-HDD seek throughput">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {Object.entries(data.query_scheduler.limits_by_class).map(([cls, limit]) => {
                const active = data.query_scheduler.active_by_class[cls] ?? 0;
                return (
                  <div
                    key={cls}
                    className="flex items-center justify-between rounded border border-slate-200 bg-slate-50 px-3 py-2 text-xs"
                  >
                    <span className="font-mono text-slate-700">{cls}</span>
                    <span className="font-mono font-semibold text-slate-900">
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
                    className="rounded border border-amber-300 bg-amber-50 px-2.5 py-1 font-mono text-xs font-semibold text-amber-900"
                  >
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
