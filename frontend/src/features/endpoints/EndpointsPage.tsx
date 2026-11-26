import React, { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ExternalLink, Monitor, Search } from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { Card } from '../../components/ui/Card';
import { fetchEndpointSensorHealth, fetchEndpoints, fetchEndpointTimeline } from '../../services/api.client';
import { formatDateTime } from '../../utils/formatters';
import { severityBadgeClass, severityLabel } from '../log-explorer/event.types';

export const EndpointsPage: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [filterText, setFilterText] = useState('');

  const selectedId = searchParams.get('selected');

  const endpointsQuery = useQuery({
    queryKey: ['endpoints'],
    queryFn: ({ signal }) => fetchEndpoints(signal),
    staleTime: 15_000,
  });

  const timelineQuery = useQuery({
    queryKey: ['endpoint-timeline', selectedId],
    enabled: Boolean(selectedId),
    queryFn: ({ signal }) => fetchEndpointTimeline(selectedId!, { hours: 24, limit: 100 }, signal),
    staleTime: 15_000,
  });

  const sensorHealthQuery = useQuery({
    queryKey: ['endpoint-sensor-health', selectedId],
    enabled: Boolean(selectedId),
    queryFn: ({ signal }) => fetchEndpointSensorHealth(selectedId!, signal),
    staleTime: 15_000,
  });

  const filteredEndpoints = useMemo(() => {
    const items = endpointsQuery.data?.items || [];
    const q = filterText.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (ep) =>
        ep.hostname.toLowerCase().includes(q) ||
        ep.endpoint_id.toLowerCase().includes(q) ||
        ep.user_name.toLowerCase().includes(q),
    );
  }, [endpointsQuery.data?.items, filterText]);

  const summary = endpointsQuery.data?.summary;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">Endpoints</h1>
          <p className="text-xs text-slate-500">
            Enrolled Windows hosts, liveness presence, active risk posture, and per-host timeline
          </p>
        </div>

        <div className="flex items-center gap-3 text-xs text-slate-600">
          <span>
            Online: <strong className="font-mono text-emerald-700">{summary?.online ?? 0}</strong>
          </span>
          <span>
            Offline: <strong className="font-mono text-slate-700">{summary?.offline ?? 0}</strong>
          </span>
          <span>
            Total: <strong className="font-mono text-slate-900">{summary?.total ?? 0}</strong>
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="lg:col-span-6">
          <Card
            title="Enrolled Fleet"
            action={
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
                <input
                  type="search"
                  value={filterText}
                  onChange={(e) => setFilterText(e.target.value)}
                  placeholder="Filter host or user..."
                  className="rounded border border-slate-300 py-1 pl-8 pr-2.5 text-xs text-slate-900"
                />
              </div>
            }
            noPadding
          >
            <div className="max-h-[580px] divide-y divide-slate-100 overflow-y-auto">
              {endpointsQuery.isLoading ? (
                <p className="p-4 text-xs text-slate-500">Loading endpoints…</p>
              ) : filteredEndpoints.length === 0 ? (
                <p className="p-4 text-xs text-slate-500">No endpoints match this filter.</p>
              ) : (
                filteredEndpoints.map((ep) => {
                  const isSelected = ep.endpoint_id === selectedId;
                  return (
                    <div
                      key={ep.endpoint_id}
                      onClick={() => setSearchParams({ selected: ep.endpoint_id }, { replace: true })}
                      className={`flex cursor-pointer items-center justify-between gap-3 px-4 py-3 text-xs transition-colors ${
                        isSelected ? 'bg-blue-50/90' : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <Monitor className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                          <span className="font-mono font-semibold text-slate-900 truncate">
                            {ep.hostname}
                          </span>
                          <Badge variant="status" level={ep.status} size="sm">
                            {ep.status}
                          </Badge>
                        </div>
                        <div className="mt-1 text-slate-500 truncate">
                          User: {ep.user_name || '—'} · Seen {formatDateTime(ep.last_seen_at)}
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-2">
                        <Badge variant="risk" level={ep.risk_level} size="sm">
                          {ep.risk_level}
                        </Badge>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            navigate(
                              `/log-explorer?endpoint_id=${encodeURIComponent(ep.endpoint_id)}&time=24h`,
                            );
                          }}
                          className="rounded border border-slate-200 bg-white p-1.5 text-blue-700 hover:bg-blue-50 cursor-pointer"
                          title="Open in Log Explorer"
                        >
                          <ExternalLink className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </Card>
        </div>

        <div className="lg:col-span-6">
          <Card
            title={selectedId ? `Endpoint Timeline · ${selectedId}` : 'Endpoint Timeline'}
            subtitle={selectedId ? 'Last 24 hours from /api/v1/endpoints/{id}/timeline' : 'Select an endpoint on the left'}
            action={
              selectedId ? (
                <button
                  type="button"
                  onClick={() =>
                    navigate(`/log-explorer?endpoint_id=${encodeURIComponent(selectedId)}&time=24h`)
                  }
                  className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-blue-700 hover:bg-blue-50 cursor-pointer"
                >
                  Open in Log Explorer
                  <ExternalLink className="h-3 w-3" />
                </button>
              ) : null
            }
          >
            {!selectedId ? (
              <p className="py-12 text-center text-xs text-slate-500">
                Choose an endpoint to inspect its investigation timeline.
              </p>
            ) : timelineQuery.isLoading ? (
              <p className="py-12 text-center text-xs text-slate-500">Loading endpoint timeline…</p>
            ) : timelineQuery.isError ? (
              <p role="alert" className="text-xs text-red-700">
                {timelineQuery.error.message}
              </p>
            ) : (timelineQuery.data?.items || []).length === 0 ? (
              <p className="py-12 text-center text-xs text-slate-500">No events in the last 24h.</p>
            ) : (
              <div className="max-h-[520px] divide-y divide-slate-100 overflow-y-auto">
                {(timelineQuery.data?.items || []).map((ev) => (
                  <div key={ev.event_id} className="flex items-start justify-between gap-2 py-2.5 text-xs">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-slate-500">{formatDateTime(ev.event_time)}</span>
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] font-medium text-slate-800">
                          {ev.event_type}
                        </span>
                        <span className="text-slate-700">{ev.event_action}</span>
                      </div>
                      <p className="mt-1 font-mono text-slate-600 truncate">
                        {ev.file_path || ev.process_name || ev.summary_preview || '—'}
                      </p>
                    </div>
                    <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${severityBadgeClass(ev.severity)}`}>
                      {severityLabel(ev.severity)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </Card>

          {selectedId ? (
            <div className="mt-4">
              <Card
                title={`Sensor Health Matrix · ${selectedId}`}
                subtitle="Collector capability status, ETW drops, and coverage gaps"
              >
                {sensorHealthQuery.isLoading ? (
                  <p className="py-4 text-xs text-slate-500">Loading sensor health…</p>
                ) : sensorHealthQuery.isError ? (
                  <p role="alert" className="text-xs text-red-700">
                    {sensorHealthQuery.error.message}
                  </p>
                ) : (
                  <div className="space-y-3 text-xs">
                    <div className="flex flex-wrap items-center gap-3">
                      <Badge variant="status" level={sensorHealthQuery.data?.etw_active ? 'online' : 'offline'} size="sm">
                        ETW {sensorHealthQuery.data?.etw_active ? 'Active' : 'Inactive'}
                      </Badge>
                      <span className="text-slate-600">
                        Drops: <strong className="font-mono text-slate-900">{sensorHealthQuery.data?.dropped_events ?? 0}</strong>
                      </span>
                      <span className="text-slate-600">
                        Coverage Gap:{' '}
                        <strong className="font-mono text-slate-900">
                          {sensorHealthQuery.data?.coverage_gap ? sensorHealthQuery.data?.last_gap_reason || 'yes' : 'none'}
                        </strong>
                      </span>
                    </div>
                    {(sensorHealthQuery.data?.collectors || []).length === 0 ? (
                      <p className="text-slate-500">No collector heartbeats stored yet.</p>
                    ) : (
                      <div className="max-h-[240px] divide-y divide-slate-100 overflow-y-auto rounded border border-slate-100">
                        {(sensorHealthQuery.data?.collectors || []).map((c) => (
                          <div key={c.collector} className="flex items-center justify-between gap-2 px-3 py-1.5">
                            <div className="min-w-0 flex-1">
                              <span className="font-mono font-medium text-slate-900">{c.collector}</span>
                              {c.error_message ? (
                                <p className="truncate text-[11px] text-slate-500">{c.error_message}</p>
                              ) : null}
                            </div>
                            <span
                              className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                                c.status === 'healthy'
                                  ? 'bg-emerald-50 text-emerald-700'
                                  : c.status === 'partial'
                                    ? 'bg-amber-50 text-amber-700'
                                    : c.status === 'unavailable'
                                      ? 'bg-slate-100 text-slate-600'
                                      : 'bg-red-50 text-red-700'
                              }`}
                            >
                              {c.status}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </Card>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
};
