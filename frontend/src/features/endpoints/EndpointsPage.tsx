import React, { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ExternalLink, Monitor, Search } from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { Input } from '../../components/ui/Input';
import { ContainmentActions } from './ContainmentActions';
import {
  fetchEndpointSensorHealth,
  fetchEndpoints,
  fetchEndpointTimeline,
} from '../../services/api.client';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import { formatDateTime } from '../../utils/formatters';

export const EndpointsPage: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [filterText, setFilterText] = useState('');

  const selectedId = searchParams.get('selected');

  const endpointsQuery = useQuery({
    queryKey: ['endpoints'],
    queryFn: ({ signal }) => fetchEndpoints(signal),
    refetchInterval: 20_000,
  });

  const timelineQuery = useQuery({
    queryKey: ['endpoint-timeline', selectedId],
    queryFn: ({ signal }) => fetchEndpointTimeline(selectedId!, { hours: 24, limit: 100 }, signal),
    enabled: Boolean(selectedId),
  });

  const sensorHealthQuery = useQuery({
    queryKey: ['endpoint-sensor-health', selectedId],
    queryFn: ({ signal }) => fetchEndpointSensorHealth(selectedId!, signal),
    enabled: Boolean(selectedId),
  });

  const filteredEndpoints = useMemo(() => {
    const items = endpointsQuery.data?.items || [];
    const q = filterText.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (ep) =>
        ep.hostname.toLowerCase().includes(q) ||
        ep.user_name.toLowerCase().includes(q) ||
        ep.endpoint_id.toLowerCase().includes(q),
    );
  }, [endpointsQuery.data, filterText]);

  const summary = endpointsQuery.data?.summary;
  const selectedEndpoint = (endpointsQuery.data?.items || []).find((ep) => ep.endpoint_id === selectedId);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-baseline gap-2.5">
          <h1 className="text-base font-semibold tracking-tight text-black">Endpoint Management</h1>
          <p className="text-xs text-neutral-600 tabular-nums">
            {summary
              ? `${summary.online} online · ${summary.offline} offline · ${summary.total} enrolled`
              : 'Loading endpoint inventory…'}
          </p>
        </div>

        <div className="relative w-full sm:w-72">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-500"
            aria-hidden="true"
          />
          <Input
            type="text"
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder="Search host, agent ID, or user..."
            aria-label="Filter endpoints"
            className="w-full pl-8"
          />
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="lg:col-span-6">
          <Card title="Enrolled Fleet" subtitle="Select an endpoint to view its 24h timeline" noPadding>
            <div className="max-h-[600px] divide-y divide-neutral-200 overflow-y-auto">
              {endpointsQuery.isLoading ? (
                <p className="p-4 text-xs text-neutral-600">Loading endpoints…</p>
              ) : filteredEndpoints.length === 0 ? (
                <p className="p-6 text-center text-xs text-neutral-600">
                  No endpoints match your filter.
                </p>
              ) : (
                filteredEndpoints.map((ep) => {
                  const isSelected = ep.endpoint_id === selectedId;
                  return (
                    <div
                      key={ep.endpoint_id}
                      role="button"
                      tabIndex={0}
                      onClick={() => setSearchParams({ selected: ep.endpoint_id }, { replace: true })}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSearchParams({ selected: ep.endpoint_id }, { replace: true });
                        }
                      }}
                      className={`flex cursor-pointer items-center justify-between gap-3 px-4 py-3 text-xs transition-colors ${FOCUS_RING_CLASS} ${
                        isSelected
                          ? 'bg-neutral-100 ring-1 ring-inset ring-black font-medium'
                          : 'bg-white hover:bg-neutral-50'
                      }`}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <Monitor className="h-3.5 w-3.5 shrink-0 text-black" aria-hidden="true" />
                          <span className="truncate font-mono font-semibold text-black">
                            {ep.hostname}
                          </span>
                          <Badge variant="status" level={ep.status} size="sm" />
                        </div>
                        <div className="mt-1 truncate text-neutral-600 tabular-nums">
                          User: {ep.user_name || '—'} · Seen {formatDateTime(ep.last_seen_at)}
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-2">
                        <Badge variant="risk" level={ep.risk_level} size="sm" />
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            navigate(
                              `/log-explorer?endpoint_id=${encodeURIComponent(ep.endpoint_id)}&time=24h`,
                            );
                          }}
                          className={`rounded border border-neutral-300 bg-white p-1.5 text-black hover:border-black hover:bg-neutral-100 cursor-pointer ${FOCUS_RING_CLASS}`}
                          title="Open in Log Explorer"
                          aria-label={`Open ${ep.hostname} in Log Explorer`}
                        >
                          <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </Card>
        </div>

        <div className="space-y-4 lg:col-span-6">
          <Card
            title={selectedId ? `Endpoint Timeline · ${selectedId}` : 'Endpoint Timeline'}
            subtitle={
              selectedId
                ? 'Last 24 hours from /api/v1/endpoints/{id}/timeline'
                : 'Select an endpoint on the left'
            }
            action={
              selectedId ? (
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() =>
                    navigate(`/log-explorer?endpoint_id=${encodeURIComponent(selectedId)}&time=24h`)
                  }
                >
                  <span>Open in Log Explorer</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </Button>
              ) : null
            }
          >
            {!selectedId ? (
              <p className="py-12 text-center text-xs text-neutral-600">
                Choose an endpoint to inspect its investigation timeline.
              </p>
            ) : timelineQuery.isLoading ? (
              <p className="py-12 text-center text-xs text-neutral-600">Loading endpoint timeline…</p>
            ) : timelineQuery.isError ? (
              <p role="alert" className="text-xs font-medium text-black">
                {timelineQuery.error.message}
              </p>
            ) : (timelineQuery.data?.items || []).length === 0 ? (
              <p className="py-12 text-center text-xs text-neutral-600">No events in the last 24h.</p>
            ) : (
              <div className="max-h-[420px] divide-y divide-neutral-200 overflow-y-auto">
                {(timelineQuery.data?.items || []).map((ev) => (
                  <div key={ev.event_id} className="flex items-start justify-between gap-2 py-2.5 text-xs">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-neutral-600 tabular-nums">
                          {formatDateTime(ev.event_time)}
                        </span>
                        <span className="rounded border border-neutral-300 bg-white px-1.5 py-0.5 font-mono text-[11px] font-medium text-black">
                          {ev.event_type}
                        </span>
                        <span className="text-neutral-800">{ev.event_action}</span>
                      </div>
                      <p
                        className="mt-1 truncate font-mono text-neutral-700"
                        title={ev.file_path || ev.process_name || ev.summary_preview || ''}
                      >
                        {ev.file_path || ev.process_name || ev.summary_preview || '—'}
                      </p>
                    </div>
                    <Badge variant="risk" level={ev.severity} size="sm" />
                  </div>
                ))}
              </div>
            )}
          </Card>

          {selectedId ? (
            <ContainmentActions endpointId={selectedId} hostname={selectedEndpoint?.hostname || selectedId} />
          ) : null}

          {selectedId ? (
            <Card
              title={`Sensor Health Matrix · ${selectedId}`}
              subtitle="Collector capability status, ETW drops, and coverage gaps"
            >
              {sensorHealthQuery.isLoading ? (
                <p className="py-4 text-xs text-neutral-600">Loading sensor health…</p>
              ) : sensorHealthQuery.isError ? (
                <p role="alert" className="text-xs font-medium text-black">
                  {sensorHealthQuery.error.message}
                </p>
              ) : (
                <div className="space-y-3 text-xs">
                  <div className="flex flex-wrap items-center gap-3 tabular-nums">
                    <Badge
                      variant="status"
                      level={sensorHealthQuery.data?.etw_active ? 'online' : 'offline'}
                      size="sm"
                    >
                      ETW {sensorHealthQuery.data?.etw_active ? 'Active' : 'Inactive'}
                    </Badge>
                    <span className="text-neutral-700">
                      Drops:{' '}
                      <strong className="font-mono text-black">
                        {sensorHealthQuery.data?.dropped_events ?? 0}
                      </strong>
                    </span>
                    <span className="text-neutral-700">
                      Coverage Gap:{' '}
                      <strong className="font-mono text-black">
                        {sensorHealthQuery.data?.coverage_gap
                          ? sensorHealthQuery.data?.last_gap_reason || 'yes'
                          : 'none'}
                      </strong>
                    </span>
                  </div>
                  {(sensorHealthQuery.data?.collectors || []).length === 0 ? (
                    <p className="text-neutral-600">No collector heartbeats stored yet.</p>
                  ) : (
                    <div className="max-h-[240px] divide-y divide-neutral-200 overflow-y-auto rounded border border-neutral-200">
                      {(sensorHealthQuery.data?.collectors || []).map((c) => (
                        <div key={c.collector} className="flex items-center justify-between gap-2 px-3 py-1.5">
                          <div className="min-w-0 flex-1">
                            <span className="font-mono font-medium text-black">{c.collector}</span>
                            {c.error_message ? (
                              <p className="truncate text-[11px] text-neutral-600">{c.error_message}</p>
                            ) : null}
                          </div>
                          <Badge variant="status" level={c.status} size="sm" />
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </Card>
          ) : null}
        </div>
      </div>
    </div>
  );
};
