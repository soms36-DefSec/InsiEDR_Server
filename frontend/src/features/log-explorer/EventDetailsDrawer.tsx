import React, { useMemo, useState } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Check, ChevronDown, ChevronRight, Copy, ExternalLink, Filter, Search, X } from 'lucide-react';
import { Drawer } from '../../components/ui/Drawer';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { fetchEventDetail, isRateLimitError } from '../../services/api.client';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import type { EventSearchFilters, SecurityEvent } from './event.types';
import { extractParameterBreakdown, extractStructuredParameterGroups } from './eventFeatures';

export interface EventDetailsDrawerProps {
  selectedEventId: string | null;
  previewEvent: SecurityEvent | null;
  onClose: () => void;
  onSelectRelatedEvent: (eventId: string) => void;
  onPivotFilter: (patch: Partial<EventSearchFilters>) => void;
}

export const EventDetailsDrawer: React.FC<EventDetailsDrawerProps> = ({
  selectedEventId,
  previewEvent,
  onClose,
  onSelectRelatedEvent,
  onPivotFilter,
}) => {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [paramSearch, setParamSearch] = useState('');
  const [rawOpen, setRawOpen] = useState(false);

  const detailQuery = useQuery({
    queryKey: ['event-detail', selectedEventId],
    queryFn: ({ signal }) => fetchEventDetail(selectedEventId as string, signal),
    enabled: Boolean(selectedEventId),
    staleTime: 60_000,
    placeholderData: keepPreviousData,
  });

  const detail = detailQuery.data;
  const ev = detail || previewEvent;

  const groups = useMemo(() => {
    if (!ev) return [];
    return extractStructuredParameterGroups(ev);
  }, [ev]);

  const filteredGroups = useMemo(() => {
    const q = paramSearch.trim().toLowerCase();
    if (!q) return groups;
    return groups
      .map((g) => ({
        ...g,
        entries: g.entries.filter(
          (entry) =>
            entry.key.toLowerCase().includes(q) ||
            entry.value.toLowerCase().includes(q) ||
            g.domain.toLowerCase().includes(q),
        ),
      }))
      .filter((g) => g.entries.length > 0);
  }, [groups, paramSearch]);

  const totalMatchingParams = useMemo(
    () => filteredGroups.reduce((acc, g) => acc + g.entries.length, 0),
    [filteredGroups],
  );

  const copyText = (key: string, value: string) => {
    if (!value) return;
    void navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const visibleError =
    detailQuery.isError && !isRateLimitError(detailQuery.error) && !ev
      ? detailQuery.error
      : null;

  return (
    <Drawer
      isOpen={Boolean(selectedEventId)}
      onClose={onClose}
      title={
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-slate-900">Event Parameter Inspection</span>
          {ev && <Badge variant="risk" level={ev.severity} size="sm" />}
        </div>
      }
      subtitle={ev ? `${ev.user_name || 'system'} · ${ev.event_id}` : selectedEventId || undefined}
      width="2xl"
      footer={
        <>
          {ev?.user_name && (
            <Button
              type="button"
              size="sm"
              variant="secondary"
              icon={<Filter className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => onPivotFilter({ user_name: ev.user_name })}
            >
              Filter User
            </Button>
          )}
          {ev?.event_type && (
            <Button
              type="button"
              size="sm"
              variant="secondary"
              icon={<Filter className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => onPivotFilter({ event_types: [ev.event_type] })}
            >
              Filter Category
            </Button>
          )}
          {ev?.hostname && (
            <Button
              type="button"
              size="sm"
              variant="secondary"
              icon={<Filter className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => onPivotFilter({ hostname: ev.hostname })}
            >
              Filter Host
            </Button>
          )}
          <Button type="button" size="sm" variant="primary" onClick={onClose}>
            Close
          </Button>
        </>
      }
    >
      {!ev && detailQuery.isLoading ? (
        <div className="py-12 text-center text-xs text-slate-500">
          Loading normalized parameter evidence…
        </div>
      ) : visibleError ? (
        <div role="alert" className="rounded border border-rose-300 bg-rose-50 p-3 text-xs text-rose-900">
          {visibleError.message}
        </div>
      ) : ev ? (
        <div className="space-y-4">
          {/* Searchable Key-Value Card Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 bg-slate-50/70 p-2.5">
            <div className="relative min-w-[220px] flex-1">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                aria-hidden="true"
              />
              <Input
                type="text"
                value={paramSearch}
                onChange={(e) => setParamSearch(e.target.value)}
                placeholder="Search parameter keys or values..."
                aria-label="Filter event parameters"
                className="w-full pl-8 pr-7"
              />
              {paramSearch && (
                <button
                  type="button"
                  onClick={() => setParamSearch('')}
                  aria-label="Clear parameter filter"
                  className={`absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:bg-violet-50 hover:text-violet-900 cursor-pointer ${FOCUS_RING_CLASS}`}
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              )}
            </div>
            <span className="font-mono text-[11px] text-slate-600 tabular-nums">
              {totalMatchingParams} parameter{totalMatchingParams === 1 ? '' : 's'}
            </span>
          </div>

          {/* Structured Key-Value Cards Grouped by Feature Domain */}
          {filteredGroups.length === 0 ? (
            <div className="rounded border border-slate-200 bg-white p-4 text-center text-xs text-slate-500">
              No event parameters match &ldquo;{paramSearch}&rdquo;.
            </div>
          ) : (
            <div className="space-y-3">
              {filteredGroups.map((group) => (
                <section
                  key={group.id}
                  className="overflow-hidden rounded-md border border-slate-200 bg-white shadow-xs"
                >
                  <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50/80 px-3.5 py-2">
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-violet-950 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-white">
                        {group.domain}
                      </span>
                      <h4 className="text-xs font-semibold text-slate-900">{group.title}</h4>
                    </div>
                    <span className="font-mono text-[10px] text-slate-500 tabular-nums">
                      {group.entries.length} keys
                    </span>
                  </div>

                  <div className="grid grid-cols-1 divide-y divide-slate-100 sm:grid-cols-2 sm:divide-x sm:divide-y-0">
                    {group.entries.map((entry) => {
                      const copyId = `${group.id}:${entry.key}`;
                      return (
                        <div
                          key={copyId}
                          className="flex flex-col justify-between border-b border-slate-100 p-3 text-xs last:border-b-0"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-[10px] font-semibold uppercase tracking-wide text-violet-900">
                              {entry.key}
                            </span>
                            <button
                              type="button"
                              onClick={() => copyText(copyId, entry.value)}
                              aria-label={`Copy ${entry.key}`}
                              className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-slate-500 hover:bg-violet-50 hover:text-violet-900 cursor-pointer ${FOCUS_RING_CLASS}`}
                            >
                              {copiedKey === copyId ? (
                                <Check className="h-3 w-3 text-violet-700" aria-hidden="true" />
                              ) : (
                                <Copy className="h-3 w-3" aria-hidden="true" />
                              )}
                              <span>{copiedKey === copyId ? 'Copied' : 'Copy'}</span>
                            </button>
                          </div>
                          <div className="mt-1 break-all font-mono text-xs text-slate-900 tabular-nums">
                            {entry.value}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </section>
              ))}
            </div>
          )}

          {/* Related Correlated Events */}
          <div>
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
              Correlated Events ({detail?.related_events?.length ?? 0})
            </h4>
            {detail?.related_events && detail.related_events.length > 0 ? (
              <div className="divide-y divide-slate-200 rounded-md border border-slate-200 bg-white">
                {detail.related_events.map((rel) => {
                  const relBreakdown = extractParameterBreakdown(rel);
                  return (
                    <button
                      key={rel.event_id}
                      type="button"
                      onClick={() => onSelectRelatedEvent(rel.event_id)}
                      className={`flex w-full items-center justify-between px-3 py-2 text-left text-xs hover:bg-violet-50/70 cursor-pointer ${FOCUS_RING_CLASS}`}
                    >
                      <div className="min-w-0 flex-1 pr-2">
                        <div className="truncate font-mono font-medium text-slate-900">
                          {rel.user_name || 'system'} · {rel.event_type} · {rel.event_action}
                        </div>
                        <div className="truncate font-mono text-[11px] text-slate-500">
                          {relBreakdown.summaryText}
                        </div>
                      </div>
                      <ExternalLink className="h-3.5 w-3.5 shrink-0 text-violet-700" aria-hidden="true" />
                    </button>
                  );
                })}
              </div>
            ) : (
              <p className="rounded border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-500">
                No linked events share this correlation or process GUID window.
              </p>
            )}
          </div>

          {/* Optional Collapsible Raw Payload Inspection */}
          <div className="rounded-md border border-slate-200 bg-white">
            <button
              type="button"
              onClick={() => setRawOpen((o) => !o)}
              aria-expanded={rawOpen}
              className={`flex w-full items-center justify-between px-3.5 py-2.5 text-left text-xs font-semibold text-slate-700 hover:bg-slate-50 cursor-pointer ${FOCUS_RING_CLASS}`}
            >
              <span className="inline-flex items-center gap-1.5">
                {rawOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                <span>Raw Telemetry JSON (Optional)</span>
              </span>
              <span className="font-mono text-[10px] font-normal text-slate-500">
                {rawOpen ? 'Hide' : 'Expand'}
              </span>
            </button>
            {rawOpen && (
              <div className="border-t border-slate-200 p-3">
                <div className="mb-2 flex justify-end">
                  {detail && (
                    <button
                      type="button"
                      onClick={() => copyText('json', JSON.stringify(detail.payload, null, 2))}
                      className={`inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:border-violet-400 hover:bg-violet-50 cursor-pointer ${FOCUS_RING_CLASS}`}
                    >
                      {copiedKey === 'json' ? (
                        <Check className="h-3 w-3 text-violet-700" aria-hidden="true" />
                      ) : (
                        <Copy className="h-3 w-3" aria-hidden="true" />
                      )}
                      <span>{copiedKey === 'json' ? 'Copied' : 'Copy JSON'}</span>
                    </button>
                  )}
                </div>
                <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] leading-relaxed text-slate-800">
                  {detail
                    ? JSON.stringify({ payload: detail.payload, features: detail.features, risk: detail.risk }, null, 2)
                    : 'Fetching raw JSON payload…'}
                </pre>
              </div>
            )}
          </div>
        </div>
      ) : null}
    </Drawer>
  );
};
