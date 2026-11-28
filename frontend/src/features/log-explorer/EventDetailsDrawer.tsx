import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Check, Copy, ExternalLink, Filter } from 'lucide-react';
import { Drawer } from '../../components/ui/Drawer';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { fetchEventDetail } from '../../services/api.client';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import type { EventSearchFilters, SecurityEvent } from './event.types';
import { formatDateTime } from '../../utils/formatters';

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

  const detailQuery = useQuery({
    queryKey: ['event-detail', selectedEventId],
    queryFn: ({ signal }) => fetchEventDetail(selectedEventId as string, signal),
    enabled: Boolean(selectedEventId),
    staleTime: 60_000,
  });

  const detail = detailQuery.data;
  const ev = detail || previewEvent;

  const copyText = (key: string, value: string) => {
    if (!value) return;
    void navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  return (
    <Drawer
      isOpen={Boolean(selectedEventId)}
      onClose={onClose}
      title={
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-black">Event Evidence Drawer</span>
          {ev && <Badge variant="risk" level={ev.severity} size="sm" />}
        </div>
      }
      subtitle={ev ? `${ev.hostname || ev.endpoint_id} · ${ev.event_id}` : selectedEventId || undefined}
      width="2xl"
      footer={
        <>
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
          {ev?.process_name && (
            <Button
              type="button"
              size="sm"
              variant="secondary"
              icon={<Filter className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => onPivotFilter({ process_name: ev.process_name })}
            >
              Filter Process
            </Button>
          )}
          <Button type="button" size="sm" variant="primary" onClick={onClose}>
            Close
          </Button>
        </>
      }
    >
      {!ev && detailQuery.isLoading ? (
        <div className="py-12 text-center text-xs text-neutral-600">
          Loading normalized telemetry evidence…
        </div>
      ) : detailQuery.isError && !ev ? (
        <div role="alert" className="rounded border border-black bg-white p-3 text-xs text-black">
          {detailQuery.error.message}
        </div>
      ) : ev ? (
        <div className="space-y-5">
          {/* Structured Metadata Grid (Full Untruncated Values) */}
          <div className="grid grid-cols-1 gap-3 rounded border border-neutral-200 bg-white p-4 sm:grid-cols-2 text-xs">
            {[
              { key: 'event_time', label: 'Event Timestamp', value: formatDateTime(ev.event_time) },
              { key: 'ingest_time', label: 'Ingestion Timestamp', value: formatDateTime(ev.ingest_time) },
              { key: 'hostname', label: 'Endpoint Hostname', value: ev.hostname || ev.endpoint_id },
              { key: 'user_name', label: 'Username', value: ev.user_name || '—' },
              { key: 'event_type', label: 'Category / Action', value: `${ev.event_type} · ${ev.event_action}` },
              { key: 'process_name', label: 'Process Name', value: ev.process_name || '—' },
              { key: 'file_path', label: 'Target File / Resource', value: ev.file_path || ev.summary_preview || '—', fullSpan: true },
              { key: 'dest_ip', label: 'Destination IP', value: ev.dest_ip || '—' },
              { key: 'file_hash', label: 'File Hash', value: detail?.file_hash || ev.file_hash || '—', fullSpan: true },
              { key: 'process_guid', label: 'Process GUID', value: detail?.process_guid || ev.process_guid || '—' },
              { key: 'correlation_id', label: 'Correlation ID', value: detail?.correlation_id || ev.correlation_id || '—' },
            ].map((field) => (
              <div
                key={field.key}
                className={field.fullSpan ? 'sm:col-span-2 border-t border-neutral-100 pt-2.5' : ''}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-semibold uppercase tracking-wide text-neutral-600">
                    {field.label}
                  </span>
                  {field.value !== '—' && (
                    <button
                      type="button"
                      onClick={() => copyText(field.key, field.value)}
                      aria-label={`Copy ${field.label}`}
                      className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-neutral-600 hover:bg-neutral-100 hover:text-black cursor-pointer ${FOCUS_RING_CLASS}`}
                    >
                      {copiedKey === field.key ? (
                        <Check className="h-3 w-3" aria-hidden="true" />
                      ) : (
                        <Copy className="h-3 w-3" aria-hidden="true" />
                      )}
                      <span>{copiedKey === field.key ? 'Copied' : 'Copy'}</span>
                    </button>
                  )}
                </div>
                <div className="mt-0.5 break-all font-mono text-xs text-black tabular-nums">
                  {field.value}
                </div>
              </div>
            ))}
          </div>

          {/* Related Correlated Events */}
          <div>
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-neutral-600">
              Correlated Events ({detail?.related_events?.length ?? 0})
            </h4>
            {detail?.related_events && detail.related_events.length > 0 ? (
              <div className="divide-y divide-neutral-200 rounded border border-neutral-200 bg-white">
                {detail.related_events.map((rel) => (
                  <button
                    key={rel.event_id}
                    type="button"
                    onClick={() => onSelectRelatedEvent(rel.event_id)}
                    className={`flex w-full items-center justify-between px-3 py-2 text-left text-xs hover:bg-neutral-100 cursor-pointer ${FOCUS_RING_CLASS}`}
                  >
                    <div className="min-w-0 flex-1 pr-2">
                      <div className="truncate font-mono font-medium text-black">
                        {rel.event_type} · {rel.event_action}
                      </div>
                      <div className="truncate text-[11px] text-neutral-600">
                        {rel.file_path || rel.process_name || rel.summary_preview || rel.event_id}
                      </div>
                    </div>
                    <ExternalLink className="h-3.5 w-3.5 shrink-0 text-neutral-600" aria-hidden="true" />
                  </button>
                ))}
              </div>
            ) : (
              <p className="rounded border border-neutral-200 bg-neutral-50 px-3 py-2 text-xs text-neutral-600">
                No linked events share this correlation or process GUID window.
              </p>
            )}
          </div>

          {/* Raw Normalized JSON Payload rendered safely as text node on white surface */}
          <div>
            <div className="mb-2 flex items-center justify-between">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-neutral-600">
                Raw Event Payload (Untrusted Text)
              </h4>
              {detail && (
                <button
                  type="button"
                  onClick={() => copyText('json', JSON.stringify(detail.payload, null, 2))}
                  className={`inline-flex items-center gap-1 rounded border border-neutral-300 bg-white px-2 py-0.5 text-[11px] font-medium text-black hover:bg-neutral-100 cursor-pointer ${FOCUS_RING_CLASS}`}
                >
                  {copiedKey === 'json' ? (
                    <Check className="h-3 w-3" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3 w-3" aria-hidden="true" />
                  )}
                  <span>{copiedKey === 'json' ? 'Copied' : 'Copy JSON'}</span>
                </button>
              )}
            </div>
            <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded border border-neutral-200 bg-neutral-50 p-3 font-mono text-[11px] leading-relaxed text-black">
              {detail
                ? JSON.stringify({ payload: detail.payload, features: detail.features, risk: detail.risk }, null, 2)
                : 'Fetching raw JSON payload…'}
            </pre>
          </div>
        </div>
      ) : null}
    </Drawer>
  );
};
