import React, { useState } from 'react';
import { Check, Copy, ExternalLink, Filter } from 'lucide-react';
import { Drawer } from '../../components/ui/Drawer';
import { Button } from '../../components/ui/Button';
import { formatDateTime } from '../../utils/formatters';
import { severityBadgeClass, severityLabel, type SecurityEvent } from './event.types';
import { useEventDetail } from './useEventQuery';

export interface EventDetailsDrawerProps {
  selectedEventId: string | null;
  previewEvent?: SecurityEvent | null;
  onClose: () => void;
  onSelectRelatedEvent: (eventId: string) => void;
  onPivotFilter: (pivot: {
    hostname?: string;
    user_name?: string;
    process_name?: string;
  }) => void;
  onOpenEndpointTimeline?: (endpointId: string) => void;
}

export const EventDetailsDrawer: React.FC<EventDetailsDrawerProps> = ({
  selectedEventId,
  previewEvent,
  onClose,
  onSelectRelatedEvent,
  onPivotFilter,
  onOpenEndpointTimeline,
}) => {
  const detailQuery = useEventDetail(selectedEventId);
  const [copied, setCopied] = useState(false);

  const active = detailQuery.data ?? previewEvent ?? null;
  const severity = active?.severity ?? 10;

  const rawJsonText = detailQuery.data
    ? JSON.stringify(detailQuery.data.payload, null, 2)
    : '';

  const handleCopyJson = async () => {
    if (!rawJsonText) return;
    try {
      await navigator.clipboard.writeText(rawJsonText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard unavailable in restricted contexts
    }
  };

  return (
    <Drawer
      isOpen={Boolean(selectedEventId)}
      onClose={onClose}
      width="2xl"
      title={
        <div className="flex flex-wrap items-center gap-2">
          <span>Event Evidence Drawer</span>
          {active && (
            <span
              className={`inline-flex rounded border px-2 py-0.5 text-xs font-semibold ${severityBadgeClass(severity)}`}
            >
              {severityLabel(severity)} ({severity})
            </span>
          )}
        </div>
      }
      subtitle={
        active ? (
          <span className="font-mono">
            {active.event_id} · {active.event_type} · {active.event_action}
          </span>
        ) : (
          'Loading telemetry evidence…'
        )
      }
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            {active?.hostname && (
              <Button
                type="button"
                size="sm"
                variant="secondary"
                icon={<Filter className="h-3.5 w-3.5" />}
                onClick={() => onPivotFilter({ hostname: active.hostname })}
              >
                Filter Host
              </Button>
            )}
            {active?.user_name && (
              <Button
                type="button"
                size="sm"
                variant="secondary"
                icon={<Filter className="h-3.5 w-3.5" />}
                onClick={() => onPivotFilter({ user_name: active.user_name })}
              >
                Filter User
              </Button>
            )}
            {active?.process_name && (
              <Button
                type="button"
                size="sm"
                variant="secondary"
                icon={<Filter className="h-3.5 w-3.5" />}
                onClick={() => onPivotFilter({ process_name: active.process_name })}
              >
                Filter Process
              </Button>
            )}
            {active?.endpoint_id && onOpenEndpointTimeline && (
              <Button
                type="button"
                size="sm"
                variant="secondary"
                icon={<ExternalLink className="h-3.5 w-3.5" />}
                onClick={() => onOpenEndpointTimeline(active.endpoint_id)}
              >
                Endpoint Timeline
              </Button>
            )}
          </div>
          <Button type="button" size="sm" variant="primary" onClick={onClose}>
            Close
          </Button>
        </div>
      }
    >
      {detailQuery.isError && (
        <div role="alert" className="rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-800">
          Could not fetch full payload details: {detailQuery.error.message}
        </div>
      )}

      {active && (
        <>
          {/* Core Summary Grid */}
          <section className="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
            <h4 className="mb-3 text-xs font-semibold uppercase tracking-wide text-slate-500">
              Normalized Telemetry Context
            </h4>
            <dl className="grid grid-cols-1 gap-x-4 gap-y-2.5 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-slate-500">Event Time</dt>
                <dd className="font-mono font-medium text-slate-900">{formatDateTime(active.event_time)}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Ingestion Time & Seq</dt>
                <dd className="font-mono text-slate-800">
                  {formatDateTime(active.ingest_time)} · #{active.ingest_seq}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Endpoint / Hostname</dt>
                <dd className="font-mono font-medium text-slate-900">
                  {active.hostname || '—'} ({active.endpoint_id || '—'})
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">User Identity</dt>
                <dd className="font-medium text-slate-900">{active.user_name || '—'}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Process Name / GUID</dt>
                <dd className="font-mono text-slate-900">
                  {active.process_name || '—'}
                  {active.process_guid ? ` (${active.process_guid})` : ''}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Target File / Resource</dt>
                <dd className="break-all font-mono text-slate-900">{active.file_path || '—'}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Destination IP</dt>
                <dd className="font-mono text-slate-900">{active.dest_ip || '—'}</dd>
              </div>
              <div>
                <dt className="text-slate-500">File Hash / USB ID</dt>
                <dd className="break-all font-mono text-slate-900">
                  {active.file_hash || active.usb_device_id || '—'}
                </dd>
              </div>
            </dl>
          </section>

          {/* Related Events */}
          {detailQuery.data && detailQuery.data.related_events.length > 0 && (
            <section className="rounded-lg border border-slate-200 bg-white p-4">
              <h4 className="mb-2.5 text-xs font-semibold uppercase tracking-wide text-slate-500">
                Related Host Activity (±5m)
              </h4>
              <div className="divide-y divide-slate-100">
                {detailQuery.data.related_events.map((rel) => (
                  <button
                    key={rel.event_id}
                    type="button"
                    onClick={() => onSelectRelatedEvent(rel.event_id)}
                    className="flex w-full items-center justify-between gap-2 py-2 text-left text-xs hover:bg-slate-50 cursor-pointer"
                  >
                    <div className="min-w-0 flex-1">
                      <span className="mr-2 font-mono text-slate-500">{formatDateTime(rel.event_time)}</span>
                      <span className="font-medium text-slate-800">{rel.event_type}</span>
                      <span className="ml-2 text-slate-500">{rel.summary_preview}</span>
                    </div>
                    <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${severityBadgeClass(rel.severity)}`}>
                      {severityLabel(rel.severity)}
                    </span>
                  </button>
                ))}
              </div>
            </section>
          )}

          {/* Raw Payload (Rendered strictly as untrusted text) */}
          <section className="rounded-lg border border-slate-200 bg-slate-950 text-slate-100">
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2 text-xs">
              <span className="font-semibold text-slate-200">Raw Event Payload (Untrusted Text)</span>
              <button
                type="button"
                onClick={() => void handleCopyJson()}
                disabled={!rawJsonText}
                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-800 disabled:opacity-40 cursor-pointer"
              >
                {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                {copied ? 'Copied' : 'Copy JSON'}
              </button>
            </div>
            <div className="max-h-96 overflow-auto p-4">
              {detailQuery.isLoading ? (
                <p className="font-mono text-xs text-slate-400">Loading raw payload…</p>
              ) : (
                <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-slate-100">
                  <code>{rawJsonText || '{}'}</code>
                </pre>
              )}
            </div>
          </section>
        </>
      )}
    </Drawer>
  );
};
