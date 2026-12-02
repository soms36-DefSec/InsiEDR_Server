import React, { useState } from 'react';
import { AlertTriangle, Check, Download, Loader2, X } from 'lucide-react';
import { Button } from '../../components/ui/Button';
import type { ExportFormat } from '../../services/api.client';
import type { ExportStatusResponse } from '../../types/soc';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import type { EventQueryState } from './event.types';
import { buildEventSearchBody } from './filterParams';
import { formatBytes } from './exportFormat';
import { useCancelExportMutation, useExportsList, useStartExportMutation } from './useEventQuery';

const FORMATS: Array<{ value: ExportFormat; label: string; hint: string }> = [
  { value: 'csv', label: 'CSV', hint: 'Spreadsheets, pandas' },
  { value: 'ndjson', label: 'NDJSON', hint: 'One JSON object per line' },
  { value: 'xlsx', label: 'XLSX', hint: 'Excel workbook' },
];

// Streaming endpoints for the ML team; the server requires exports:read.
const ML_DATASETS = [
  { label: 'Training data (CSV)', href: '/api/v1/export/training-dataset.csv?days=30' },
  { label: 'Training data (JSONL)', href: '/api/v1/export/training-dataset.json?days=30' },
  { label: 'Features (CSV)', href: '/api/v1/export/features.csv' },
];

const ROW_LIMITS = [10_000, 100_000, 1_000_000];

function isActive(job: ExportStatusResponse): boolean {
  return job.status === 'pending' || job.status === 'running';
}

function statusText(job: ExportStatusResponse): string {
  const rows = job.row_count.toLocaleString();
  switch (job.status) {
    case 'pending':
      return 'Queued';
    case 'running':
      return `Exporting… ${rows} rows`;
    case 'completed':
      return `${rows} rows${job.file_size_bytes ? ` · ${formatBytes(job.file_size_bytes)}` : ''}`;
    case 'failed':
      return 'Failed';
    case 'cancelled':
      return 'Cancelled';
    case 'expired':
      return 'Expired';
    default:
      return job.status;
  }
}

export interface ExportMenuProps {
  canCreate?: boolean;
  queryState: EventQueryState;
}

/**
 * Log Explorer export (audit Phase X): exports the current filters and time window as an async job, shows its
 * progress, errors and notices, and lists recent exports with download links. The server streams rows in
 * bounded chunks, so large exports never time out in the browser.
 */
export const ExportMenu: React.FC<ExportMenuProps> = ({ queryState, canCreate = true }) => {
  const [open, setOpen] = useState(false);
  const [format, setFormat] = useState<ExportFormat>('csv');
  const [maxRows, setMaxRows] = useState<number>(100_000);
  const [includePayload, setIncludePayload] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);

  const startMutation = useStartExportMutation();
  const cancelMutation = useCancelExportMutation();
  const exportsQuery = useExportsList(true);
  const jobs = exportsQuery.data?.items ?? [];
  const xlsxCap = exportsQuery.data?.xlsx_max_rows ?? 200_000;
  const serverMax = exportsQuery.data?.max_rows ?? 2_000_000;
  const effectiveMax = Math.min(format === 'xlsx' ? Math.min(maxRows, xlsxCap) : maxRows, serverMax);
  const latest = jobs[0];

  const handleStart = async () => {
    setStartError(null);
    try {
      await startMutation.mutateAsync({
        format,
        search: buildEventSearchBody(queryState, { limit: 250 }),
        max_rows: effectiveMax,
        include_payload: includePayload,
      });
    } catch (err) {
      setStartError(err instanceof Error ? err.message : 'Could not start the export');
    }
  };

  return (
    <div className="relative flex items-center gap-1.5">
      <Button
        type="button"
        size="sm"
        variant="secondary"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        data-testid="export-menu-button"
        icon={<Download className="h-3.5 w-3.5 text-violet-700" aria-hidden="true" />}
      >
        Export
      </Button>

      {latest && (
        <span
          role="status"
          data-testid="export-status-chip"
          className="inline-flex h-8 items-center gap-1.5 rounded border border-slate-300 bg-white px-2 text-xs text-slate-900"
        >
          {latest.status === 'completed' && latest.download_url ? (
            <a
              href={latest.download_url}
              download
              className={`inline-flex items-center gap-1 font-medium text-violet-900 underline cursor-pointer ${FOCUS_RING_CLASS}`}
            >
              <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
              Download {latest.format.toUpperCase()}
            </a>
          ) : latest.status === 'failed' ? (
            <span className="inline-flex items-center gap-1 font-semibold text-rose-800">
              <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
              Export failed
            </span>
          ) : isActive(latest) ? (
            <span className="inline-flex items-center gap-1 text-violet-800">
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              {statusText(latest)}
            </span>
          ) : (
            <span className="text-slate-600">{statusText(latest)}</span>
          )}
        </span>
      )}

      {open && (
        <div
          className="absolute right-0 top-full z-30 mt-2 w-96 max-w-[calc(100vw-2rem)] rounded-md border border-slate-300 bg-white p-3 shadow-lg"
          data-testid="export-menu"
        >
          <div className="mb-2 flex items-center justify-between border-b border-slate-200 pb-2">
            <span className="text-xs font-semibold text-slate-900">Export events</span>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className={`rounded px-1.5 py-0.5 text-xs text-slate-500 hover:bg-violet-50 hover:text-violet-900 cursor-pointer ${FOCUS_RING_CLASS}`}
            >
              Close
            </button>
          </div>

          {canCreate && <><p className="mb-2 text-[11px] text-slate-600">
            Uses the current filters, search and time window. Exports run in the background; you can keep working.
          </p>

          <fieldset className="mb-2">
            <legend className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-slate-500">Format</legend>
            <div className="inline-flex rounded border border-slate-300 bg-slate-50 p-0.5">
              {FORMATS.map((f) => (
                <button
                  key={f.value}
                  type="button"
                  title={f.hint}
                  aria-pressed={format === f.value}
                  data-testid={`export-format-${f.value}`}
                  onClick={() => setFormat(f.value)}
                  className={`rounded px-2.5 py-1 text-xs font-medium cursor-pointer ${FOCUS_RING_CLASS} ${
                    format === f.value ? 'bg-violet-800 text-white' : 'text-slate-700 hover:bg-violet-50 hover:text-violet-950'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </fieldset>

          <div className="mb-2 flex flex-wrap items-center gap-3">
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-700">
              Max rows
              <select
                value={maxRows}
                onChange={(e) => setMaxRows(Number(e.target.value))}
                data-testid="export-max-rows"
                className={`rounded border border-slate-300 bg-white px-1.5 py-0.5 text-xs text-slate-900 ${FOCUS_RING_CLASS}`}
              >
                {ROW_LIMITS.map((n) => (
                  <option key={n} value={n}>
                    {n.toLocaleString()}
                  </option>
                ))}
              </select>
            </label>
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={includePayload}
                onChange={(e) => setIncludePayload(e.target.checked)}
                data-testid="export-include-payload"
                className="accent-violet-700"
              />
              Include raw payloads
            </label>
          </div>

          {format === 'xlsx' && maxRows > xlsxCap && (
            <p className="mb-2 text-[11px] text-amber-800" data-testid="export-xlsx-cap">
              XLSX stops at {xlsxCap.toLocaleString()} rows. Choose CSV or NDJSON for larger exports.
            </p>
          )}

          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] text-slate-500">Files are kept {exportsQuery.data?.ttl_hours ?? 24} h.</span>
            <Button
              type="button"
              size="sm"
              variant="primary"
              onClick={() => void handleStart()}
              isLoading={startMutation.isPending}
              data-testid="export-start"
            >
              Start export
            </Button>
          </div>

          {startError && (
            <p role="alert" className="mt-2 text-xs font-semibold text-rose-800" data-testid="export-start-error">
              {startError}
            </p>
          )}

          </>}
          <div className="mt-3 border-t border-slate-200 pt-2" data-testid="export-ml-datasets">
            <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">ML datasets · last 30 days</span>
            <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1">
              {ML_DATASETS.map((dataset) => (
                <a
                  key={dataset.href}
                  href={dataset.href}
                  download
                  className={`text-xs font-medium text-violet-900 underline ${FOCUS_RING_CLASS}`}
                >
                  {dataset.label}
                </a>
              ))}
            </div>
          </div>
          <div className="mt-3 border-t border-slate-200 pt-2">
            <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Recent exports</span>
            {jobs.length === 0 ? (
              <p className="py-2 text-xs text-slate-500">No exports yet.</p>
            ) : (
              <ul className="mt-1 max-h-56 space-y-1.5 overflow-y-auto" data-testid="export-recent-list">
                {jobs.map((job) => (
                  <li key={job.export_id} className="rounded border border-slate-200 px-2.5 py-1.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-slate-900">
                        {job.format.toUpperCase()}
                        <span className="ml-1.5 font-normal text-slate-500">
                          {job.created_at ? new Date(job.created_at).toLocaleString() : ''}
                        </span>
                      </span>
                      <span className="flex items-center gap-1.5">
                        <span className="text-slate-600">{statusText(job)}</span>
                        {job.status === 'completed' && job.download_url && (
                          <a
                            href={job.download_url}
                            download
                            aria-label={`Download ${job.format} export`}
                            className={`inline-flex items-center gap-1 font-medium text-violet-900 underline cursor-pointer ${FOCUS_RING_CLASS}`}
                          >
                            <Download className="h-3.5 w-3.5" aria-hidden="true" />
                          </a>
                        )}
                        {canCreate && (isActive(job) || job.status === 'completed') && (
                          <button
                            type="button"
                            onClick={() => cancelMutation.mutate(job.export_id)}
                            aria-label={isActive(job) ? 'Cancel export' : 'Delete export file'}
                            className={`rounded p-0.5 text-slate-500 hover:bg-rose-50 hover:text-rose-800 cursor-pointer ${FOCUS_RING_CLASS}`}
                          >
                            <X className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        )}
                      </span>
                    </div>
                    {job.error_message && job.status === 'failed' && (
                      <p role="alert" className="mt-1 text-[11px] text-rose-800">
                        {job.error_message}
                      </p>
                    )}
                    {job.notice && <p className="mt-1 text-[11px] text-slate-600">{job.notice}</p>}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

