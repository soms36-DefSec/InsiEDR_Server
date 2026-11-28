import React, { useEffect, useState } from 'react';
import {
  ArrowDownWideNarrow,
  ArrowUpNarrowWide,
  BarChart3,
  Bookmark,
  Check,
  Clock,
  Download,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { fetchExportStatus } from '../../services/api.client';
import { useSessionStore } from '../../stores/session.store';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import type { EventQueryState, SavedView, TimePreset } from './event.types';
import { useDeleteViewMutation, useSavedViews, useSaveViewMutation, useStartExportMutation } from './useEventQuery';
import { buildEventSearchBody } from './filterParams';
import { analyticsDelaySeconds, backendLabel, type RouteSource } from './routeMeta';

export interface LogToolbarProps {
  queryState: EventQueryState;
  columnsPayload: unknown[];
  onChangeTimePreset: (preset: TimePreset, start?: string | null, end?: string | null) => void;
  onToggleSort: () => void;
  onApplySavedView: (view: SavedView) => void;
  onRefreshNow: () => void;
  isFetching: boolean;
  /** Latest live query time (search or tail) and ingest lag, from the first page's meta. */
  queryTimeMs?: number;
  dataLagMs?: number;
  showTimeline?: boolean;
  onToggleTimeline?: () => void;
  /** Which backend answered rows, chart and facets (L2), for the PG/CH badges and the analytics delay badge. */
  routeSources?: RouteSource[];
}

function formatMs(ms: number): string {
  if (ms < 1_000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1_000).toFixed(1)} s`;
  return `${Math.round(ms / 60_000)} min`;
}

const TIME_PRESETS: Array<{ value: TimePreset; label: string }> = [
  { value: '15m', label: '15m' },
  { value: '1h', label: '1h' },
  { value: '24h', label: '24h' },
  { value: '7d', label: '7d' },
  { value: 'custom', label: 'Custom' },
];

export const LogToolbar: React.FC<LogToolbarProps> = ({
  queryState,
  columnsPayload,
  onChangeTimePreset,
  onToggleSort,
  onApplySavedView,
  onRefreshNow,
  isFetching,
  queryTimeMs,
  dataLagMs,
  showTimeline = true,
  onToggleTimeline,
  routeSources = [],
}) => {
  const delayedSeconds = analyticsDelaySeconds(routeSources);
  const backendBadges = routeSources
    .map((src) => ({ label: src.label, short: backendLabel(src.meta?.backend) }))
    .filter((b): b is { label: string; short: string } => b.short !== null);
  const hasPermission = useSessionStore((s) => s.hasPermission);
  const canSaveViews = hasPermission('saved_views:write');
  const canExport = hasPermission('exports:create');

  const [viewsOpen, setViewsOpen] = useState(false);
  const [newViewName, setNewViewName] = useState('');
  const [isSharedView, setIsSharedView] = useState(false);

  const [customStart, setCustomStart] = useState(queryState.startTime || '');
  const [customEnd, setCustomEnd] = useState(queryState.endTime || '');

  const [exportJob, setExportJob] = useState<{
    id: string;
    status: string;
    downloadUrl?: string | null;
    error?: string | null;
  } | null>(null);

  const savedViewsQuery = useSavedViews(viewsOpen || hasPermission('saved_views:read'));
  const saveViewMutation = useSaveViewMutation();
  const deleteViewMutation = useDeleteViewMutation();
  const exportMutation = useStartExportMutation();

  useEffect(() => {
    if (!exportJob || exportJob.status === 'completed' || exportJob.status === 'failed') {
      return;
    }
    const timer = setInterval(async () => {
      try {
        const status = await fetchExportStatus(exportJob.id);
        setExportJob({
          id: status.export_id,
          status: status.status,
          downloadUrl: status.download_url,
          error: status.error_message,
        });
      } catch {
        // Keep polling on transient read failure
      }
    }, 1500);
    return () => clearInterval(timer);
  }, [exportJob]);

  const handleSaveView = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newViewName.trim();
    if (!trimmed) return;
    await saveViewMutation.mutateAsync({
      view_name: trimmed,
      filters: {
        filters: queryState.filters,
        search: queryState.search,
        searchScope: queryState.searchScope,
      },
      columns: columnsPayload,
      sort_config: { sort: queryState.sort },
      time_config: {
        timePreset: queryState.timePreset,
        startTime: queryState.startTime,
        endTime: queryState.endTime,
      },
      is_shared: isSharedView,
    });
    setNewViewName('');
    setIsSharedView(false);
  };

  const handleExport = async (format: 'csv' | 'ndjson') => {
    const res = await exportMutation.mutateAsync({
      format,
      search: buildEventSearchBody(queryState, { limit: 250 }),
      max_rows: 25_000,
    });
    setExportJob({ id: res.export_id, status: res.status });
  };

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 bg-white px-4 py-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wide text-neutral-600">
          <Clock className="h-3.5 w-3.5" aria-hidden="true" />
          Window
        </span>
        <div className="inline-flex rounded border border-neutral-300 bg-white p-0.5">
          {TIME_PRESETS.map((preset) => {
            const active = queryState.timePreset === preset.value;
            return (
              <button
                key={preset.value}
                type="button"
                onClick={() => onChangeTimePreset(preset.value)}
                data-testid={`time-preset-${preset.value}`}
                aria-pressed={active}
                className={`rounded px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
                  active
                    ? 'bg-black text-white'
                    : 'text-neutral-700 hover:bg-neutral-100 hover:text-black'
                }`}
              >
                {preset.label}
              </button>
            );
          })}
        </div>

        {queryState.timePreset === 'custom' && (
          <div className="flex flex-wrap items-center gap-1.5">
            <Input
              type="datetime-local"
              value={customStart ? customStart.slice(0, 16) : ''}
              onChange={(e) => setCustomStart(e.target.value ? new Date(e.target.value).toISOString() : '')}
              aria-label="Custom start time"
            />
            <span className="text-xs text-neutral-500">to</span>
            <Input
              type="datetime-local"
              value={customEnd ? customEnd.slice(0, 16) : ''}
              onChange={(e) => setCustomEnd(e.target.value ? new Date(e.target.value).toISOString() : '')}
              aria-label="Custom end time"
            />
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() => onChangeTimePreset('custom', customStart || null, customEnd || null)}
            >
              Apply
            </Button>
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        {onToggleTimeline && (
          <Button
            type="button"
            size="sm"
            variant="secondary"
            onClick={onToggleTimeline}
            aria-pressed={showTimeline}
            icon={<BarChart3 className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            {showTimeline ? 'Hide histogram' : 'Histogram'}
          </Button>
        )}

        <Button
          type="button"
          size="sm"
          variant="secondary"
          onClick={onToggleSort}
          icon={
            queryState.sort === 'event_time_desc' ? (
              <ArrowDownWideNarrow className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <ArrowUpNarrowWide className="h-3.5 w-3.5" aria-hidden="true" />
            )
          }
        >
          {queryState.sort === 'event_time_desc' ? 'Newest first' : 'Oldest first'}
        </Button>

        <Button
          type="button"
          size="sm"
          variant="secondary"
          onClick={onRefreshNow}
          isLoading={isFetching}
          icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
        >
          Refresh
        </Button>

        {queryTimeMs !== undefined && (
          <span
            className="whitespace-nowrap font-mono text-[11px] text-neutral-600"
            title="Last live query time and ingest lag of the newest row"
            data-testid="toolbar-live-stats"
          >
            {formatMs(queryTimeMs)} query
            {dataLagMs !== undefined ? ` · ${formatMs(dataLagMs)} lag` : ''}
          </span>
        )}

        {backendBadges.length > 0 && (
          <span
            className="inline-flex items-center gap-1 whitespace-nowrap font-mono text-[11px] text-neutral-600"
            data-testid="toolbar-backends"
            title="Which database answered: PG = PostgreSQL (live, authoritative), CH = ClickHouse (analytics replica), CH+PG = both"
          >
            {backendBadges.map((b) => (
              <span key={b.label} className="rounded border border-neutral-300 px-1 py-px">
                {b.label} {b.short}
              </span>
            ))}
          </span>
        )}

        {delayedSeconds !== null && (
          <span
            role="status"
            className="whitespace-nowrap rounded border border-black bg-neutral-100 px-1.5 py-px text-[11px] font-semibold text-black"
            data-testid="toolbar-analytics-delayed"
            title="ClickHouse replication is behind PostgreSQL; the newest events may be missing from ClickHouse-served results"
          >
            analytics delayed {formatMs(delayedSeconds * 1000)}
          </span>
        )}

        <div className="relative">
          <Button
            type="button"
            size="sm"
            variant="secondary"
            onClick={() => setViewsOpen((v) => !v)}
            aria-expanded={viewsOpen}
            icon={<Bookmark className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            Saved views ({savedViewsQuery.data?.items.length ?? 0})
          </Button>

          {viewsOpen && (
            <div className="absolute right-0 z-30 mt-2 w-80 max-w-[calc(100vw-2rem)] rounded-md border border-neutral-300 bg-white p-3">
              <div className="mb-2 flex items-center justify-between border-b border-neutral-200 pb-2">
                <span className="text-xs font-semibold text-black">Analyst Saved Views</span>
                <button
                  type="button"
                  onClick={() => setViewsOpen(false)}
                  className={`rounded px-1.5 py-0.5 text-xs text-neutral-600 hover:bg-neutral-100 hover:text-black cursor-pointer ${FOCUS_RING_CLASS}`}
                >
                  Close
                </button>
              </div>

              <div className="max-h-48 space-y-1.5 overflow-y-auto">
                {(savedViewsQuery.data?.items || []).length === 0 ? (
                  <p className="py-2 text-xs text-neutral-600">No saved views yet.</p>
                ) : (
                  (savedViewsQuery.data?.items || []).map((view) => (
                    <div
                      key={view.view_id}
                      className="flex items-center justify-between rounded border border-neutral-200 bg-white px-2.5 py-1.5"
                    >
                      <button
                        type="button"
                        onClick={() => {
                          onApplySavedView(view);
                          setViewsOpen(false);
                        }}
                        className={`flex-1 truncate text-left text-xs font-medium text-black hover:underline cursor-pointer ${FOCUS_RING_CLASS}`}
                      >
                        {view.view_name}
                        {view.is_shared && (
                          <span className="ml-1.5 rounded border border-neutral-300 bg-neutral-100 px-1.5 py-0.5 text-[10px] text-black">
                            Shared
                          </span>
                        )}
                      </button>
                      {canSaveViews && (
                        <button
                          type="button"
                          onClick={() => deleteViewMutation.mutate(view.view_id)}
                          aria-label={`Delete view ${view.view_name}`}
                          className={`ml-2 rounded p-1 text-neutral-600 hover:bg-neutral-100 hover:text-black cursor-pointer ${FOCUS_RING_CLASS}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>

              {canSaveViews && (
                <form onSubmit={handleSaveView} className="mt-3 space-y-2 border-t border-neutral-200 pt-2.5">
                  <Input
                    type="text"
                    placeholder="Save current filter & column view..."
                    value={newViewName}
                    onChange={(e) => setNewViewName(e.target.value)}
                    maxLength={80}
                    className="w-full"
                  />
                  <div className="flex items-center justify-between">
                    <label className="inline-flex items-center gap-1.5 text-xs text-neutral-700 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={isSharedView}
                        onChange={(e) => setIsSharedView(e.target.checked)}
                        className="accent-black"
                      />
                      Share with tenant SOC
                    </label>
                    <Button
                      type="submit"
                      size="sm"
                      variant="primary"
                      isLoading={saveViewMutation.isPending}
                      disabled={!newViewName.trim()}
                    >
                      Save
                    </Button>
                  </div>
                </form>
              )}
            </div>
          )}
        </div>

        {canExport && (
          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() => void handleExport('csv')}
              isLoading={exportMutation.isPending}
              icon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Export CSV
            </Button>
            {exportJob && (
              <span className="inline-flex h-8 items-center gap-1.5 rounded border border-neutral-300 bg-white px-2 text-xs text-black">
                {exportJob.status === 'completed' && exportJob.downloadUrl ? (
                  <a
                    href={exportJob.downloadUrl}
                    download
                    className={`inline-flex items-center gap-1 font-medium text-black underline cursor-pointer ${FOCUS_RING_CLASS}`}
                  >
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    Download
                  </a>
                ) : exportJob.status === 'failed' ? (
                  <span className="font-semibold text-black">Export failed</span>
                ) : (
                  <span className="text-neutral-700">Exporting…</span>
                )}
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
