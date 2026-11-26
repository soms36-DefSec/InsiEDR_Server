import React, { useEffect, useState } from 'react';
import {
  ArrowDownWideNarrow,
  ArrowUpNarrowWide,
  Bookmark,
  Check,
  Clock,
  Download,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import { Button } from '../../components/ui/Button';
import { fetchExportStatus } from '../../services/api.client';
import { useSessionStore } from '../../stores/session.store';
import type { EventQueryState, SavedView, TimePreset } from './event.types';
import { useDeleteViewMutation, useSavedViews, useSaveViewMutation, useStartExportMutation } from './useEventQuery';
import { buildEventSearchBody } from './filterParams';

export interface LogToolbarProps {
  queryState: EventQueryState;
  columnsPayload: unknown[];
  onChangeTimePreset: (preset: TimePreset, start?: string | null, end?: string | null) => void;
  onToggleSort: () => void;
  onApplySavedView: (view: SavedView) => void;
  onRefreshNow: () => void;
  isFetching: boolean;
}

const TIME_PRESETS: Array<{ value: TimePreset; label: string }> = [
  { value: '15m', label: '15 minutes' },
  { value: '1h', label: '1 hour' },
  { value: '24h', label: '24 hours' },
  { value: '7d', label: '7 days' },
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
}) => {
  const hasPermission = useSessionStore((s) => s.hasPermission);
  const canSaveViews = hasPermission('saved_views:write');
  const canExport = hasPermission('exports:create');

  const [viewsOpen, setViewsOpen] = useState(false);
  const [newViewName, setNewViewName] = useState('');
  const [isSharedView, setIsSharedView] = useState(false);

  const [customStart, setCustomStart] = useState(queryState.startTime || '');
  const [customEnd, setCustomEnd] = useState(queryState.endTime || '');

  const [exportJob, setExportJob] = useState<{ id: string; status: string; downloadUrl?: string | null; error?: string | null } | null>(null);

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
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white px-4 py-2.5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1 text-xs font-semibold uppercase tracking-wide text-slate-500">
          <Clock className="h-3.5 w-3.5" />
          Window
        </span>
        <div className="inline-flex rounded-md border border-slate-200 bg-slate-50 p-0.5">
          {TIME_PRESETS.map((preset) => {
            const active = queryState.timePreset === preset.value;
            return (
              <button
                key={preset.value}
                type="button"
                onClick={() => onChangeTimePreset(preset.value)}
                data-testid={`time-preset-${preset.value}`}
                className={`rounded px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                  active
                    ? 'bg-white text-blue-700 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {preset.label}
              </button>
            );
          })}
        </div>

        {queryState.timePreset === 'custom' && (
          <div className="flex flex-wrap items-center gap-1.5">
            <input
              type="datetime-local"
              value={customStart ? customStart.slice(0, 16) : ''}
              onChange={(e) => setCustomStart(e.target.value ? new Date(e.target.value).toISOString() : '')}
              aria-label="Custom start time"
              className="rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800"
            />
            <span className="text-xs text-slate-400">to</span>
            <input
              type="datetime-local"
              value={customEnd ? customEnd.slice(0, 16) : ''}
              onChange={(e) => setCustomEnd(e.target.value ? new Date(e.target.value).toISOString() : '')}
              aria-label="Custom end time"
              className="rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800"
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

      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          size="sm"
          variant="secondary"
          onClick={onToggleSort}
          icon={
            queryState.sort === 'event_time_desc' ? (
              <ArrowDownWideNarrow className="h-3.5 w-3.5" />
            ) : (
              <ArrowUpNarrowWide className="h-3.5 w-3.5" />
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
          icon={<RefreshCw className="h-3.5 w-3.5" />}
        >
          Refresh
        </Button>

        <div className="relative">
          <Button
            type="button"
            size="sm"
            variant="secondary"
            onClick={() => setViewsOpen((v) => !v)}
            icon={<Bookmark className="h-3.5 w-3.5" />}
          >
            Saved views ({savedViewsQuery.data?.items.length ?? 0})
          </Button>

          {viewsOpen && (
            <div className="absolute right-0 z-30 mt-2 w-80 rounded-lg border border-slate-200 bg-white p-3 shadow-lg">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-900">Analyst Saved Views</span>
                <button
                  type="button"
                  onClick={() => setViewsOpen(false)}
                  className="text-xs text-slate-500 hover:text-slate-800 cursor-pointer"
                >
                  Close
                </button>
              </div>

              <div className="max-h-48 space-y-1.5 overflow-y-auto">
                {(savedViewsQuery.data?.items || []).length === 0 ? (
                  <p className="py-2 text-xs text-slate-500">No saved views yet.</p>
                ) : (
                  (savedViewsQuery.data?.items || []).map((view) => (
                    <div
                      key={view.view_id}
                      className="flex items-center justify-between rounded border border-slate-100 bg-slate-50/70 px-2.5 py-1.5"
                    >
                      <button
                        type="button"
                        onClick={() => {
                          onApplySavedView(view);
                          setViewsOpen(false);
                        }}
                        className="flex-1 text-left text-xs font-medium text-slate-800 hover:text-blue-700 cursor-pointer"
                      >
                        {view.view_name}
                        {view.is_shared && (
                          <span className="ml-1.5 rounded bg-blue-50 px-1.5 py-0.5 text-[10px] text-blue-700">
                            Shared
                          </span>
                        )}
                      </button>
                      {canSaveViews && (
                        <button
                          type="button"
                          onClick={() => deleteViewMutation.mutate(view.view_id)}
                          aria-label={`Delete view ${view.view_name}`}
                          className="ml-2 p-1 text-slate-400 hover:text-red-600 cursor-pointer"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>

              {canSaveViews && (
                <form onSubmit={handleSaveView} className="mt-3 space-y-2 border-t border-slate-200 pt-2.5">
                  <input
                    type="text"
                    placeholder="Save current filter & column view..."
                    value={newViewName}
                    onChange={(e) => setNewViewName(e.target.value)}
                    maxLength={80}
                    className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs text-slate-900"
                  />
                  <div className="flex items-center justify-between">
                    <label className="inline-flex items-center gap-1.5 text-xs text-slate-600">
                      <input
                        type="checkbox"
                        checked={isSharedView}
                        onChange={(e) => setIsSharedView(e.target.checked)}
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
              icon={<Download className="h-3.5 w-3.5" />}
            >
              Export CSV
            </Button>
            {exportJob && (
              <span className="inline-flex items-center gap-1.5 rounded border border-slate-200 bg-slate-50 px-2 py-1 text-xs text-slate-700">
                {exportJob.status === 'completed' && exportJob.downloadUrl ? (
                  <a
                    href={exportJob.downloadUrl}
                    download
                    className="inline-flex items-center gap-1 font-medium text-blue-700 hover:underline"
                  >
                    <Check className="h-3.5 w-3.5 text-emerald-600" />
                    Download
                  </a>
                ) : exportJob.status === 'failed' ? (
                  <span className="text-red-700">Export failed</span>
                ) : (
                  <span>Exporting…</span>
                )}
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
