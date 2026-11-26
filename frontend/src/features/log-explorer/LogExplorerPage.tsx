import React, { useCallback, useMemo, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { AlertTriangle, RotateCw } from 'lucide-react';
import { ApiError } from '../../services/api.client';
import { useWorkspaceStore } from '../../stores/workspace.store';
import { Button } from '../../components/ui/Button';
import { EventDetailsDrawer } from './EventDetailsDrawer';
import { EventTable } from './EventTable';
import { EventTimeline } from './EventTimeline';
import { FilterBuilder } from './FilterBuilder';
import { LiveEventIndicator } from './LiveEventIndicator';
import { LogToolbar } from './LogToolbar';
import { PaginationControls } from './PaginationControls';
import type { EventQueryState, SavedView, SecurityEvent, TimePreset } from './event.types';
import {
  DEFAULT_QUERY_STATE,
  parseQueryStateFromSearchParams,
  serializeQueryStateToSearchParams,
} from './filterParams';
import {
  flattenEventPages,
  useEventFacets,
  useEventHistogram,
  useEventSearchQuery,
} from './useEventQuery';
import { useLiveEvents } from './useLiveEvents';

export const LogExplorerPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);

  const [isAtTop, setIsAtTop] = useState(true);

  const queryState = useMemo(
    () => parseQueryStateFromSearchParams(searchParams),
    [searchParams],
  );

  const updateQueryState = useCallback(
    (updater: (prev: EventQueryState) => EventQueryState) => {
      const next = updater(parseQueryStateFromSearchParams(searchParams));
      setSearchParams(serializeQueryStateToSearchParams(next), { replace: true });
    },
    [searchParams, setSearchParams],
  );

  const selectedEventId = useWorkspaceStore((s) => s.selectedEventId);
  const lastWatermark = useWorkspaceStore((s) => s.lastWatermark);
  const columnOrder = useWorkspaceStore((s) => s.columnOrder);
  const columnVisibility = useWorkspaceStore((s) => s.columnVisibility);

  const searchQuery = useEventSearchQuery(queryState);
  const histogramQuery = useEventHistogram(queryState);
  const facetsQuery = useEventFacets(queryState);
  const { refetch: refetchSearch } = searchQuery;

  const events = useMemo(() => flattenEventPages(searchQuery.data), [searchQuery.data]);
  const loadedPagesCount = searchQuery.data?.pages.length ?? 0;
  const firstPage = searchQuery.data?.pages[0];
  const latestPage = searchQuery.data?.pages[loadedPagesCount - 1];

  const handleScrollToTop = useCallback(() => {
    if (scrollContainerRef.current) {
      scrollContainerRef.current.scrollTop = 0;
    }
    setIsAtTop(true);
  }, []);

  const triggerLiveRefresh = useCallback(() => {
    void refetchSearch();
  }, [refetchSearch]);

  const handleViewportReady = useCallback((node: HTMLDivElement | null) => {
    scrollContainerRef.current = node;
  }, []);

  const live = useLiveEvents({
    isAtTop,
    loadedPagesCount,
    isHistoricalRange: queryState.timePreset === 'custom',
    onLiveRefreshNeeded: triggerLiveRefresh,
    onScrollToTop: handleScrollToTop,
  });

  const handleScrollPositionChange = useCallback((atTop: boolean) => {
    setIsAtTop(atTop);
    if (!atTop) {
      useWorkspaceStore.getState().pauseForInvestigation();
    }
  }, []);

  const handleSelectEvent = useCallback((ev: SecurityEvent) => {
    useWorkspaceStore.getState().setSelectedEventId(ev.event_id);
  }, []);

  const handleCloseDrawer = useCallback(() => {
    useWorkspaceStore.getState().setSelectedEventId(null);
  }, []);

  const handleChangeTimePreset = useCallback(
    (preset: TimePreset, start?: string | null, end?: string | null) => {
      updateQueryState((prev) => ({
        ...prev,
        timePreset: preset,
        startTime: preset === 'custom' ? (start ?? prev.startTime) : null,
        endTime: preset === 'custom' ? (end ?? prev.endTime) : null,
      }));
      if (preset === 'custom') {
        useWorkspaceStore.getState().setMode('historical');
      }
      handleScrollToTop();
    },
    [handleScrollToTop, updateQueryState],
  );

  const handleApplySavedView = useCallback(
    (view: SavedView) => {
      const rawFilters = (view.filters?.filters as Partial<EventQueryState['filters']> | undefined) || {};
      const timeCfg = view.time_config as { timePreset?: TimePreset; startTime?: string | null; endTime?: string | null };
      const sortCfg = view.sort_config as { sort?: EventQueryState['sort'] };
      const next: EventQueryState = {
        timePreset: timeCfg?.timePreset || '15m',
        startTime: timeCfg?.startTime ?? null,
        endTime: timeCfg?.endTime ?? null,
        search: typeof view.filters?.search === 'string' ? view.filters.search : '',
        searchScope: view.filters?.searchScope === 'payload' ? 'payload' : 'metadata',
        sort: sortCfg?.sort === 'event_time_asc' ? 'event_time_asc' : 'event_time_desc',
        filters: {
          endpoint_ids: Array.isArray(rawFilters.endpoint_ids) ? rawFilters.endpoint_ids.map(String) : [],
          event_types: Array.isArray(rawFilters.event_types) ? rawFilters.event_types.map(String) : [],
          severity_min: typeof rawFilters.severity_min === 'number' ? rawFilters.severity_min : 0,
          statuses: Array.isArray(rawFilters.statuses) ? rawFilters.statuses.map(String) : [],
          user_name: typeof rawFilters.user_name === 'string' ? rawFilters.user_name : null,
          hostname: typeof rawFilters.hostname === 'string' ? rawFilters.hostname : null,
          process_name: typeof rawFilters.process_name === 'string' ? rawFilters.process_name : null,
        },
      };
      setSearchParams(serializeQueryStateToSearchParams(next), { replace: true });
      if (Array.isArray(view.columns) && view.columns.length > 0) {
        const order = view.columns
          .filter((c): c is { id: string } => typeof c === 'object' && c !== null && 'id' in c)
          .map((c) => String(c.id));
        if (order.length > 0) {
          useWorkspaceStore.getState().setColumnOrder(order);
        }
      }
      handleScrollToTop();
    },
    [handleScrollToTop, setSearchParams],
  );

  const previewEvent = useMemo(
    () => events.find((e) => e.event_id === selectedEventId) ?? null,
    [events, selectedEventId],
  );

  const columnsPayload = useMemo(
    () =>
      columnOrder.map((id) => ({
        id,
        visible: columnVisibility[id] ?? true,
      })),
    [columnOrder, columnVisibility],
  );

  const busyError =
    searchQuery.error instanceof ApiError && searchQuery.error.status === 429
      ? searchQuery.error
      : null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">Log Explorer</h1>
          <p className="text-xs text-slate-500">
            Cursor-paginated, snapshot-consistent telemetry investigation workspace
          </p>
        </div>

        <LiveEventIndicator
          mode={live.mode}
          wsStatus={live.wsStatus}
          pendingEvents={live.pendingEvents}
          lastWatermark={lastWatermark || firstPage?.meta.watermark || null}
          onToggleLivePause={live.toggleLivePause}
          onJumpToLatest={live.jumpToLatest}
        />
      </div>

      <LogToolbar
        queryState={queryState}
        columnsPayload={columnsPayload}
        onChangeTimePreset={handleChangeTimePreset}
        onToggleSort={() =>
          updateQueryState((prev) => ({
            ...prev,
            sort: prev.sort === 'event_time_desc' ? 'event_time_asc' : 'event_time_desc',
          }))
        }
        onApplySavedView={handleApplySavedView}
        onRefreshNow={() => {
          triggerLiveRefresh();
          void histogramQuery.refetch();
        }}
        isFetching={searchQuery.isFetching}
      />

      <FilterBuilder
        queryState={queryState}
        facets={facetsQuery.data}
        onUpdateState={updateQueryState}
        onResetFilters={() => {
          setSearchParams(serializeQueryStateToSearchParams(DEFAULT_QUERY_STATE), { replace: true });
        }}
      />

      {searchQuery.isError && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-900"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
            <span>
              {busyError
                ? `Server query budget reached (HTTP 429). Existing events remain preserved${
                    busyError.retryAfterSeconds ? ` — retry in ${busyError.retryAfterSeconds}s` : ''
                  }.`
                : `Query error: ${searchQuery.error.message}. Previously loaded events remain visible.`}
            </span>
          </div>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            icon={<RotateCw className="h-3.5 w-3.5" />}
            onClick={() => void searchQuery.refetch()}
          >
            Retry query
          </Button>
        </div>
      )}

      <EventTimeline
        histogram={histogramQuery.data}
        isLoading={histogramQuery.isLoading}
        error={histogramQuery.error}
      />

      <div>
        <EventTable
          events={events}
          selectedEventId={selectedEventId}
          isLoading={searchQuery.isLoading}
          onSelectEvent={handleSelectEvent}
          onScrollPositionChange={handleScrollPositionChange}
          onViewportReady={handleViewportReady}
        />

        <PaginationControls
          loadedCount={events.length}
          hasMore={Boolean(latestPage?.pagination.has_more)}
          isFetchingNextPage={searchQuery.isFetchingNextPage}
          isAtTop={isAtTop}
          queryTimeMs={latestPage?.meta.query_time_ms}
          dataLagMs={latestPage?.meta.data_lag_ms}
          snapshotSeq={firstPage?.meta.snapshot_seq}
          watermark={firstPage?.meta.watermark}
          backend={firstPage?.meta.backend}
          partial={latestPage?.meta.partial}
          onLoadMore={() => {
            useWorkspaceStore.getState().pauseForInvestigation();
            void searchQuery.fetchNextPage();
          }}
          onScrollToTop={handleScrollToTop}
        />
      </div>

      <EventDetailsDrawer
        selectedEventId={selectedEventId}
        previewEvent={previewEvent}
        onClose={handleCloseDrawer}
        onSelectRelatedEvent={(eid) => useWorkspaceStore.getState().setSelectedEventId(eid)}
        onPivotFilter={(pivot) => {
          updateQueryState((prev) => ({
            ...prev,
            filters: {
              ...prev.filters,
              ...(pivot.hostname !== undefined ? { hostname: pivot.hostname } : {}),
              ...(pivot.user_name !== undefined ? { user_name: pivot.user_name } : {}),
              ...(pivot.process_name !== undefined ? { process_name: pivot.process_name } : {}),
            },
          }));
          useWorkspaceStore.getState().setSelectedEventId(null);
        }}
        onOpenEndpointTimeline={(endpointId) => {
          useWorkspaceStore.getState().setSelectedEventId(null);
          navigate(`/endpoints?selected=${encodeURIComponent(endpointId)}`);
        }}
      />
    </div>
  );
};
