import React, { useCallback, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { AlertTriangle } from 'lucide-react';
import { isRateLimitError } from '../../services/api.client';
import { useWorkspaceStore } from '../../stores/workspace.store';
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
  useLiveTail,
} from './useEventQuery';
import { useLiveEvents } from './useLiveEvents';
import { LogToolbar } from './LogToolbar';
import { useOperator } from '../session/session';
import { FilterBuilder } from './FilterBuilder';
import { EventTimeline } from './EventTimeline';
import { EventTable } from './EventTable';
import { PaginationControls } from './PaginationControls';
import { EventDetailsDrawer } from './EventDetailsDrawer';
import { LiveEventIndicator } from './LiveEventIndicator';

export const LogExplorerPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const [isAtTop, setIsAtTop] = useState(true);
  const [showTimeline, setShowTimeline] = useState(true);

  const selectedEventId = useWorkspaceStore((s) => s.selectedEventId);
  const setSelectedEventId = useWorkspaceStore((s) => s.setSelectedEventId);
  const columnOrder = useWorkspaceStore((s) => s.columnOrder);
  const columnVisibility = useWorkspaceStore((s) => s.columnVisibility);
  const lastWatermark = useWorkspaceStore((s) => s.lastWatermark);

  const permissions = useOperator()?.permissions ?? [];
  const allowPayload = permissions.includes('admin') || permissions.includes('events:search_payload');
  const queryState = useMemo(() => {
    const parsed = parseQueryStateFromSearchParams(searchParams);
    if (!allowPayload) parsed.searchScope = 'metadata';
    return parsed;
  }, [searchParams, allowPayload]);

  const updateQueryState = useCallback(
    (updater: (prev: EventQueryState) => EventQueryState) => {
      const next = updater(queryState);
      setSearchParams(serializeQueryStateToSearchParams(next), { replace: true });
    },
    [queryState, setSearchParams],
  );

  const handleScrollToTop = useCallback(() => {
    if (scrollContainerRef.current) {
      scrollContainerRef.current.scrollTop = 0;
    }
    setIsAtTop(true);
  }, []);

  const searchQuery = useEventSearchQuery(queryState);
  const rowsReady = searchQuery.isSuccess && !searchQuery.isPlaceholderData;
  const histogramQuery = useEventHistogram(queryState, rowsReady);
  // Stagger facets behind histogram to avoid concurrent burst against HDD query slots
  const facetsReady = rowsReady && (!showTimeline || histogramQuery.isFetched);
  const facetsQuery = useEventFacets(queryState, facetsReady);
  const { refetch: refetchSearch } = searchQuery;

  const pages = searchQuery.data?.pages;
  const loadedPagesCount = pages?.length ?? 0;
  const firstPage = pages?.[0];
  const lastPage = pages && pages.length > 0 ? pages[pages.length - 1] : undefined;

  const events = useMemo(() => flattenEventPages(searchQuery.data), [searchQuery.data]);

  const triggerLiveRefresh = useCallback(() => {
    void refetchSearch();
  }, [refetchSearch]);
  const applyLiveTail = useLiveTail(queryState);

  const live = useLiveEvents({
    isAtTop,
    loadedPagesCount,
    isHistoricalRange: queryState.timePreset === 'custom',
    onLiveRefreshNeeded: triggerLiveRefresh,
    onLiveTail: applyLiveTail,
    onScrollToTop: handleScrollToTop,
  });

  const handleScrollPositionChange = useCallback((atTop: boolean) => {
    setIsAtTop(atTop);
    if (!atTop) {
      useWorkspaceStore.getState().pauseForInvestigation();
    }
  }, []);

  const handleSelectEvent = useCallback(
    (ev: SecurityEvent) => {
      setSelectedEventId(ev.event_id);
    },
    [setSelectedEventId],
  );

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

  // Suppress transient HTTP 429 rate-limit responses while TanStack Query silently retries in the background
  const nonRateLimitSearchError =
    searchQuery.isError && !isRateLimitError(searchQuery.error) ? searchQuery.error : null;

  return (
    <div className="space-y-3">
      {/* Compact Workspace Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-baseline gap-2.5">
          <h1 className="soc-title">Log Explorer</h1>
          <p className="text-xs text-slate-600">
            Snapshot-consistent telemetry stream with domain parameter segregation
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

      {/* Unified Query & Filter Controls directly adjacent to results */}
      <div className="divide-y divide-slate-200 overflow-visible rounded-md border border-slate-200 bg-white shadow-xs">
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
          onRefreshNow={triggerLiveRefresh}
          isFetching={searchQuery.isFetching}
          queryTimeMs={firstPage?.meta.query_time_ms}
          dataLagMs={firstPage?.meta.data_lag_ms}
          showTimeline={showTimeline}
          onToggleTimeline={() => setShowTimeline((s) => !s)}
          routeSources={[
            { label: 'Rows', meta: firstPage?.meta },
            { label: 'Chart', meta: histogramQuery.data?.meta },
            { label: 'Facets', meta: facetsQuery.data?.meta },
          ]}
        />

        <FilterBuilder
          allowPayload={allowPayload}
          queryState={queryState}
          facets={facetsQuery.data}
          onPatchFilters={(patch) =>
            updateQueryState((prev) => ({
              ...prev,
              filters: { ...prev.filters, ...patch },
            }))
          }
          onChangeSearch={(search) =>
            updateQueryState((prev) => ({
              ...prev,
              search,
            }))
          }
          onChangeScope={(searchScope) =>
            updateQueryState((prev) => ({
              ...prev,
              searchScope,
            }))
          }
          onReset={() => setSearchParams(serializeQueryStateToSearchParams(DEFAULT_QUERY_STATE), { replace: true })}
        />
      </div>

      {showTimeline && (
        <EventTimeline
          histogram={histogramQuery.data}
          isLoading={histogramQuery.isFetching}
          error={histogramQuery.error}
          onSelectBucketRange={(start, end) => handleChangeTimePreset('custom', start, end)}
        />
      )}

      {nonRateLimitSearchError && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-rose-300 bg-white px-4 py-2.5 text-xs text-rose-900 shadow-xs"
        >
          <div className="flex items-center gap-2 font-medium">
            <AlertTriangle className="h-4 w-4 shrink-0 text-rose-700" aria-hidden="true" />
            <span>Search failed: {nonRateLimitSearchError.message}</span>
          </div>
          <button
            type="button"
            onClick={() => void searchQuery.refetch()}
            className="rounded border border-rose-300 bg-white px-2.5 py-1 text-xs font-medium text-rose-900 hover:bg-rose-50 cursor-pointer"
          >
            Retry now
          </button>
        </div>
      )}

      <EventTable
        events={events}
        selectedEventId={selectedEventId}
        isLoading={searchQuery.isLoading}
        searchFailed={Boolean(nonRateLimitSearchError)}
        onSelectEvent={handleSelectEvent}
        onScrollPositionChange={handleScrollPositionChange}
        onViewportReady={(el) => {
          scrollContainerRef.current = el;
        }}
        onNearBottom={() => {
          if (searchQuery.hasNextPage && !searchQuery.isFetchingNextPage) {
            void searchQuery.fetchNextPage();
          }
        }}
      />

      <PaginationControls
        loadedCount={events.length}
        hasMore={Boolean(searchQuery.hasNextPage)}
        isFetchingNextPage={searchQuery.isFetchingNextPage}
        queryTimeMs={lastPage?.meta.query_time_ms}
        dataLagMs={lastPage?.meta.data_lag_ms}
        partial={lastPage?.meta.partial}
        backend={lastPage?.meta.backend}
        onLoadMore={() => {
          if (searchQuery.hasNextPage) {
            void searchQuery.fetchNextPage();
          }
        }}
        onScrollToTop={handleScrollToTop}
      />

      <EventDetailsDrawer
        selectedEventId={selectedEventId}
        previewEvent={previewEvent}
        onClose={() => setSelectedEventId(null)}
        onSelectRelatedEvent={(eventId) => setSelectedEventId(eventId)}
        onPivotFilter={(patch) => {
          updateQueryState((prev) => ({
            ...prev,
            filters: { ...prev.filters, ...patch },
          }));
          setSelectedEventId(null);
          handleScrollToTop();
        }}
      />
    </div>
  );
};
