import { useCallback, useEffect, useRef } from 'react';
import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
  type InfiniteData,
} from '@tanstack/react-query';
import {
  cancelExport,
  deleteSavedView,
  fetchEventDetail,
  fetchEventsFacets,
  fetchEventsHistogram,
  fetchEventsTail,
  fetchExports,
  fetchSavedViews,
  isRateLimitError,
  saveSavedView,
  searchEvents,
  startEventExport,
} from '../../services/api.client';
import { getSocQueryRetryDelay, shouldRetrySocQuery } from '../../services/query.client';
import type { EventQueryState } from './event.types';
import type {
  EventDetail,
  EventSearchResponse,
  EventTailResponse,
  FacetsResponse,
  HistogramResponse,
  SavedView,
  SavedViewsResponse,
  SecurityEvent,
} from '../../types/soc';
import { buildEventSearchBody } from './filterParams';

interface EventPageCursorParam {
  cursor: string | null;
  snapshot: string | null;
  timeRange?: { start?: string | null; end?: string | null };
}

/** Rows kept in memory by the live prepend before it falls back to a full first-page refresh. */
export const LIVE_ROW_CAP = 2_000;
export const LIVE_TAIL_LIMIT = 200;
/**
 * In live mode the histogram and facets refresh at most this often (the server also caches live aggregates for
 * 15 s per tenant and filter), instead of on every live row update.
 */
export const LIVE_AGGREGATE_REFRESH_MS = 15_000;
export const EVENT_HISTOGRAM_QUERY_KEY = ['events', 'histogram'] as const;
export const EVENT_FACETS_QUERY_KEY = ['events', 'facets'] as const;

export function eventSearchQueryKey(queryState: EventQueryState, pageSize = 100) {
  const filterKey = JSON.stringify({
    timePreset: queryState.timePreset,
    startTime: queryState.startTime,
    endTime: queryState.endTime,
    search: queryState.search,
    searchScope: queryState.searchScope,
    sort: queryState.sort,
    filters: queryState.filters,
    pageSize,
  });
  return ['events', 'search', filterKey] as const;
}

export function useEventSearchQuery(
  queryState: EventQueryState,
  options: { enabled?: boolean; pageSize?: number } = {},
) {
  const { enabled = true, pageSize = 100 } = options;
  const frozenRangesRef = useRef(new Map<string, { start?: string | null; end?: string | null }>());

  return useInfiniteQuery<
    EventSearchResponse,
    Error,
    InfiniteData<EventSearchResponse, EventPageCursorParam | undefined>,
    readonly ['events', 'search', string],
    EventPageCursorParam | undefined
  >({
    queryKey: eventSearchQueryKey(queryState, pageSize),
    enabled,
    initialPageParam: undefined,
    maxPages: 15,
    retry: shouldRetrySocQuery,
    retryDelay: getSocQueryRetryDelay,
    placeholderData: keepPreviousData,
    queryFn: async ({ pageParam, signal }) => {
      const body = buildEventSearchBody(queryState, {
        limit: pageSize,
        cursor: pageParam?.cursor ?? null,
        snapshot: pageParam?.snapshot ?? null,
      });
      if (pageParam?.timeRange) {
        body.time_range = pageParam.timeRange;
      }
      const res = await searchEvents(body, signal);
      if (res.pagination.snapshot) {
        frozenRangesRef.current.set(res.pagination.snapshot, body.time_range);
      }
      return res;
    },
    getNextPageParam: (lastPage) => {
      if (!lastPage.pagination.has_more || !lastPage.pagination.next_cursor) {
        return undefined;
      }
      const snapshot = lastPage.pagination.snapshot;
      return {
        cursor: lastPage.pagination.next_cursor,
        snapshot,
        timeRange: frozenRangesRef.current.get(snapshot),
      };
    },
  });
}

export function flattenEventPages(
  data: InfiniteData<EventSearchResponse, unknown> | undefined,
): SecurityEvent[] {
  if (!data?.pages?.length) return [];
  const seen = new Set<string>();
  const rows: SecurityEvent[] = [];
  for (const page of data.pages) {
    for (const item of page.items) {
      if (!seen.has(item.event_id)) {
        seen.add(item.event_id);
        rows.push(item);
      }
    }
  }
  return rows;
}

function compareNewestFirst(a: SecurityEvent, b: SecurityEvent): number {
  if (a.event_time !== b.event_time) return a.event_time < b.event_time ? 1 : -1;
  const ai = Number(a.event_id);
  const bi = Number(b.event_id);
  if (Number.isFinite(ai) && Number.isFinite(bi)) return bi - ai;
  return a.event_id < b.event_id ? 1 : a.event_id > b.event_id ? -1 : 0;
}

/** Highest ingest_seq already reflected in the cached first page (rows shown or the page's snapshot). */
export function highestShownSeq(data: InfiniteData<EventSearchResponse, unknown> | undefined): number {
  const first = data?.pages?.[0];
  if (!first) return 0;
  let max = first.meta.snapshot_seq || 0;
  for (const item of first.items) {
    if (item.ingest_seq > max) max = item.ingest_seq;
  }
  return max;
}

/**
 * Merge tail rows into the first page of the infinite query, newest first, de-duplicated by event_id.
 * Returns null when the result would exceed `cap` rows (the caller then does a full refresh instead).
 */
export function mergeTailIntoFirstPage(
  data: InfiniteData<EventSearchResponse, unknown>,
  tail: EventTailResponse,
  cap = LIVE_ROW_CAP,
): InfiniteData<EventSearchResponse, unknown> | null {
  const [first, ...rest] = data.pages;
  if (!first) return null;
  const known = new Set<string>();
  for (const page of data.pages) for (const item of page.items) known.add(item.event_id);
  const fresh = tail.items.filter((item) => !known.has(item.event_id));
  const total = data.pages.reduce((n, p) => n + p.items.length, 0) + fresh.length;
  if (total > cap) return null;
  const items = fresh.length ? [...fresh, ...first.items].sort(compareNewestFirst) : first.items;
  return {
    ...data,
    pages: [
      {
        ...first,
        items,
        meta: {
          ...first.meta,
          query_time_ms: tail.meta.query_time_ms,
          data_lag_ms: fresh.length ? tail.meta.data_lag_ms : first.meta.data_lag_ms,
          latest_seq: Math.max(first.meta.latest_seq, tail.watermark),
        },
      },
      ...rest,
    ],
  };
}

/**
 * Live prepend: fetch rows committed after the newest shown sequence and merge them into the cached first page.
 * Resolves true when applied, false when the caller should fall back to a full refresh (gap, cap, error, or a
 * view the prepend cannot keep consistent such as oldest-first or several loaded pages).
 */
export function useLiveTail(queryState: EventQueryState, pageSize = 100) {
  const qc = useQueryClient();
  const tailSeqRef = useRef(new Map<string, number>());
  const stateRef = useRef(queryState);
  useEffect(() => {
    stateRef.current = queryState;
  }, [queryState]);

  return useCallback(async (): Promise<boolean> => {
    const state = stateRef.current;
    if (state.sort !== 'event_time_desc') return false;
    const key = eventSearchQueryKey(state, pageSize);
    const keyId = key[2];
    const data = qc.getQueryData<InfiniteData<EventSearchResponse, unknown>>(key);
    if (!data || data.pages.length !== 1) return false;
    const afterSeq = Math.max(highestShownSeq(data), tailSeqRef.current.get(keyId) ?? 0);
    const body = buildEventSearchBody(state);
    let tail: EventTailResponse;
    try {
      tail = await fetchEventsTail({
        afterSeq,
        limit: LIVE_TAIL_LIMIT,
        filters: body.filters,
        search: body.search,
        searchScope: body.search_scope,
      });
    } catch (err) {
      // Transient HTTP 429 during live tailing should not trigger a heavier full /events/search fallback.
      return isRateLimitError(err);
    }
    if (tail.has_more) return false;
    const current = qc.getQueryData<InfiniteData<EventSearchResponse, unknown>>(key);
    if (!current || current.pages.length !== 1) return false;
    const merged = mergeTailIntoFirstPage(current, tail);
    if (!merged) return false;
    qc.setQueryData(key, merged);
    tailSeqRef.current.set(keyId, Math.max(afterSeq, tail.last_seq));
    return true;
  }, [qc, pageSize]);
}

export function useEventHistogram(queryState: EventQueryState, enabled = true) {
  const key = JSON.stringify({
    timePreset: queryState.timePreset,
    startTime: queryState.startTime,
    endTime: queryState.endTime,
    filters: queryState.filters,
  });

  return useQuery<HistogramResponse, Error>({
    queryKey: [...EVENT_HISTOGRAM_QUERY_KEY, key],
    enabled,
    staleTime: LIVE_AGGREGATE_REFRESH_MS,
    placeholderData: keepPreviousData,
    queryFn: ({ signal }) => {
      // Built at fetch time so a relative range ("last 15 minutes") ends now, not at the last render.
      const body = buildEventSearchBody(queryState);
      const interval =
        queryState.timePreset === '15m' || queryState.timePreset === '1h' ? '1m' : undefined;
      return fetchEventsHistogram(
        { time_range: body.time_range, filters: body.filters, interval },
        signal,
      );
    },
  });
}

export function useEventFacets(queryState: EventQueryState, enabled = true) {
  const key = JSON.stringify({
    timePreset: queryState.timePreset,
    startTime: queryState.startTime,
    endTime: queryState.endTime,
    filters: {
      endpoint_ids: queryState.filters.endpoint_ids,
      severity_min: queryState.filters.severity_min,
    },
  });

  return useQuery<FacetsResponse, Error>({
    queryKey: [...EVENT_FACETS_QUERY_KEY, key],
    enabled,
    staleTime: LIVE_AGGREGATE_REFRESH_MS,
    placeholderData: keepPreviousData,
    queryFn: ({ signal }) => {
      const body = buildEventSearchBody(queryState);
      return fetchEventsFacets({ time_range: body.time_range, filters: body.filters }, signal);
    },
  });
}

export function useEventDetail(eventId: string | null) {
  return useQuery<EventDetail, Error>({
    queryKey: ['events', 'detail', eventId],
    enabled: Boolean(eventId),
    staleTime: 60_000,
    queryFn: ({ signal }) => fetchEventDetail(eventId!, signal),
  });
}

export function useSavedViews(enabled = true) {
  return useQuery<SavedViewsResponse, Error>({
    queryKey: ['saved-views'],
    enabled,
    staleTime: 30_000,
    queryFn: ({ signal }) => fetchSavedViews(signal),
  });
}

export function useSaveViewMutation() {
  const qc = useQueryClient();
  return useMutation<
    SavedView,
    Error,
    {
      view_id?: string | null;
      view_name: string;
      filters: Record<string, unknown>;
      columns: unknown[];
      sort_config: Record<string, unknown>;
      time_config: Record<string, unknown>;
      is_shared: boolean;
    }
  >({
    mutationFn: saveSavedView,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['saved-views'] });
    },
  });
}

export function useDeleteViewMutation() {
  const qc = useQueryClient();
  return useMutation<{ deleted: boolean; view_id: string }, Error, string>({
    mutationFn: deleteSavedView,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['saved-views'] });
    },
  });
}

export function useStartExportMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: startEventExport,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['exports'] });
    },
  });
}

/**
 * Recent export jobs (audit Phase X). Polls every 2 s while a job is pending or running; `export.completed` on
 * /ws/soc also invalidates ['exports'] (useLiveEvents), so a finished job shows up without waiting for the poll.
 */
export function useExportsList(enabled: boolean) {
  return useQuery({
    queryKey: ['exports'],
    queryFn: ({ signal }) => fetchExports(signal),
    enabled,
    refetchInterval: (query) =>
      query.state.data?.items.some((job) => job.status === 'pending' || job.status === 'running') ? 2_000 : false,
  });
}

export function useCancelExportMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: cancelExport,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['exports'] });
    },
  });
}
