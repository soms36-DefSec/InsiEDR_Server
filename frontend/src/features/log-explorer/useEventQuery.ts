import { useRef } from 'react';
import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
  type InfiniteData,
} from '@tanstack/react-query';
import {
  ApiError,
  deleteSavedView,
  fetchEventDetail,
  fetchEventsFacets,
  fetchEventsHistogram,
  fetchSavedViews,
  saveSavedView,
  searchEvents,
  startEventExport,
} from '../../services/api.client';
import type { EventQueryState } from './event.types';
import type {
  EventDetail,
  EventSearchResponse,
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

export function useEventSearchQuery(
  queryState: EventQueryState,
  options: { enabled?: boolean; pageSize?: number } = {},
) {
  const { enabled = true, pageSize = 100 } = options;
  const frozenRangesRef = useRef(new Map<string, { start?: string | null; end?: string | null }>());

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

  return useInfiniteQuery<
    EventSearchResponse,
    Error,
    InfiniteData<EventSearchResponse, EventPageCursorParam | undefined>,
    readonly ['events', 'search', string],
    EventPageCursorParam | undefined
  >({
    queryKey: ['events', 'search', filterKey] as const,
    enabled,
    initialPageParam: undefined,
    maxPages: 15,
    retry: (failures, error) => {
      if (error instanceof ApiError && error.status === 429) return failures < 2;
      if (error instanceof ApiError && [401, 403, 404, 422].includes(error.status)) return false;
      return failures < 1;
    },
    retryDelay: (attempt, error) => {
      if (error instanceof ApiError && error.status === 429) {
        const seconds = Math.max(error.retryAfterSeconds ?? 2, 2 ** (attempt + 1));
        return seconds * 1000 + Math.random() * 500;
      }
      return 1000;
    },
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

export function useEventHistogram(queryState: EventQueryState, enabled = true) {
  const body = buildEventSearchBody(queryState);
  const key = JSON.stringify({
    timePreset: queryState.timePreset,
    startTime: queryState.startTime,
    endTime: queryState.endTime,
    filters: queryState.filters,
  });

  return useQuery<HistogramResponse, Error>({
    queryKey: ['events', 'histogram', key],
    enabled,
    staleTime: 15_000,
    queryFn: ({ signal }) =>
      fetchEventsHistogram(
        {
          time_range: body.time_range,
          filters: body.filters,
        },
        signal,
      ),
  });
}

export function useEventFacets(queryState: EventQueryState, enabled = true) {
  const body = buildEventSearchBody(queryState);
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
    queryKey: ['events', 'facets', key],
    enabled,
    staleTime: 20_000,
    queryFn: ({ signal }) =>
      fetchEventsFacets(
        {
          time_range: body.time_range,
          filters: body.filters,
        },
        signal,
      ),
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
  return useMutation({
    mutationFn: startEventExport,
  });
}
