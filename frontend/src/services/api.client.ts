import { z } from 'zod';
import {
  AlertsResponseSchema,
  EndpointsResponseSchema,
  EventDetailSchema,
  EventSearchResponseSchema,
  EventTailResponseSchema,
  ExportCreateResponseSchema,
  ExportListResponseSchema,
  ExportStatusResponseSchema,
  FacetsResponseSchema,
  HistogramResponseSchema,
  SavedViewSchema,
  SavedViewsResponseSchema,
  SystemHealthResponseSchema,
  WatermarkResponseSchema,
  type AlertsResponse,
  type EndpointsResponse,
  type EventDetail,
  type EventSearchResponse,
  type EventTailResponse,
  type ExportCreateResponse,
  type ExportListResponse,
  type ExportStatusResponse,
  type FacetsResponse,
  type HistogramResponse,
  type SavedView,
  type SavedViewsResponse,
  type SystemHealthResponse,
  type WatermarkResponse,
} from '../types/soc';
import type { EventSearchRequestBody } from '../features/log-explorer/event.types';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSeconds: number | null;

  constructor(
    message: string,
    status: number,
    code = 'api_error',
    retryAfterSeconds: number | null = null,
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export function isRateLimitError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  if (error instanceof ApiError) return error.status === 429;
  const status = (error as { status?: unknown }).status;
  return status === 429;
}

export const TIMEOUT_CONFIG = {
  DEFAULT_MS: 15_000,
  SEARCH_MS: 20_000,
  HEALTH_MS: 12_000,
} as const;

type RequestOptions<T> = RequestInit & {
  timeoutMs?: number;
  schema?: z.ZodType<T>;
};

/**
 * Client-side admission limiter for heavy analytics endpoints so a single browser tab
 * staggers concurrent queries rather than saturating the server's HDD query budget.
 */
const MAX_CONCURRENT_ANALYTICS = 2;
let activeAnalyticsRequests = 0;
const analyticsWaiters: Array<() => void> = [];

async function withAnalyticsConcurrencyLimit<T>(
  fn: () => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  if (signal?.aborted) {
    throw new DOMException('Request aborted', 'AbortError');
  }
  if (activeAnalyticsRequests >= MAX_CONCURRENT_ANALYTICS) {
    await new Promise<void>((resolve, reject) => {
      const onAbort = () => {
        const idx = analyticsWaiters.indexOf(grant);
        if (idx !== -1) analyticsWaiters.splice(idx, 1);
        reject(new DOMException('Request aborted', 'AbortError'));
      };
      const grant = () => {
        signal?.removeEventListener('abort', onAbort);
        resolve();
      };
      signal?.addEventListener('abort', onAbort, { once: true });
      analyticsWaiters.push(grant);
    });
  }
  activeAnalyticsRequests += 1;
  try {
    return await fn();
  } finally {
    activeAnalyticsRequests = Math.max(0, activeAnalyticsRequests - 1);
    const next = analyticsWaiters.shift();
    if (next) next();
  }
}

async function requestJson<T>(url: string, options: RequestOptions<T> = {}): Promise<T> {
  const { timeoutMs = TIMEOUT_CONFIG.DEFAULT_MS, schema, signal, ...fetchInit } = options;

  const controller = new AbortController();
  let timedOut = false;
  const timeoutId = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const onExternalAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) {
      clearTimeout(timeoutId);
      throw new DOMException('Request aborted', 'AbortError');
    }
    signal.addEventListener('abort', onExternalAbort, { once: true });
  }

  const headers = new Headers(fetchInit.headers);
  if (fetchInit.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  try {
    const res = await fetch(url, {
      ...fetchInit,
      headers,
      credentials: 'same-origin',
      signal: controller.signal,
    });

    const contentType = res.headers.get('content-type') || '';
    const isJson = contentType.includes('application/json');

    if (!res.ok) {
      let message = `Request failed (${res.status})`;
      let code = `http_${res.status}`;
      let bodyRetryAfter: number | null = null;
      if (isJson) {
        try {
          const payload = (await res.json()) as {
            error?: { code?: string; message?: string } | string;
            detail?: string;
            message?: string;
            retry_after?: number;
          };
          if (typeof payload.error === 'object' && payload.error) {
            message = payload.error.message || message;
            code = payload.error.code || code;
          } else if (typeof payload.error === 'string') {
            message = payload.error;
          } else if (payload.detail) {
            message = payload.detail;
          } else if (payload.message) {
            message = payload.message;
          }
          if (typeof payload.retry_after === 'number' && Number.isFinite(payload.retry_after)) {
            bodyRetryAfter = payload.retry_after;
          }
        } catch {
          // Keep status message
        }
      }

      const retryRaw = res.headers.get('Retry-After');
      const headerRetryAfter =
        retryRaw && !Number.isNaN(Number(retryRaw)) ? Number(retryRaw) : null;
      const retryAfter =
        headerRetryAfter ?? bodyRetryAfter ?? (res.status === 429 ? 2 : null);

      throw new ApiError(message, res.status, code, retryAfter);
    }

    const raw = isJson ? await res.json() : await res.text();
    if (!schema) {
      return raw as T;
    }
    const parsed = schema.safeParse(raw);
    if (!parsed.success) {
      throw new ApiError(`Invalid API response shape for ${url}`, 502, 'schema_mismatch');
    }
    return parsed.data;
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') {
      if (timedOut) {
        throw new ApiError(`Request timed out after ${Math.round(timeoutMs / 1000)}s`, 504, 'client_timeout');
      }
      throw err;
    }
    if (err instanceof ApiError) {
      throw err;
    }
    throw new ApiError(err instanceof Error ? err.message : 'Network error', 503, 'network_error');
  } finally {
    clearTimeout(timeoutId);
    if (signal) {
      signal.removeEventListener('abort', onExternalAbort);
    }
  }
}

export async function searchEvents(
  body: EventSearchRequestBody,
  signal?: AbortSignal,
): Promise<EventSearchResponse> {
  return withAnalyticsConcurrencyLimit(
    () =>
      requestJson('/api/v1/events/search', {
        method: 'POST',
        body: JSON.stringify(body),
        signal,
        timeoutMs: TIMEOUT_CONFIG.SEARCH_MS,
        schema: EventSearchResponseSchema,
      }),
    signal,
  );
}

export interface EventTailParams {
  afterSeq: number;
  limit?: number;
  filters?: EventSearchRequestBody['filters'];
  search?: string;
  searchScope?: EventSearchRequestBody['search_scope'];
}

/** Rows committed after `afterSeq` (same filters as search, no time range); used by the live prepend. */
export async function fetchEventsTail(params: EventTailParams, signal?: AbortSignal): Promise<EventTailResponse> {
  const qs = new URLSearchParams();
  qs.set('after_seq', String(Math.max(0, Math.floor(params.afterSeq))));
  qs.set('limit', String(params.limit ?? 200));
  const f = params.filters ?? {};
  for (const v of f.event_types ?? []) qs.append('event_types', v);
  for (const v of f.endpoint_ids ?? []) qs.append('endpoint_ids', v);
  for (const v of f.statuses ?? []) qs.append('statuses', v);
  if (f.severity_min) qs.set('severity_min', String(f.severity_min));
  if (f.user_name) qs.set('user_name', f.user_name);
  if (f.hostname) qs.set('hostname', f.hostname);
  if (f.process_name) qs.set('process_name', f.process_name);
  if (params.search) {
    qs.set('search', params.search);
    qs.set('search_scope', params.searchScope ?? 'metadata');
  }
  return requestJson(`/api/v1/events/tail?${qs.toString()}`, {
    signal,
    timeoutMs: TIMEOUT_CONFIG.SEARCH_MS,
    schema: EventTailResponseSchema,
  });
}

export async function fetchEventDetail(eventId: string, signal?: AbortSignal): Promise<EventDetail> {
  return requestJson(`/api/v1/events/${encodeURIComponent(eventId)}`, {
    signal,
    timeoutMs: TIMEOUT_CONFIG.SEARCH_MS,
    schema: EventDetailSchema,
  });
}

export async function fetchEventsHistogram(
  body: {
    time_range?: { start?: string | null; end?: string | null };
    filters?: EventSearchRequestBody['filters'];
    interval?: string | null;
  },
  signal?: AbortSignal,
): Promise<HistogramResponse> {
  return withAnalyticsConcurrencyLimit(
    () =>
      requestJson('/api/v1/events/histogram', {
        method: 'POST',
        body: JSON.stringify(body),
        signal,
        timeoutMs: TIMEOUT_CONFIG.SEARCH_MS,
        schema: HistogramResponseSchema,
      }),
    signal,
  );
}

export async function fetchEventsFacets(
  body: {
    time_range?: { start?: string | null; end?: string | null };
    filters?: EventSearchRequestBody['filters'];
  },
  signal?: AbortSignal,
): Promise<FacetsResponse> {
  return withAnalyticsConcurrencyLimit(
    () =>
      requestJson('/api/v1/events/facets', {
        method: 'POST',
        body: JSON.stringify(body),
        signal,
        timeoutMs: TIMEOUT_CONFIG.SEARCH_MS,
        schema: FacetsResponseSchema,
      }),
    signal,
  );
}

export async function fetchEventsWatermark(signal?: AbortSignal): Promise<WatermarkResponse> {
  return requestJson('/api/v1/events/watermark', {
    signal,
    schema: WatermarkResponseSchema,
  });
}

export async function fetchEndpoints(signal?: AbortSignal): Promise<EndpointsResponse> {
  return requestJson('/api/v1/endpoints', {
    signal,
    schema: EndpointsResponseSchema,
  });
}

export async function fetchAlerts(signal?: AbortSignal): Promise<AlertsResponse> {
  return requestJson('/api/v1/alerts?limit=100', {
    signal,
    schema: AlertsResponseSchema,
  });
}

export async function fetchSavedViews(signal?: AbortSignal): Promise<SavedViewsResponse> {
  return requestJson('/api/v1/saved-views', {
    signal,
    schema: SavedViewsResponseSchema,
  });
}

export async function saveSavedView(body: {
  view_id?: string | null;
  view_name: string;
  filters: Record<string, unknown>;
  columns: unknown[];
  sort_config: Record<string, unknown>;
  time_config: Record<string, unknown>;
  is_shared: boolean;
}): Promise<SavedView> {
  return requestJson('/api/v1/saved-views', {
    method: 'POST',
    body: JSON.stringify(body),
    schema: SavedViewSchema,
  });
}

export async function deleteSavedView(viewId: string): Promise<{ deleted: boolean; view_id: string }> {
  return requestJson(`/api/v1/saved-views/${encodeURIComponent(viewId)}`, {
    method: 'DELETE',
  });
}

export type ExportFormat = 'csv' | 'ndjson' | 'xlsx';

export async function startEventExport(body: {
  format: ExportFormat;
  search: EventSearchRequestBody;
  max_rows?: number;
  include_payload?: boolean;
}): Promise<ExportCreateResponse> {
  return requestJson('/api/v1/exports', {
    method: 'POST',
    body: JSON.stringify(body),
    schema: ExportCreateResponseSchema,
  });
}

export async function fetchExportStatus(exportId: string, signal?: AbortSignal): Promise<ExportStatusResponse> {
  return requestJson(`/api/v1/exports/${encodeURIComponent(exportId)}`, {
    signal,
    schema: ExportStatusResponseSchema,
  });
}

export async function fetchExports(signal?: AbortSignal): Promise<ExportListResponse> {
  return requestJson('/api/v1/exports?limit=10', {
    signal,
    schema: ExportListResponseSchema,
  });
}

export async function cancelExport(exportId: string): Promise<ExportStatusResponse> {
  return requestJson(`/api/v1/exports/${encodeURIComponent(exportId)}`, {
    method: 'DELETE',
    schema: ExportStatusResponseSchema,
  });
}

export async function fetchSystemHealth(signal?: AbortSignal): Promise<SystemHealthResponse> {
  return requestJson('/api/v1/system/health', {
    signal,
    timeoutMs: TIMEOUT_CONFIG.HEALTH_MS,
    schema: SystemHealthResponseSchema,
  });
}
