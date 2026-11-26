import {
  timePresetToRange,
  type EventQueryState,
  type EventSearchFilters,
  type EventSearchRequestBody,
} from './event.types';
import type { EventSortOrder, SearchScope, TimePreset } from '../../types/soc';

export const DEFAULT_EVENT_FILTERS: EventSearchFilters = {
  endpoint_ids: [],
  event_types: [],
  severity_min: 0,
  statuses: [],
  user_name: null,
  hostname: null,
  process_name: null,
};

export const DEFAULT_QUERY_STATE: EventQueryState = {
  timePreset: '15m',
  startTime: null,
  endTime: null,
  search: '',
  searchScope: 'metadata',
  sort: 'event_time_desc',
  filters: { ...DEFAULT_EVENT_FILTERS },
};

const VALID_PRESETS = new Set<TimePreset>(['15m', '1h', '24h', '7d', 'custom']);

export function parseQueryStateFromSearchParams(params: URLSearchParams): EventQueryState {
  const rawPreset = (params.get('time') || '15m') as TimePreset;
  const timePreset: TimePreset = VALID_PRESETS.has(rawPreset) ? rawPreset : '15m';
  const startTime = timePreset === 'custom' ? params.get('start') : null;
  const endTime = timePreset === 'custom' ? params.get('end') : null;

  const search = params.get('q') || '';
  const rawScope = params.get('scope');
  const searchScope: SearchScope = rawScope === 'payload' ? 'payload' : 'metadata';
  const rawSort = params.get('sort');
  const sort: EventSortOrder = rawSort === 'event_time_asc' ? 'event_time_asc' : 'event_time_desc';

  const endpointParam = params.get('endpoint_id') || '';
  const eventTypeParam = params.get('event_type') || '';
  const statusParam = params.get('status') || '';
  const rawSeverity = Number(params.get('severity_min') || '0');
  const severityMin = Number.isFinite(rawSeverity) && rawSeverity > 0 ? Math.min(100, Math.max(0, rawSeverity)) : 0;

  return {
    timePreset,
    startTime,
    endTime,
    search,
    searchScope,
    sort,
    filters: {
      endpoint_ids: endpointParam ? endpointParam.split(',').map((s) => s.trim()).filter(Boolean) : [],
      event_types: eventTypeParam ? eventTypeParam.split(',').map((s) => s.trim()).filter(Boolean) : [],
      severity_min: severityMin,
      statuses: statusParam ? statusParam.split(',').map((s) => s.trim()).filter(Boolean) : [],
      user_name: params.get('user_name')?.trim() || null,
      hostname: params.get('hostname')?.trim() || null,
      process_name: params.get('process_name')?.trim() || null,
    },
  };
}

export function serializeQueryStateToSearchParams(state: EventQueryState): URLSearchParams {
  const params = new URLSearchParams();
  if (state.timePreset !== '15m') {
    params.set('time', state.timePreset);
  }
  if (state.timePreset === 'custom') {
    if (state.startTime) params.set('start', state.startTime);
    if (state.endTime) params.set('end', state.endTime);
  }
  if (state.search.trim()) params.set('q', state.search.trim());
  if (state.searchScope !== 'metadata') params.set('scope', state.searchScope);
  if (state.sort !== 'event_time_desc') params.set('sort', state.sort);

  if (state.filters.endpoint_ids.length > 0) {
    params.set('endpoint_id', state.filters.endpoint_ids.join(','));
  }
  if (state.filters.event_types.length > 0) {
    params.set('event_type', state.filters.event_types.join(','));
  }
  if (state.filters.severity_min > 0) {
    params.set('severity_min', String(state.filters.severity_min));
  }
  if (state.filters.statuses.length > 0) {
    params.set('status', state.filters.statuses.join(','));
  }
  if (state.filters.user_name) params.set('user_name', state.filters.user_name);
  if (state.filters.hostname) params.set('hostname', state.filters.hostname);
  if (state.filters.process_name) params.set('process_name', state.filters.process_name);

  return params;
}

export function buildEventSearchBody(
  state: EventQueryState,
  options: { limit?: number; cursor?: string | null; snapshot?: string | null } = {},
): EventSearchRequestBody {
  const timeRange = timePresetToRange(state.timePreset, state.startTime, state.endTime);
  return {
    time_range: timeRange,
    filters: {
      endpoint_ids: state.filters.endpoint_ids,
      event_types: state.filters.event_types,
      severity_min: state.filters.severity_min,
      statuses: state.filters.statuses,
      user_name: state.filters.user_name || null,
      hostname: state.filters.hostname || null,
      process_name: state.filters.process_name || null,
    },
    search: state.search.trim(),
    search_scope: state.searchScope,
    sort: state.sort,
    limit: options.limit ?? 100,
    cursor: options.cursor ?? null,
    snapshot: options.snapshot ?? null,
  };
}
