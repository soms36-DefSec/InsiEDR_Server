import type {
  EventSortOrder,
  SearchScope,
  SecurityEvent,
  TimePreset,
} from '../../types/soc';

export type {
  EventDetail,
  EventSearchResponse,
  EventSortOrder,
  ExplorerMode,
  FacetItem,
  FacetsResponse,
  HistogramBucket,
  HistogramResponse,
  SavedView,
  SearchScope,
  SecurityEvent,
  TimePreset,
  WatermarkResponse,
} from '../../types/soc';

export interface EventSearchFilters {
  endpoint_ids: string[];
  event_types: string[];
  severity_min: number;
  statuses: string[];
  user_name: string | null;
  hostname: string | null;
  process_name: string | null;
}

export interface EventQueryState {
  timePreset: TimePreset;
  startTime: string | null;
  endTime: string | null;
  search: string;
  searchScope: SearchScope;
  sort: EventSortOrder;
  filters: EventSearchFilters;
}

export interface EventSearchRequestBody {
  time_range: {
    start?: string | null;
    end?: string | null;
  };
  filters: {
    endpoint_ids?: string[];
    event_types?: string[];
    severity_min?: number;
    statuses?: string[];
    user_name?: string | null;
    hostname?: string | null;
    process_name?: string | null;
  };
  search?: string;
  search_scope?: SearchScope;
  sort?: EventSortOrder;
  limit?: number;
  cursor?: string | null;
  snapshot?: string | null;
}

export interface SOCColumnDefinition {
  id: keyof SecurityEvent | string;
  label: string;
  defaultVisible: boolean;
  minWidth: number;
  defaultWidth: number;
  mono?: boolean;
}

export const SOC_TABLE_COLUMNS: readonly SOCColumnDefinition[] = [
  { id: 'event_time', label: 'Event Timestamp', defaultVisible: true, minWidth: 150, defaultWidth: 175, mono: true },
  { id: 'hostname', label: 'Endpoint Hostname', defaultVisible: true, minWidth: 120, defaultWidth: 155, mono: true },
  { id: 'user_name', label: 'Username', defaultVisible: true, minWidth: 100, defaultWidth: 130 },
  { id: 'event_type', label: 'Category', defaultVisible: true, minWidth: 95, defaultWidth: 115 },
  { id: 'event_action', label: 'Event Action', defaultVisible: true, minWidth: 120, defaultWidth: 155 },
  { id: 'severity', label: 'Severity', defaultVisible: true, minWidth: 85, defaultWidth: 95 },
  { id: 'process_name', label: 'Process Name', defaultVisible: true, minWidth: 120, defaultWidth: 150, mono: true },
  { id: 'file_path', label: 'Target File / Resource', defaultVisible: true, minWidth: 180, defaultWidth: 260, mono: true },
  { id: 'dest_ip', label: 'Destination IP', defaultVisible: false, minWidth: 120, defaultWidth: 140, mono: true },
  { id: 'file_hash', label: 'File Hash', defaultVisible: false, minWidth: 140, defaultWidth: 190, mono: true },
  { id: 'process_guid', label: 'Process GUID', defaultVisible: false, minWidth: 140, defaultWidth: 180, mono: true },
  { id: 'usb_device_id', label: 'USB Device ID', defaultVisible: false, minWidth: 120, defaultWidth: 150, mono: true },
  { id: 'ingest_time', label: 'Ingestion Timestamp', defaultVisible: false, minWidth: 150, defaultWidth: 175, mono: true },
  { id: 'event_id', label: 'Event ID', defaultVisible: false, minWidth: 130, defaultWidth: 170, mono: true },
  { id: 'correlation_id', label: 'Correlation ID', defaultVisible: false, minWidth: 130, defaultWidth: 170, mono: true },
];

export const DEFAULT_COLUMN_VISIBILITY: Record<string, boolean> = Object.fromEntries(
  SOC_TABLE_COLUMNS.map((col) => [col.id, col.defaultVisible]),
);

export const DEFAULT_COLUMN_ORDER: string[] = SOC_TABLE_COLUMNS.map((col) => String(col.id));

export const DEFAULT_COLUMN_SIZING: Record<string, number> = Object.fromEntries(
  SOC_TABLE_COLUMNS.map((col) => [col.id, col.defaultWidth]),
);

export function severityLabel(severity: number): 'Critical' | 'High' | 'Medium' | 'Low' | 'Info' {
  if (severity >= 90) return 'Critical';
  if (severity >= 70) return 'High';
  if (severity >= 40) return 'Medium';
  if (severity >= 20) return 'Low';
  return 'Info';
}

export function severityBadgeClass(severity: number): string {
  if (severity >= 80) return 'bg-black text-white border-black font-semibold';
  if (severity >= 60) return 'bg-white text-black border-black border-[1.5px] font-semibold';
  if (severity >= 40) return 'bg-neutral-100 text-black border-neutral-600 font-medium';
  if (severity >= 20) return 'bg-white text-neutral-800 border-neutral-300 font-medium';
  return 'bg-white text-neutral-600 border-neutral-200 font-normal';
}

export function timePresetToRange(preset: TimePreset, customStart?: string | null, customEnd?: string | null): { start?: string; end?: string } {
  if (preset === 'custom') {
    const out: { start?: string; end?: string } = {};
    if (customStart) out.start = customStart;
    if (customEnd) out.end = customEnd;
    return out;
  }
  const now = new Date();
  const minutesMap: Record<Exclude<TimePreset, 'custom'>, number> = {
    '15m': 15,
    '1h': 60,
    '24h': 24 * 60,
    '7d': 7 * 24 * 60,
  };
  const start = new Date(now.getTime() - minutesMap[preset] * 60_000);
  return {
    start: start.toISOString(),
    end: now.toISOString(),
  };
}
