import { z } from 'zod';

export type RiskLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type EventSortOrder = 'event_time_desc' | 'event_time_asc';
export type SearchScope = 'metadata' | 'payload';
export type ExplorerMode = 'live' | 'paused' | 'historical';
export type WSConnectionState =
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'resyncing'
  | 'degraded'
  | 'disconnected'
  | 'failed';

export type TimePreset = '15m' | '1h' | '24h' | '7d' | 'custom';

export const SecurityEventSchema = z.object({
  event_id: z.string(),
  payload_id: z.string().default(''),
  event_time: z.string(),
  ingest_time: z.string().default(''),
  ingest_seq: z.number().int().nonnegative().default(0),
  endpoint_id: z.string().default(''),
  hostname: z.string().default(''),
  user_name: z.string().default(''),
  event_type: z.string().default(''),
  event_action: z.string().default(''),
  severity: z.number().int().min(0).max(100).default(10),
  process_name: z.string().default(''),
  file_path: z.string().nullable().optional(),
  dest_ip: z.string().nullable().optional(),
  file_hash: z.string().nullable().optional(),
  process_guid: z.string().nullable().optional(),
  usb_device_id: z.string().nullable().optional(),
  correlation_id: z.string().nullable().optional(),
  status: z.string().default('unknown'),
  summary_preview: z.string().default(''),
});
export type SecurityEvent = z.infer<typeof SecurityEventSchema>;

export const EventDetailSchema = SecurityEventSchema.extend({
  payload: z.record(z.string(), z.unknown()).default({}),
  features: z.record(z.string(), z.unknown()).default({}),
  risk: z.record(z.string(), z.unknown()).default({}),
  related_events: z.array(SecurityEventSchema).default([]),
});
export type EventDetail = z.infer<typeof EventDetailSchema>;

/**
 * Which store answered a telemetry query (audit L2 hot/cold routing): `postgres`, `clickhouse`, or `hybrid`
 * (ClickHouse for older data plus PostgreSQL for the hot window). `replication_lag_seconds` is the age of the oldest
 * row not yet replicated to ClickHouse (null when unknown).
 */
export const QueryRouteMetaSchema = z.object({
  backend: z.string().default('postgres'),
  replication_lag_seconds: z.number().nullable().optional(),
  route_reason: z.string().optional(),
  fallback: z.boolean().optional(),
  approximate: z.boolean().optional(),
  query_time_ms: z.number().optional(),
});
export type QueryRouteMeta = z.infer<typeof QueryRouteMetaSchema>;

export const EventSearchResponseSchema = z.object({
  items: z.array(SecurityEventSchema),
  pagination: z.object({
    next_cursor: z.string().nullable(),
    has_more: z.boolean(),
    snapshot: z.string(),
  }),
  meta: z.object({
    query_time_ms: z.number(),
    partial: z.boolean(),
    data_lag_ms: z.number(),
    snapshot_seq: z.number(),
    latest_seq: z.number(),
    watermark: z.string(),
    backend: z.string(),
    replication_lag_seconds: z.number().nullable().optional(),
    route_reason: z.string().optional(),
    fallback: z.boolean().optional(),
  }),
});
export type EventSearchResponse = z.infer<typeof EventSearchResponseSchema>;

/** GET /api/v1/events/tail: rows committed after `after_seq`, in ingest order. */
export const EventTailResponseSchema = z.object({
  items: z.array(SecurityEventSchema),
  last_seq: z.number().int().nonnegative(),
  has_more: z.boolean(),
  watermark: z.number().int().nonnegative(),
  meta: z
    .object({
      query_time_ms: z.number().default(0),
      data_lag_ms: z.number().default(0),
      backend: z.string().default('postgres'),
    })
    .default({ query_time_ms: 0, data_lag_ms: 0, backend: 'postgres' }),
});
export type EventTailResponse = z.infer<typeof EventTailResponseSchema>;

export const HistogramBucketSchema = z.object({
  timestamp: z.string(),
  count: z.number(),
});
export type HistogramBucket = z.infer<typeof HistogramBucketSchema>;

export const HistogramResponseSchema = z.object({
  interval: z.string(),
  start: z.string(),
  end: z.string(),
  total_events: z.number(),
  buckets: z.array(HistogramBucketSchema),
  meta: QueryRouteMetaSchema.optional(),
});
export type HistogramResponse = z.infer<typeof HistogramResponseSchema>;

export const FacetItemSchema = z.object({
  value: z.string(),
  count: z.number(),
});
export type FacetItem = z.infer<typeof FacetItemSchema>;

export const FacetsResponseSchema = z.object({
  event_types: z.array(FacetItemSchema).default([]),
  hostnames: z.array(FacetItemSchema).default([]),
  users: z.array(FacetItemSchema).default([]),
  statuses: z.array(FacetItemSchema).default([]),
  processes: z.array(FacetItemSchema).default([]),
  meta: QueryRouteMetaSchema.optional(),
});
export type FacetsResponse = z.infer<typeof FacetsResponseSchema>;

export const WatermarkResponseSchema = z.object({
  tenant_id: z.string(),
  watermark: z.string(),
  ingest_seq: z.number(),
  committed_seq: z.number().default(0),
  replicated_seq: z.number().default(0),
  backend: z.string().default('postgres'),
});
export type WatermarkResponse = z.infer<typeof WatermarkResponseSchema>;

export const EndpointSummarySchema = z.object({
  endpoint_id: z.string(),
  agent_id: z.string(),
  hostname: z.string(),
  user_name: z.string().default(''),
  status: z.enum(['online', 'offline']).or(z.string()),
  raw_status: z.string().default('unknown'),
  os_version: z.string().default(''),
  last_seen_at: z.string().default(''),
  risk_score: z.number().default(0),
  risk_level: z.string().default('LOW'),
  risk_summary: z.string().default(''),
});
export type EndpointSummary = z.infer<typeof EndpointSummarySchema>;

export const EndpointsResponseSchema = z.object({
  items: z.array(EndpointSummarySchema),
  summary: z.object({
    total: z.number(),
    online: z.number(),
    offline: z.number(),
  }),
});
export type EndpointsResponse = z.infer<typeof EndpointsResponseSchema>;

export const EndpointTimelineResponseSchema = EventSearchResponseSchema.extend({
  endpoint_id: z.string(),
});
export type EndpointTimelineResponse = z.infer<typeof EndpointTimelineResponseSchema>;

export const EndpointCollectorHealthSchema = z.object({
  collector: z.string(),
  status: z.string(),
  raw_status: z.string().default('unknown'),
  last_observed_at: z.string().default(''),
  error_message: z.string().nullable().optional(),
  capability: z.string().nullable().optional(),
  input_mode: z.string().nullable().optional(),
});
export type EndpointCollectorHealth = z.infer<typeof EndpointCollectorHealthSchema>;

export const EndpointSensorHealthResponseSchema = z.object({
  endpoint_id: z.string(),
  hostname: z.string().default(''),
  etw_active: z.boolean().default(false),
  dropped_events: z.number().default(0),
  hub_lagged_events: z.number().default(0),
  ioa_lagged_events: z.number().default(0),
  coverage_gap: z.boolean().default(false),
  last_gap_reason: z.string().nullable().optional(),
  last_etw_event_at: z.string().nullable().optional(),
  window_id: z.string().nullable().optional(),
  window_partial: z.boolean().default(false),
  window_gap_reasons: z.array(z.string()).default([]),
  collectors: z.array(EndpointCollectorHealthSchema).default([]),
});
export type EndpointSensorHealthResponse = z.infer<typeof EndpointSensorHealthResponseSchema>;

export const AlertItemSchema = z.object({
  alert_id: z.string(),
  payload_id: z.string().default(''),
  endpoint_id: z.string().default(''),
  hostname: z.string().default(''),
  user_name: z.string().default(''),
  severity: z.string(),
  risk_score: z.number().default(0),
  summary: z.string().default(''),
  status: z.string(),
  assignee: z.string().nullable().optional(),
  note: z.string().nullable().optional(),
  updated_by: z.string().nullable().optional(),
  created_at: z.string().default(''),
});
export type AlertItem = z.infer<typeof AlertItemSchema>;

export const AlertsResponseSchema = z.object({
  items: z.array(AlertItemSchema),
  counts: z.object({
    critical: z.number().default(0),
    high: z.number().default(0),
    medium: z.number().default(0),
    low: z.number().default(0),
    open: z.number().default(0),
  }),
});
export type AlertsResponse = z.infer<typeof AlertsResponseSchema>;

export const SavedViewSchema = z.object({
  view_id: z.string(),
  tenant_id: z.string(),
  analyst_id: z.string(),
  view_name: z.string(),
  filters: z.record(z.string(), z.unknown()).default({}),
  columns: z.array(z.unknown()).default([]),
  sort_config: z.record(z.string(), z.unknown()).default({}),
  time_config: z.record(z.string(), z.unknown()).default({}),
  is_shared: z.boolean().default(false),
  created_at: z.string().nullable().optional(),
  updated_at: z.string().nullable().optional(),
});
export type SavedView = z.infer<typeof SavedViewSchema>;

export const SavedViewsResponseSchema = z.object({
  items: z.array(SavedViewSchema),
});
export type SavedViewsResponse = z.infer<typeof SavedViewsResponseSchema>;

export const ExportCreateResponseSchema = z.object({
  export_id: z.string(),
  status: z.string(),
  format: z.string(),
  status_url: z.string(),
  max_rows: z.number().nullable().optional(),
  notice: z.string().nullable().optional(),
});
export type ExportCreateResponse = z.infer<typeof ExportCreateResponseSchema>;

export const ExportStatusResponseSchema = z.object({
  export_id: z.string(),
  tenant_id: z.string(),
  actor: z.string(),
  status: z.string(),
  format: z.string(),
  row_count: z.number(),
  error_message: z.string().nullable().optional(),
  created_at: z.string().nullable().optional(),
  completed_at: z.string().nullable().optional(),
  download_url: z.string().nullable().optional(),
  // Audit Phase X (smooth export)
  max_rows: z.number().nullable().optional(),
  include_payload: z.boolean().optional(),
  notice: z.string().nullable().optional(),
  truncated: z.boolean().optional(),
  backends: z.array(z.string()).optional(),
  file_size_bytes: z.number().nullable().optional(),
  expires_at: z.string().nullable().optional(),
  time_range: z
    .object({ start: z.string().nullable().optional(), end: z.string().nullable().optional() })
    .optional(),
});
export type ExportStatusResponse = z.infer<typeof ExportStatusResponseSchema>;

export const ExportListResponseSchema = z.object({
  items: z.array(ExportStatusResponseSchema),
  ttl_hours: z.number(),
  xlsx_max_rows: z.number(),
  max_rows: z.number(),
});
export type ExportListResponse = z.infer<typeof ExportListResponseSchema>;

// Audit E4: unified retention policy as reported by /api/v1/system/health -> retention.
export const RetentionRowSchema = z.object({
  key: z.string(),
  data: z.string(),
  postgres_days: z.number().nullable().optional(),
  clickhouse_days: z.number().nullable().optional(),
  critical_days: z.number().nullable().optional(),
  cold_days: z.number().nullable().optional(),
  cold_status: z.string().nullable().optional(),
  delete: z.string(),
  note: z.string().nullable().optional(),
});
export type RetentionRow = z.infer<typeof RetentionRowSchema>;

export const RetentionStatusSchema = z.object({
  rows: z.array(RetentionRowSchema).default([]),
  cold_tier: z.object({ active: z.boolean(), note: z.string() }).optional(),
  partition_slack_days: z.record(z.string(), z.number()).optional(),
  maintenance: z
    .object({
      enabled: z.boolean(),
      interval_seconds: z.number(),
      last_status: z.string().nullable().optional(),
      last_finished_at: z.union([z.string(), z.number()]).nullable().optional(),
      last_dropped_partitions: z.number().default(0),
      last_errors: z.array(z.string()).default([]),
    })
    .optional(),
  clickhouse_ttl: z
    .record(
      z.string(),
      z.object({
        expected: z.string().optional(),
        actual: z.string().nullable().optional(),
        matches: z.boolean().nullable().optional(),
      }),
    )
    .optional(),
  sources: z.record(z.string(), z.string()).optional(),
});
export type RetentionStatus = z.infer<typeof RetentionStatusSchema>;

export const SystemHealthResponseSchema = z.object({
  ok: z.boolean(),
  status: z.string(),
  checked_at: z.number(),
  telemetry_backend: z.string(),
  log_ingestion_enabled: z.boolean(),
  detection_pipeline_enabled: z.boolean(),
  databases: z.object({
    postgres: z.record(z.string(), z.unknown()),
    clickhouse: z.record(z.string(), z.unknown()),
    redis: z.record(z.string(), z.unknown()),
  }),
  ingestion: z.object({
    in_flight: z.number().default(0),
    committed_events_total: z.number().default(0),
    accepted_events_total: z.number().default(0),
    duplicate_events_total: z.number().default(0),
    rejected_batches_total: z.number().default(0),
    sequence_gaps_total: z.number().default(0),
    throttled_total: z.number().default(0),
    oldest_queued_seconds: z.number().default(0),
    pending_outbox: z.number().default(0),
    quarantined_outbox: z.number().default(0),
    dlq: z.object({
      files: z.number().default(0),
      bytes: z.number().default(0),
    }),
  }),
  resources: z.object({
    disk_used_percent: z.number().default(0),
    disk_free_bytes: z.number().default(0),
    ram_used_percent: z.number().nullable().optional(),
    queue_backend: z.string().default('none'),
  }),
  endpoints: z.object({
    total: z.number().default(0),
    online: z.number().default(0),
    offline: z.number().default(0),
  }),
  watermark: WatermarkResponseSchema,
  query_scheduler: z.object({
    global_budget: z.number(),
    global_active: z.number(),
    active_by_class: z.record(z.string(), z.number()),
    limits_by_class: z.record(z.string(), z.number()),
  }),
  // Older servers do not send it; an error object (e.g. {error: 'X'}) is tolerated and shown as unavailable.
  retention: z.object({ error: z.string() }).or(RetentionStatusSchema).optional().catch(undefined),
  alerts: z.array(z.string()).default([]),
});
export type SystemHealthResponse = z.infer<typeof SystemHealthResponseSchema>;

export const WSMessageSchema = z.object({
  version: z.number().default(1),
  type: z.enum([
    'telemetry.available',
    'alert.created',
    'alert.updated',
    'endpoint.status',
    'risk.updated',
    'system.health',
    'export.completed',
    'resync.required',
    'heartbeat',
  ]),
  sequence: z.number().int().nonnegative(),
  scope: z.string().default('tenant'),
  tenant_id: z.string().default(''),
  server_time: z.string().default(''),
  watermark: z.string().optional(),
  committed_events: z.number().optional(),
  nonce: z.string().optional(),
  reason: z.string().optional(),
  alert_id: z.string().optional(),
  export_id: z.string().optional(),
  status: z.string().optional(),
  endpoint_id: z.string().optional(),
  hostname: z.string().nullable().optional(),
  risk_score: z.number().nullable().optional(),
  risk_level: z.string().nullable().optional(),
  payload_id: z.string().nullable().optional(),
});
export type WSMessage = z.infer<typeof WSMessageSchema>;

export interface ReviewQueueItem {
  as_of_date: string;
  agent_id: string;
  username?: string;
  threat_probability?: number | null;
  anomaly_score?: number | null;
  observation_complete?: boolean;
  analyst_status?: string;
  analyst_note?: string | null;
  triaged_by?: string | null;
}

export interface ReviewQueueResponse {
  ok: boolean;
  as_of: string | null;
  count: number;
  queue: ReviewQueueItem[];
}
