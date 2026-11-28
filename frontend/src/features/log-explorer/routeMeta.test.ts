import { describe, expect, it } from 'vitest';
import { EventSearchResponseSchema, FacetsResponseSchema, HistogramResponseSchema } from '../../types/soc';
import { analyticsDelaySeconds, backendLabel } from './routeMeta';

describe('routeMeta (L2 backend badges)', () => {
  it('labels each backend', () => {
    expect(backendLabel('postgres')).toBe('PG');
    expect(backendLabel('clickhouse')).toBe('CH');
    expect(backendLabel('hybrid')).toBe('CH+PG');
    expect(backendLabel(undefined)).toBeNull();
  });

  it('reports a delay only for ClickHouse-served answers over 30 s', () => {
    expect(analyticsDelaySeconds([{ label: 'Rows', meta: { backend: 'postgres', replication_lag_seconds: 900 } }])).toBeNull();
    expect(analyticsDelaySeconds([{ label: 'Chart', meta: { backend: 'clickhouse', replication_lag_seconds: 30 } }])).toBeNull();
    expect(analyticsDelaySeconds([{ label: 'Chart', meta: { backend: 'hybrid', replication_lag_seconds: null } }])).toBeNull();
    expect(
      analyticsDelaySeconds([
        { label: 'Rows', meta: { backend: 'clickhouse', replication_lag_seconds: 31.4 } },
        { label: 'Chart', meta: { backend: 'hybrid', replication_lag_seconds: 95.6 } },
        { label: 'Facets', meta: undefined },
      ]),
    ).toBe(96);
  });

  it('parses responses with and without the new meta fields', () => {
    const hist = HistogramResponseSchema.parse({
      interval: '2h', start: 'a', end: 'b', total_events: 1, buckets: [],
      meta: { backend: 'hybrid', replication_lag_seconds: 4.2, route_reason: 'cold_plus_hot', fallback: false },
    });
    expect(hist.meta?.backend).toBe('hybrid');
    expect(HistogramResponseSchema.parse({ interval: '1m', start: 'a', end: 'b', total_events: 0, buckets: [] }).meta)
      .toBeUndefined();
    const facets = FacetsResponseSchema.parse({ meta: { backend: 'clickhouse', replication_lag_seconds: null, approximate: true } });
    expect(facets.meta?.approximate).toBe(true);
    const search = EventSearchResponseSchema.parse({
      items: [],
      pagination: { next_cursor: null, has_more: false, snapshot: 's' },
      meta: {
        query_time_ms: 1, partial: false, data_lag_ms: 0, snapshot_seq: 1, latest_seq: 1, watermark: 'commit-1',
        backend: 'clickhouse', replication_lag_seconds: 45, route_reason: 'cold_range', fallback: false,
      },
    });
    expect(search.meta.replication_lag_seconds).toBe(45);
  });
});
