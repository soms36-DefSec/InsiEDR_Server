/**
 * Helpers for the toolbar's backend badges (audit L2 hot/cold routing).
 *
 * Rows, the timeline histogram and the facets may each be answered by PostgreSQL ("PG"), ClickHouse ("CH") or
 * both ("CH+PG": ClickHouse for older data, PostgreSQL for the hot window). ClickHouse is an asynchronous replica,
 * so a ClickHouse-served answer with a replication lag above the threshold gets an "analytics delayed" badge.
 */

export const ANALYTICS_DELAY_THRESHOLD_SECONDS = 30;

export interface RouteMetaLike {
  backend?: string | null;
  replication_lag_seconds?: number | null;
}

export interface RouteSource {
  /** Short name of the dashboard part, e.g. "Rows" or "Chart". */
  label: string;
  meta?: RouteMetaLike | null;
}

export function backendLabel(backend: string | null | undefined): string | null {
  switch (backend) {
    case 'postgres':
      return 'PG';
    case 'clickhouse':
      return 'CH';
    case 'hybrid':
      return 'CH+PG';
    default:
      return null;
  }
}

export function servedByClickHouse(backend: string | null | undefined): boolean {
  return backend === 'clickhouse' || backend === 'hybrid';
}

/** Largest replication lag (whole seconds) among ClickHouse-served sources above the threshold, else null. */
export function analyticsDelaySeconds(
  sources: RouteSource[],
  threshold: number = ANALYTICS_DELAY_THRESHOLD_SECONDS,
): number | null {
  let worst: number | null = null;
  for (const { meta } of sources) {
    if (!meta || !servedByClickHouse(meta.backend)) continue;
    const lag = meta.replication_lag_seconds;
    if (typeof lag !== 'number' || !Number.isFinite(lag) || lag <= threshold) continue;
    worst = worst === null ? lag : Math.max(worst, lag);
  }
  return worst === null ? null : Math.round(worst);
}
