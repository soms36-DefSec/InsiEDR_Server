import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as echarts from 'echarts';
import { RotateCcw, ScanSearch } from 'lucide-react';
import type { HistogramBucket, HistogramResponse } from '../../types/soc';
import { ENTERPRISE_FONT_FAMILY, FOCUS_RING_CLASS, VIOLET_THEME } from '../../styles/monochrome';
import { formatDateTime } from '../../utils/formatters';
import { isRateLimitError } from '../../services/api.client';
import { useDarkMode } from '../../utils/useDarkMode';

const CHART_LIGHT = {
  line: '#33434D', point: '#FFFFFF', muted: '#64748B', label: '#475569', axis: '#CBD5E1',
  grid: '#F1F5F9', panel: '#FFFFFF', text: '#0F172A', heading: '#17232A', warn: '#B45309', alert: '#BE123C',
  area: ['rgba(51, 127, 119, 0.28)', 'rgba(51, 127, 119, 0)'],
};
const CHART_DARK: typeof CHART_LIGHT = {
  line: '#7CC0B0', point: '#161618', muted: '#85858F', label: '#A1A1AA', axis: '#3F3F46',
  grid: '#27272A', panel: '#1C1C1F', text: '#F4F4F5', heading: '#B9E6DB', warn: '#FCD34D', alert: '#FDA4AF',
  area: ['rgba(124, 192, 176, 0.32)', 'rgba(124, 192, 176, 0)'],
};

export interface EventTimelineProps {
  histogram: HistogramResponse | undefined;
  isLoading: boolean;
  error?: Error | null;
  onSelectBucketRange?: (startIso: string, endIso: string) => void;
}

function escapeHtml(raw: string): string {
  return raw
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function normalizeMinuteBuckets(histogram: HistogramResponse | undefined): HistogramBucket[] {
  const raw = histogram?.buckets || [];
  if (!histogram || histogram.interval !== '1m') return raw;
  const startMs = histogram.start ? new Date(histogram.start).getTime() : NaN;
  const endMs = histogram.end ? new Date(histogram.end).getTime() : NaN;
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) return raw;

  const spanMinutes = Math.round((endMs - startMs) / 60_000);
  if (spanMinutes <= 0 || spanMinutes > 120) return raw;

  const lookup = new Map<number, number>();
  for (const b of raw) {
    const ms = new Date(b.timestamp).getTime();
    if (Number.isFinite(ms)) {
      const floored = Math.floor(ms / 60_000) * 60_000;
      lookup.set(floored, (lookup.get(floored) ?? 0) + b.count);
    }
  }

  const firstMin = Math.floor(startMs / 60_000) * 60_000;
  const lastMin = Math.floor(endMs / 60_000) * 60_000;
  const out: HistogramBucket[] = [];
  for (let t = firstMin; t <= lastMin; t += 60_000) {
    out.push({
      timestamp: new Date(t).toISOString(),
      count: lookup.get(t) ?? 0,
    });
  }
  return out;
}

export const EventTimeline: React.FC<EventTimelineProps> = ({
  histogram,
  isLoading,
  error,
  onSelectBucketRange,
}) => {
  const chartContainerRef = useRef<HTMLDivElement | null>(null);
  const chartInstanceRef = useRef<echarts.ECharts | null>(null);
  const [brushActive, setBrushActive] = useState(false);
  const colors = useDarkMode() ? CHART_DARK : CHART_LIGHT;
  const [isZoomed, setIsZoomed] = useState(false);

  const buckets = useMemo(() => normalizeMinuteBuckets(histogram), [histogram]);

  const stats = useMemo(() => {
    const counts = buckets.map((b) => b.count);
    const total = counts.reduce((acc, c) => acc + c, 0);
    const maxCount = counts.length > 0 ? Math.max(...counts) : 0;
    const mean = counts.length > 0 ? total / counts.length : 0;
    const variance =
      counts.length > 0
        ? counts.reduce((acc, c) => acc + (c - mean) ** 2, 0) / counts.length
        : 0;
    const stdDev = Math.sqrt(variance);
    const anomalyThreshold =
      counts.length >= 3 && maxCount > 0 ? Math.max(mean + 2 * stdDev, mean * 1.8) : Infinity;
    const anomalyCount = counts.filter((c) => c > 0 && c >= anomalyThreshold).length;
    return { total, maxCount, mean, anomalyThreshold, anomalyCount };
  }, [buckets]);

  useEffect(() => {
    const el = chartContainerRef.current;
    if (!el) return;

    const chart = echarts.init(el, undefined, { renderer: 'svg' });
    chartInstanceRef.current = chart;

    const handleResize = () => chart.resize();
    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      observer = new ResizeObserver(handleResize);
      observer.observe(el);
    }
    window.addEventListener('resize', handleResize);

    return () => {
      observer?.disconnect();
      window.removeEventListener('resize', handleResize);
      chart.dispose();
      chartInstanceRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartInstanceRef.current;
    if (!chart) return;

    const totalEvents = histogram?.total_events || stats.total || 1;
    const markLines: Array<Record<string, unknown>> = [];
    if (buckets.length >= 2 && stats.mean > 0) {
      markLines.push({
        yAxis: Math.round(stats.mean * 10) / 10,
        name: 'Baseline',
        lineStyle: { color: colors.muted, type: 'dashed', width: 1 },
        label: {
          formatter: `Baseline: ${stats.mean.toFixed(1)}`,
          position: 'insideEndTop',
          color: colors.label,
          fontSize: 10,
        },
      });
    }
    if (Number.isFinite(stats.anomalyThreshold) && stats.anomalyThreshold > 0) {
      markLines.push({
        yAxis: Math.round(stats.anomalyThreshold * 10) / 10,
        name: 'Anomaly Threshold',
        lineStyle: { color: VIOLET_THEME.amber, type: 'dotted', width: 1.5 },
        label: {
          formatter: `Spike >${Math.ceil(stats.anomalyThreshold)}`,
          position: 'insideStartTop',
          color: colors.warn,
          fontSize: 10,
        },
      });
    }

    const seriesData = buckets.map((b) => {
      const isAnomaly = b.count > 0 && b.count >= stats.anomalyThreshold;
      return {
        value: b.count,
        itemStyle: isAnomaly
          ? { color: VIOLET_THEME.crimson, borderColor: colors.point, borderWidth: 1.5 }
          : { color: colors.line, borderColor: colors.point, borderWidth: 1 },
        symbolSize: isAnomaly ? 7 : 4,
      };
    });

    chart.setOption(
      {
        animation: false,
        textStyle: { fontFamily: ENTERPRISE_FONT_FAMILY },
        grid: { left: 42, right: 16, top: 20, bottom: 26 },
        toolbox: { show: false },
        brush: {
          xAxisIndex: 0,
          brushType: 'lineX',
          brushMode: 'single',
          throttleType: 'debounce',
          throttleDelay: 120,
          brushStyle: {
            borderWidth: 1,
            color: colors.area[0],
            borderColor: colors.line,
          },
        },
        dataZoom: [
          {
            type: 'inside',
            xAxisIndex: 0,
            filterMode: 'none',
            zoomOnMouseWheel: true,
            moveOnMouseMove: false,
          },
        ],
        tooltip: {
          trigger: 'axis',
          backgroundColor: colors.panel,
          borderColor: colors.line,
          borderWidth: 1,
          textStyle: { color: colors.text, fontSize: 11, fontFamily: ENTERPRISE_FONT_FAMILY },
          axisPointer: {
            type: 'line',
            lineStyle: { color: VIOLET_THEME.focus, width: 1, type: 'dashed' },
          },
          formatter: (params: unknown) => {
            const arr = Array.isArray(params) ? params : [params];
            const item = arr[0] as { dataIndex?: number } | undefined;
            const idx = item?.dataIndex ?? -1;
            const bucket = idx >= 0 ? buckets[idx] : undefined;
            if (!bucket) return '';
            const sharePct = ((bucket.count / totalEvents) * 100).toFixed(1);
            const isAnomalous = bucket.count > 0 && bucket.count >= stats.anomalyThreshold;
            const deltaPct =
              stats.mean > 0 ? (((bucket.count - stats.mean) / stats.mean) * 100).toFixed(0) : null;
            return [
              `<div style="font-weight:600;color:${colors.heading};margin-bottom:4px;">${escapeHtml(formatDateTime(bucket.timestamp))}</div>`,
              `<div>Events: <b>${bucket.count.toLocaleString()}</b> (${sharePct}% of window)</div>`,
              stats.mean > 0
                ? `<div style="color:${colors.label};">Baseline mean: ${stats.mean.toFixed(1)}${deltaPct !== null ? ` (${Number(deltaPct) >= 0 ? '+' : ''}${deltaPct}%)` : ''}</div>`
                : '',
              isAnomalous
                ? `<div style="margin-top:3px;color:${colors.alert};font-weight:600;">&#9679; Baseline anomaly spike</div>`
                : '',
            ].join('');
          },
        },
        xAxis: {
          type: 'category',
          boundaryGap: false,
          data: buckets.map((b) =>
            b.timestamp.length >= 16 ? b.timestamp.slice(11, 16) : b.timestamp,
          ),
          axisLine: { lineStyle: { color: colors.axis } },
          axisLabel: { color: colors.label, fontSize: 10 },
        },
        yAxis: {
          type: 'value',
          minInterval: 1,
          splitLine: { lineStyle: { color: colors.grid } },
          axisLabel: { color: colors.label, fontSize: 10 },
        },
        series: [
          {
            name: 'Events',
            type: 'line',
            smooth: 0.25,
            showSymbol: buckets.length <= 64,
            symbol: 'circle',
            lineStyle: {
              color: colors.line,
              width: 2,
            },
            areaStyle: {
              color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
                { offset: 0, color: colors.area[0] },
                { offset: 1, color: colors.area[1] },
              ]),
            },
            markLine:
              markLines.length > 0
                ? {
                    silent: true,
                    symbol: 'none',
                    data: markLines,
                  }
                : undefined,
            markPoint:
              stats.maxCount > 0
                ? {
                    symbolSize: 34,
                    itemStyle: {
                      color:
                        stats.anomalyCount > 0 ? VIOLET_THEME.crimson : VIOLET_THEME.primary,
                    },
                    label: { color: '#FFFFFF', fontSize: 9, fontWeight: 600 },
                    data: [{ type: 'max', name: 'Peak' }],
                  }
                : undefined,
            data: seriesData,
          },
        ],
      },
      { notMerge: true },
    );

    chart.off('click');
    chart.off('brushEnd');
    chart.off('dataZoom');

    chart.on('dataZoom', (evt: unknown) => {
      const ev = evt as { start?: number; end?: number; batch?: Array<{ start?: number; end?: number }> };
      const s = ev.batch?.[0]?.start ?? ev.start ?? 0;
      const e = ev.batch?.[0]?.end ?? ev.end ?? 100;
      setIsZoomed(s > 0.5 || e < 99.5);
    });

    if (onSelectBucketRange && buckets.length > 0) {
      chart.on('click', (params: { dataIndex?: number }) => {
        const idx = params.dataIndex;
        if (idx === undefined || idx < 0 || idx >= buckets.length) return;
        const start = buckets[idx].timestamp;
        const end =
          idx + 1 < buckets.length
            ? buckets[idx + 1].timestamp
            : new Date(new Date(start).getTime() + 60_000).toISOString();
        onSelectBucketRange(start, end);
      });

      chart.on('brushEnd', (evt: unknown) => {
        const e = evt as {
          areas?: Array<{ coordRange?: [number, number] }>;
        };
        const range = e.areas?.[0]?.coordRange;
        if (!range) return;
        const startIdx = Math.max(0, Math.min(buckets.length - 1, Math.floor(range[0])));
        const endIdx = Math.max(startIdx, Math.min(buckets.length - 1, Math.ceil(range[1])));
        if (endIdx < startIdx) return;
        const startIso = buckets[startIdx].timestamp;
        const endIso =
          endIdx + 1 < buckets.length
            ? buckets[endIdx + 1].timestamp
            : new Date(new Date(buckets[endIdx].timestamp).getTime() + 60_000).toISOString();
        chart.dispatchAction({ type: 'brush', areas: [] });
        setBrushActive(false);
        chart.dispatchAction({ type: 'takeGlobalCursor', key: 'brush', brushOption: false });
        onSelectBucketRange(startIso, endIso);
      });
    }
  }, [buckets, colors, histogram, onSelectBucketRange, stats]);

  const toggleBrushMode = () => {
    const chart = chartInstanceRef.current;
    if (!chart) return;
    const next = !brushActive;
    setBrushActive(next);
    if (next) {
      chart.dispatchAction({
        type: 'takeGlobalCursor',
        key: 'brush',
        brushOption: { brushType: 'lineX', brushMode: 'single' },
      });
    } else {
      chart.dispatchAction({ type: 'brush', areas: [] });
      chart.dispatchAction({ type: 'takeGlobalCursor', key: 'brush', brushOption: false });
    }
  };

  const resetZoom = () => {
    const chart = chartInstanceRef.current;
    if (!chart) return;
    chart.dispatchAction({ type: 'dataZoom', start: 0, end: 100 });
    setIsZoomed(false);
  };

  const visibleError = error && !isRateLimitError(error) ? error : null;

  return (
    <div className="rounded-md border border-slate-200 bg-white px-4 py-3 shadow-xs">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="font-semibold text-slate-900">Event Activity Histogram</span>
          {histogram && (
            <span className="rounded border border-violet-200 bg-violet-50 px-2 py-0.5 font-mono text-[11px] font-medium text-violet-900 tabular-nums">
              {histogram.total_events.toLocaleString()} events · {histogram.interval} buckets
            </span>
          )}
          {stats.maxCount > 0 && (
            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
              Peak {stats.maxCount.toLocaleString()} · Baseline {stats.mean.toFixed(1)}
            </span>
          )}
          {stats.anomalyCount > 0 && (
            <span className="rounded border border-rose-300 bg-rose-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-800 tabular-nums">
              {stats.anomalyCount} spike{stats.anomalyCount === 1 ? '' : 's'}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          {isLoading && <span className="text-[11px] text-slate-500">Updating…</span>}
          {visibleError && (
            <span role="status" className="text-[11px] font-medium text-rose-700">
              Histogram unavailable
            </span>
          )}
          {onSelectBucketRange && buckets.length > 0 && (
            <button
              type="button"
              onClick={toggleBrushMode}
              aria-pressed={brushActive}
              title="Drag across chart to zoom into a custom time range"
              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
                brushActive
                  ? 'border-violet-800 bg-violet-800 text-white'
                  : 'border-slate-300 bg-white text-slate-700 hover:border-violet-400 hover:bg-violet-50'
              }`}
            >
              <ScanSearch className="h-3 w-3" aria-hidden="true" />
              <span>{brushActive ? 'Drag to select range' : 'Brush zoom'}</span>
            </button>
          )}
          {isZoomed && (
            <button
              type="button"
              onClick={resetZoom}
              className={`inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:border-violet-400 hover:bg-violet-50 cursor-pointer ${FOCUS_RING_CLASS}`}
            >
              <RotateCcw className="h-3 w-3" aria-hidden="true" />
              <span>Reset zoom</span>
            </button>
          )}
        </div>
      </div>
      <div
        ref={chartContainerRef}
        aria-label="Telemetry event count over time"
        className="h-[156px] w-full"
      />
    </div>
  );
};
