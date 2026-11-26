import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import type { HistogramResponse } from './event.types';

export interface EventTimelineProps {
  histogram?: HistogramResponse;
  isLoading: boolean;
  error?: Error | null;
}

function formatBucketLabel(ts: string): string {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleTimeString('en-US', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

export const EventTimeline: React.FC<EventTimelineProps> = ({
  histogram,
  isLoading,
  error,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    let instance: echarts.ECharts | null = null;
    try {
      instance = echarts.init(el);
      chartRef.current = instance;
    } catch {
      return;
    }

    const observer =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(() => {
            instance?.resize();
          })
        : null;
    observer?.observe(el);

    return () => {
      observer?.disconnect();
      instance?.dispose();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;
    const buckets = histogram?.buckets || [];
    const labels = buckets.map((b) => formatBucketLabel(b.timestamp));
    const counts = buckets.map((b) => b.count);

    chart.setOption({
      animation: false,
      grid: { top: 14, right: 16, bottom: 24, left: 48 },
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
      },
      xAxis: {
        type: 'category',
        data: labels,
        axisLine: { lineStyle: { color: '#cbd5e1' } },
        axisLabel: { color: '#64748b', fontSize: 11 },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        splitLine: { lineStyle: { color: '#f1f5f9' } },
        axisLabel: { color: '#64748b', fontSize: 11 },
      },
      series: [
        {
          name: 'Events',
          type: 'bar',
          data: counts,
          itemStyle: {
            color: '#2563eb',
            borderRadius: [3, 3, 0, 0],
          },
          barMaxWidth: 28,
        },
      ],
    });
  }, [histogram]);

  return (
    <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
      <div className="mb-1.5 flex items-center justify-between text-xs">
        <span className="font-semibold text-slate-800">
          Activity Histogram
          {histogram?.interval ? (
            <span className="ml-2 font-mono font-normal text-slate-500">
              interval {histogram.interval}
            </span>
          ) : null}
        </span>
        <span className="font-mono text-slate-500">
          {error
            ? 'Histogram unavailable'
            : isLoading
              ? 'Loading timeline…'
              : `${(histogram?.total_events ?? 0).toLocaleString()} events in window`}
        </span>
      </div>
      <div
        ref={containerRef}
        className="h-32 w-full"
        aria-label="Event activity histogram"
        data-testid="event-histogram"
      />
    </div>
  );
};
