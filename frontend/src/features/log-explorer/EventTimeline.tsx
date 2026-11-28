import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import type { HistogramResponse } from '../../types/soc';
import { formatDateTime } from '../../utils/formatters';

export interface EventTimelineProps {
  histogram: HistogramResponse | undefined;
  isLoading: boolean;
  error?: Error | null;
  onSelectBucketRange?: (startIso: string, endIso: string) => void;
}

export const EventTimeline: React.FC<EventTimelineProps> = ({
  histogram,
  isLoading,
  error,
  onSelectBucketRange,
}) => {
  const chartContainerRef = useRef<HTMLDivElement | null>(null);
  const chartInstanceRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    const el = chartContainerRef.current;
    if (!el) return;

    const chart = echarts.init(el);
    chartInstanceRef.current = chart;

    const handleResize = () => chart.resize();
    window.addEventListener('resize', handleResize);

    return () => {
      window.removeEventListener('resize', handleResize);
      chart.dispose();
      chartInstanceRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartInstanceRef.current;
    if (!chart) return;

    const buckets = histogram?.buckets || [];
    chart.setOption({
      animation: false,
      grid: { left: 38, right: 12, top: 10, bottom: 22 },
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#ffffff',
        borderColor: '#000000',
        borderWidth: 1,
        textStyle: { color: '#000000', fontSize: 11 },
        formatter: (params: unknown) => {
          const arr = Array.isArray(params) ? params : [params];
          const item = arr[0] as { dataIndex?: number; value?: number } | undefined;
          const idx = item?.dataIndex ?? -1;
          const bucket = idx >= 0 ? buckets[idx] : undefined;
          if (!bucket) return '';
          return `${formatDateTime(bucket.timestamp)}<br/>Events: <b>${bucket.count.toLocaleString()}</b>`;
        },
      },
      xAxis: {
        type: 'category',
        data: buckets.map((b) =>
          b.timestamp.length >= 16 ? b.timestamp.slice(11, 16) : b.timestamp,
        ),
        axisLine: { lineStyle: { color: '#d4d4d4' } },
        axisLabel: { color: '#525252', fontSize: 10 },
      },
      yAxis: {
        type: 'value',
        splitLine: { lineStyle: { color: '#e5e5e5' } },
        axisLabel: { color: '#525252', fontSize: 10 },
      },
      series: [
        {
          type: 'bar',
          data: buckets.map((b) => b.count),
          itemStyle: {
            color: '#000000',
            borderRadius: [1, 1, 0, 0],
          },
          emphasis: {
            itemStyle: {
              color: '#525252',
            },
          },
          barMaxWidth: 18,
        },
      ],
    });

    chart.off('click');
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
    }
  }, [histogram, onSelectBucketRange]);

  return (
    <div className="rounded-md border border-neutral-200 bg-white px-4 py-2.5">
      <div className="mb-1.5 flex items-center justify-between text-xs">
        <div className="flex items-center gap-2">
          <span className="font-semibold text-black">Event Histogram</span>
          <span className="font-mono text-[11px] text-neutral-600 tabular-nums">
            {histogram ? `${histogram.total_events.toLocaleString()} events · ${histogram.interval}` : ''}
          </span>
        </div>
        {isLoading && <span className="text-[11px] text-neutral-600">Updating…</span>}
        {error && (
          <span role="status" className="text-[11px] font-medium text-black">
            Histogram unavailable
          </span>
        )}
      </div>
      <div
        ref={chartContainerRef}
        aria-label="Telemetry event count over time"
        className="h-[104px] w-full"
      />
    </div>
  );
};
