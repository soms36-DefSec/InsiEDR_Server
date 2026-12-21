import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import { ENTERPRISE_FONT_FAMILY } from '../../styles/monochrome';
import { useDarkMode } from '../../utils/useDarkMode';

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  open: number;
}

export interface SeverityChartProps {
  counts: SeverityCounts;
  isLoading: boolean;
  error?: Error | null;
}

export const SeverityChart: React.FC<SeverityChartProps> = ({
  counts,
  isLoading,
  error,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const isDark = useDarkMode();

  const total = counts.critical + counts.high + counts.medium + counts.low;

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const chart = echarts.init(el, undefined, { renderer: 'svg' });
    chartRef.current = chart;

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
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;

    const textColor = isDark ? '#F4F4F5' : '#0F172A';
    const labelColor = isDark ? '#A1A1AA' : '#475569';
    const gridColor = isDark ? '#27272A' : '#F1F5F9';
    const tooltipBg = isDark ? '#1C1C1F' : '#FFFFFF';
    const tooltipBorder = isDark ? '#3F3F46' : '#CBD5E1';

    const criticalColor = isDark ? '#FB7185' : '#BE123C';
    const highColor = isDark ? '#FCD34D' : '#B45309';
    const mediumColor = isDark ? '#7CC0B0' : '#45695F';
    const lowColor = isDark ? '#71717A' : '#94A3B8';

    chart.setOption(
      {
        animation: false,
        textStyle: { fontFamily: ENTERPRISE_FONT_FAMILY },
        grid: { left: 36, right: 16, top: 18, bottom: 26 },
        tooltip: {
          trigger: 'axis',
          axisPointer: { type: 'shadow' },
          backgroundColor: tooltipBg,
          borderColor: tooltipBorder,
          borderWidth: 1,
          textStyle: { color: textColor, fontSize: 11, fontFamily: ENTERPRISE_FONT_FAMILY },
        },
        xAxis: {
          type: 'category',
          data: ['Critical', 'High', 'Medium', 'Low'],
          axisLine: { lineStyle: { color: gridColor } },
          axisTick: { show: false },
          axisLabel: { color: textColor, fontSize: 11, fontWeight: 500 },
        },
        yAxis: {
          type: 'value',
          minInterval: 1,
          splitLine: { lineStyle: { color: gridColor } },
          axisLabel: { color: labelColor, fontSize: 10 },
        },
        series: [
          {
            name: 'Alerts',
            type: 'bar',
            barMaxWidth: 42,
            itemStyle: { borderRadius: [4, 4, 0, 0] },
            data: [
              { value: counts.critical, itemStyle: { color: criticalColor } },
              { value: counts.high, itemStyle: { color: highColor } },
              { value: counts.medium, itemStyle: { color: mediumColor } },
              { value: counts.low, itemStyle: { color: lowColor } },
            ],
          },
        ],
      },
      { notMerge: true },
    );
  }, [counts.critical, counts.high, counts.low, counts.medium, isDark]);

  return (
    <div className="rounded-md border border-slate-200 bg-white px-4 py-3 shadow-xs">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2">
          <span className="font-semibold text-slate-900">Severity Distribution</span>
          <span className="rounded border border-slate-300 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] text-slate-700 tabular-nums">
            {total.toLocaleString()} alerts · {counts.open.toLocaleString()} open
          </span>
        </div>
        {isLoading && <span className="text-[11px] text-slate-500">Updating…</span>}
      </div>

      {error ? (
        <div className="flex h-[156px] items-center justify-center text-xs text-rose-700">
          Severity summary unavailable: {error.message}
        </div>
      ) : (
        <div
          ref={containerRef}
          aria-label="Alert count by severity: Critical, High, Medium, Low"
          className="h-[156px] w-full"
        />
      )}

      <div className="mt-2 grid grid-cols-4 gap-2 border-t border-slate-200 pt-2 text-[11px]">
        <div className="flex items-center justify-between">
          <span className="text-rose-700 font-medium">Critical</span>
          <span className="font-mono font-semibold text-slate-900 tabular-nums">{counts.critical}</span>
        </div>
        <div className="flex items-center justify-between">
          <span className="text-amber-800 font-medium">High</span>
          <span className="font-mono font-semibold text-slate-900 tabular-nums">{counts.high}</span>
        </div>
        <div className="flex items-center justify-between">
          <span className="text-violet-800 font-medium">Medium</span>
          <span className="font-mono font-semibold text-slate-900 tabular-nums">{counts.medium}</span>
        </div>
        <div className="flex items-center justify-between">
          <span className="text-slate-600 font-medium">Low</span>
          <span className="font-mono font-semibold text-slate-900 tabular-nums">{counts.low}</span>
        </div>
      </div>
    </div>
  );
};
