import React, { useEffect, useRef, useState } from 'react';
import * as echarts from 'echarts';
import type { FacetItem, FacetsResponse } from '../../types/soc';
import { ENTERPRISE_FONT_FAMILY, FOCUS_RING_CLASS } from '../../styles/monochrome';
import { useDarkMode } from '../../utils/useDarkMode';

export interface CategoryBreakdownChartProps {
  facets: FacetsResponse | undefined;
  isLoading: boolean;
}

type BreakdownTab = 'event_types' | 'hostnames' | 'users';

const TAB_LABELS: Record<BreakdownTab, string> = {
  event_types: 'By Category',
  hostnames: 'By Endpoint',
  users: 'By User',
};

export const CategoryBreakdownChart: React.FC<CategoryBreakdownChartProps> = ({
  facets,
  isLoading,
}) => {
  const [tab, setTab] = useState<BreakdownTab>('event_types');
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const isDark = useDarkMode();

  const items: FacetItem[] = (facets?.[tab] ?? []).slice(0, 8);

  const hasItems = items.length > 0;

  useEffect(() => {
    const el = containerRef.current;
    if (!el || !hasItems) return;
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
  }, [hasItems]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart || !hasItems) return;

    const barColor = isDark ? '#7CC0B0' : '#344941';
    const labelColor = isDark ? '#A1A1AA' : '#475569';
    const gridColor = isDark ? '#27272A' : '#F1F5F9';
    const textColor = isDark ? '#F4F4F5' : '#0F172A';
    const tooltipBg = isDark ? '#1C1C1F' : '#FFFFFF';
    const tooltipBorder = isDark ? '#3F3F46' : '#CBD5E1';

    const reversed = [...items].reverse();

    chart.setOption(
      {
        animation: false,
        textStyle: { fontFamily: ENTERPRISE_FONT_FAMILY },
        grid: { left: 10, right: 24, top: 8, bottom: 16, containLabel: true },
        tooltip: {
          trigger: 'axis',
          axisPointer: { type: 'shadow' },
          backgroundColor: tooltipBg,
          borderColor: tooltipBorder,
          borderWidth: 1,
          textStyle: { color: textColor, fontSize: 11, fontFamily: ENTERPRISE_FONT_FAMILY },
        },
        xAxis: {
          type: 'value',
          minInterval: 1,
          splitLine: { lineStyle: { color: gridColor } },
          axisLabel: { color: labelColor, fontSize: 10 },
        },
        yAxis: {
          type: 'category',
          data: reversed.map((i) => i.value || 'unknown'),
          axisLine: { show: false },
          axisTick: { show: false },
          axisLabel: {
            color: textColor,
            fontSize: 10,
            width: 110,
            overflow: 'truncate',
          },
        },
        series: [
          {
            name: 'Events',
            type: 'bar',
            barMaxWidth: 14,
            itemStyle: { color: barColor, borderRadius: [0, 3, 3, 0] },
            data: reversed.map((i) => i.count),
          },
        ],
      },
      { notMerge: true },
    );
  }, [hasItems, isDark, items]);

  return (
    <div className="rounded-md border border-slate-200 bg-white px-4 py-3 shadow-xs">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2">
          <span className="font-semibold text-slate-900">Telemetry Distribution</span>
          {isLoading && <span className="text-[11px] text-slate-500">Updating…</span>}
        </div>
        <div className="inline-flex overflow-hidden rounded border border-slate-300 bg-white">
          {(Object.keys(TAB_LABELS) as BreakdownTab[]).map((key) => {
            const active = tab === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => setTab(key)}
                className={`px-2 py-0.5 text-[11px] font-medium transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
                  active
                    ? 'bg-violet-800 text-white'
                    : 'text-slate-700 hover:bg-violet-50 hover:text-violet-950'
                }`}
              >
                {TAB_LABELS[key]}
              </button>
            );
          })}
        </div>
      </div>

      {items.length === 0 ? (
        <div className="flex h-[156px] items-center justify-center text-xs text-slate-500">
          {isLoading ? 'Loading telemetry distribution…' : 'No telemetry events in the selected window.'}
        </div>
      ) : (
        <div
          ref={containerRef}
          aria-label={`Event distribution ${TAB_LABELS[tab].toLowerCase()}`}
          className="h-[156px] w-full"
        />
      )}
    </div>
  );
};
