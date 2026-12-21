import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import { ENTERPRISE_FONT_FAMILY } from '../../styles/monochrome';
import { useDarkMode } from '../../utils/useDarkMode';

export interface FleetStatusChartProps {
  total: number;
  online: number;
  offline: number;
  isLoading: boolean;
}

export const FleetStatusChart: React.FC<FleetStatusChartProps> = ({
  total,
  online,
  offline,
  isLoading,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const isDark = useDarkMode();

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

    const onlineColor = isDark ? '#7CC0B0' : '#258879';
    const offlineColor = isDark ? '#52525B' : '#CBD5E1';
    const textColor = isDark ? '#F4F4F5' : '#0F172A';
    const mutedColor = isDark ? '#A1A1AA' : '#64748B';
    const borderColor = isDark ? '#161618' : '#FFFFFF';
    const tooltipBg = isDark ? '#1C1C1F' : '#FFFFFF';
    const tooltipBorder = isDark ? '#3F3F46' : '#CBD5E1';

    chart.setOption(
      {
        animation: false,
        textStyle: { fontFamily: ENTERPRISE_FONT_FAMILY },
        tooltip: {
          trigger: 'item',
          backgroundColor: tooltipBg,
          borderColor: tooltipBorder,
          borderWidth: 1,
          textStyle: { color: textColor, fontSize: 11, fontFamily: ENTERPRISE_FONT_FAMILY },
          formatter: '{b}: <b>{c}</b> ({d}%)',
        },
        series: [
          {
            name: 'Endpoint Status',
            type: 'pie',
            radius: ['58%', '82%'],
            center: ['50%', '50%'],
            avoidLabelOverlap: false,
            itemStyle: {
              borderRadius: 3,
              borderColor,
              borderWidth: 2,
            },
            label: {
              show: true,
              position: 'center',
              formatter: () => `{total|${total}}\n{lbl|Total PCs}`,
              rich: {
                total: {
                  fontSize: 22,
                  fontWeight: 600,
                  color: textColor,
                  lineHeight: 26,
                  fontFamily: ENTERPRISE_FONT_FAMILY,
                },
                lbl: {
                  fontSize: 11,
                  color: mutedColor,
                  lineHeight: 14,
                  fontFamily: ENTERPRISE_FONT_FAMILY,
                },
              },
            },
            labelLine: { show: false },
            data:
              total > 0
                ? [
                    { value: online, name: 'Online', itemStyle: { color: onlineColor } },
                    { value: offline, name: 'Offline', itemStyle: { color: offlineColor } },
                  ]
                : [{ value: 1, name: 'No endpoints', itemStyle: { color: offlineColor } }],
          },
        ],
      },
      { notMerge: true },
    );
  }, [isDark, offline, online, total]);

  const onlinePct = total > 0 ? Math.round((online / total) * 100) : 0;

  return (
    <div className="rounded-md border border-slate-200 bg-white px-4 py-3 shadow-xs">
      <div className="mb-2 flex items-center justify-between gap-2 text-xs">
        <span className="font-semibold text-slate-900">Fleet Connectivity</span>
        {isLoading && <span className="text-[11px] text-slate-500">Updating…</span>}
      </div>

      <div ref={containerRef} aria-label="Endpoint online vs offline distribution" className="h-[156px] w-full" />

      <div className="mt-2 grid grid-cols-2 gap-2 border-t border-slate-200 pt-2 text-xs">
        <div className="flex items-center justify-between">
          <span className="inline-flex items-center gap-1.5 text-slate-600">
            <span className="h-2 w-2 rounded-full bg-emerald-600" aria-hidden="true" />
            Online
          </span>
          <span className="font-mono font-semibold text-slate-900 tabular-nums">
            {online} ({onlinePct}%)
          </span>
        </div>
        <div className="flex items-center justify-between">
          <span className="inline-flex items-center gap-1.5 text-slate-600">
            <span className="h-2 w-2 rounded-full bg-slate-300" aria-hidden="true" />
            Offline
          </span>
          <span className="font-mono font-semibold text-slate-900 tabular-nums">
            {offline} ({total > 0 ? 100 - onlinePct : 0}%)
          </span>
        </div>
      </div>
    </div>
  );
};
