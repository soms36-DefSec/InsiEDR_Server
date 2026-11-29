import React, { useEffect, useMemo, useRef } from 'react';
import * as echarts from 'echarts';
import { Card } from '../../components/ui/Card';
import { ENTERPRISE_FONT_FAMILY, VIOLET_THEME } from '../../styles/monochrome';
import { formatScore } from '../../utils/formatters';
import {
  computeDomainAverages,
  computeVelocityBuckets,
  type RiskEventRecord,
} from './socMatrix.utils';

export interface DomainAnomalyChartsProps {
  riskCounts: { critical: number; high: number; medium: number; low: number };
  riskEvents: RiskEventRecord[];
}

function escapeHtml(raw: string): string {
  return raw
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function useEChart(
  option: echarts.EChartsCoreOption,
): React.RefObject<HTMLDivElement | null> {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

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
    chartRef.current?.setOption(option, { notMerge: true });
  }, [option]);

  return containerRef;
}

const TIER_COLORS = {
  CRITICAL: VIOLET_THEME.crimson,
  HIGH: VIOLET_THEME.amber,
  MEDIUM: VIOLET_THEME.primary,
  LOW: '#94A3B8',
} as const;

export const DomainAnomalyCharts: React.FC<DomainAnomalyChartsProps> = ({
  riskCounts,
  riskEvents,
}) => {
  const domainAverages = useMemo(() => computeDomainAverages(riskEvents), [riskEvents]);
  const velocityBuckets = useMemo(() => computeVelocityBuckets(riskEvents), [riskEvents]);

  const totalNodes =
    (riskCounts.critical || 0) +
    (riskCounts.high || 0) +
    (riskCounts.medium || 0) +
    (riskCounts.low || 0);

  const severityRows = useMemo(
    () => [
      { name: 'Critical', value: riskCounts.critical || 0, color: TIER_COLORS.CRITICAL },
      { name: 'High', value: riskCounts.high || 0, color: TIER_COLORS.HIGH },
      { name: 'Medium', value: riskCounts.medium || 0, color: TIER_COLORS.MEDIUM },
      { name: 'Low', value: riskCounts.low || 0, color: TIER_COLORS.LOW },
    ],
    [riskCounts],
  );

  // 1. Normalized Multi-Domain Radar Chart (Dark Violet)
  const radarOption = useMemo<echarts.EChartsCoreOption>(() => {
    const values = domainAverages.map((d) =>
      d.score === null ? 0 : Math.min(100, Math.max(0, Math.round(d.score * 10) / 10)),
    );
    return {
      animation: false,
      textStyle: { fontFamily: ENTERPRISE_FONT_FAMILY, color: '#334155' },
      tooltip: {
        trigger: 'item',
        backgroundColor: '#FFFFFF',
        borderColor: VIOLET_THEME.primary,
        borderWidth: 1,
        textStyle: { color: '#0F172A', fontSize: 11, fontFamily: ENTERPRISE_FONT_FAMILY },
        formatter: () =>
          domainAverages
            .map(
              (d) =>
                `<div style="display:flex;justify-content:space-between;gap:14px;"><span>${escapeHtml(d.name)}</span><b>${
                  d.score === null ? 'No signal' : formatScore(d.score)
                }</b></div>`,
            )
            .join(''),
      },
      radar: {
        indicator: domainAverages.map((d) => ({
          name: d.name.replace(' Activity', '').replace(' & Web Traffic', ''),
          max: 100,
        })),
        radius: '64%',
        splitNumber: 4,
        axisName: {
          color: '#334155',
          fontSize: 11,
          fontWeight: 600,
        },
        splitLine: { lineStyle: { color: '#E2E8F0' } },
        splitArea: { areaStyle: { color: ['#FFFFFF', '#F8FAFC'] } },
        axisLine: { lineStyle: { color: '#CBD5E1' } },
      },
      series: [
        {
          type: 'radar',
          symbol: 'circle',
          symbolSize: 6,
          lineStyle: { color: VIOLET_THEME.primary, width: 2 },
          itemStyle: { color: VIOLET_THEME.focus, borderColor: '#FFFFFF', borderWidth: 1.5 },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: 'rgba(91, 33, 182, 0.38)' },
              { offset: 1, color: 'rgba(124, 58, 237, 0.12)' },
            ]),
          },
          data: [{ value: values, name: 'Domain Vector Average' }],
        },
      ],
    };
  }, [domainAverages]);

  // 2. Polar Area / Nightingale Severity Distribution Chart
  const polarOption = useMemo<echarts.EChartsCoreOption>(() => {
    const hasAny = severityRows.some((r) => r.value > 0);
    return {
      animation: false,
      textStyle: { fontFamily: ENTERPRISE_FONT_FAMILY },
      tooltip: {
        trigger: 'item',
        backgroundColor: '#FFFFFF',
        borderColor: '#CBD5E1',
        borderWidth: 1,
        textStyle: { color: '#0F172A', fontSize: 11, fontFamily: ENTERPRISE_FONT_FAMILY },
        formatter: (params: unknown) => {
          const p = params as { name?: string; value?: number; percent?: number };
          return `<b>${escapeHtml(String(p.name ?? ''))}</b>: ${Number(p.value ?? 0)} nodes (${Number(p.percent ?? 0).toFixed(1)}%)`;
        },
      },
      series: [
        {
          name: 'Severity Tier',
          type: 'pie',
          radius: ['46%', '78%'],
          center: ['50%', '50%'],
          roseType: hasAny ? 'radius' : undefined,
          itemStyle: { borderRadius: 4, borderColor: '#FFFFFF', borderWidth: 2 },
          label: { show: false },
          data: hasAny
            ? severityRows
                .filter((r) => r.value > 0)
                .map((r) => ({
                  name: r.name,
                  value: r.value,
                  itemStyle: { color: r.color },
                }))
            : [{ name: 'Nominal', value: 1, itemStyle: { color: '#E2E8F0' } }],
        },
      ],
    };
  }, [severityRows]);

  // 3. Stacked Risk Velocity Bars + Peak Trajectory Line
  const velocityOption = useMemo<echarts.EChartsCoreOption>(() => {
    const labels = velocityBuckets.map((b) => b.label);
    return {
      animation: false,
      textStyle: { fontFamily: ENTERPRISE_FONT_FAMILY, color: '#475569' },
      grid: { left: 36, right: 40, top: 24, bottom: 26 },
      legend: {
        top: 0,
        right: 0,
        itemWidth: 10,
        itemHeight: 8,
        textStyle: { fontSize: 10, color: '#475569' },
      },
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        backgroundColor: '#FFFFFF',
        borderColor: VIOLET_THEME.primary,
        borderWidth: 1,
        textStyle: { color: '#0F172A', fontSize: 11, fontFamily: ENTERPRISE_FONT_FAMILY },
      },
      xAxis: {
        type: 'category',
        data: labels,
        axisLine: { lineStyle: { color: '#CBD5E1' } },
        axisLabel: { color: '#475569', fontSize: 10 },
      },
      yAxis: [
        {
          type: 'value',
          name: 'Events',
          minInterval: 1,
          nameTextStyle: { fontSize: 10, color: '#64748B' },
          splitLine: { lineStyle: { color: '#F1F5F9' } },
          axisLabel: { color: '#475569', fontSize: 10 },
        },
        {
          type: 'value',
          name: 'Peak',
          min: 0,
          max: 100,
          nameTextStyle: { fontSize: 10, color: VIOLET_THEME.primary },
          splitLine: { show: false },
          axisLabel: { color: VIOLET_THEME.primary, fontSize: 10 },
        },
      ],
      series: [
        {
          name: 'Low',
          type: 'bar',
          stack: 'tier',
          barMaxWidth: 20,
          itemStyle: { color: TIER_COLORS.LOW },
          data: velocityBuckets.map((b) => b.low),
        },
        {
          name: 'Medium',
          type: 'bar',
          stack: 'tier',
          barMaxWidth: 20,
          itemStyle: { color: TIER_COLORS.MEDIUM },
          data: velocityBuckets.map((b) => b.medium),
        },
        {
          name: 'High',
          type: 'bar',
          stack: 'tier',
          barMaxWidth: 20,
          itemStyle: { color: TIER_COLORS.HIGH },
          data: velocityBuckets.map((b) => b.high),
        },
        {
          name: 'Critical',
          type: 'bar',
          stack: 'tier',
          barMaxWidth: 20,
          itemStyle: { color: TIER_COLORS.CRITICAL, borderRadius: [2, 2, 0, 0] },
          data: velocityBuckets.map((b) => b.critical),
        },
        {
          name: 'Peak Score',
          type: 'line',
          yAxisIndex: 1,
          smooth: 0.25,
          symbol: 'circle',
          symbolSize: 5,
          lineStyle: { color: VIOLET_THEME.navBg, width: 2 },
          itemStyle: { color: VIOLET_THEME.navBg },
          data: velocityBuckets.map((b) => Math.round(b.peakScore * 10) / 10),
        },
      ],
    };
  }, [velocityBuckets]);

  const radarRef = useEChart(radarOption);
  const polarRef = useEChart(polarOption);
  const velocityRef = useEChart(velocityOption);

  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
      <Card
        title="Attack Surface & Domain Vectors"
        subtitle="Normalized behavioral risk vectors across Logon, File I/O, USB/Devices, and HTTP"
      >
        <div className="grid grid-cols-1 items-center gap-4 sm:grid-cols-12">
          <div
            ref={radarRef}
            aria-label="Normalized domain risk radar chart"
            className="h-48 w-full sm:col-span-7"
          />
          <div className="space-y-2.5 sm:col-span-5">
            {domainAverages.map((domain) => (
              <div key={domain.name} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-700">{domain.name}</span>
                  <span className="font-mono font-semibold text-slate-900 tabular-nums">
                    {domain.score === null ? 'Unavailable' : formatScore(domain.score)}
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                  <div
                    className="h-full rounded-full bg-violet-800"
                    style={{ width: `${Math.min(100, Math.max(0, domain.score ?? 0))}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      </Card>

      <Card
        title="Fleet Severity Distribution"
        subtitle="Polar area distribution across normalized active risk tiers"
      >
        <div className="flex flex-wrap items-center justify-center gap-6 py-1">
          <div className="relative h-44 w-44 shrink-0">
            <div
              ref={polarRef}
              aria-label="Severity distribution polar chart"
              className="h-full w-full"
            />
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="font-mono text-lg font-bold text-slate-900 tabular-nums">
                {totalNodes}
              </span>
              <span className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                Entities
              </span>
            </div>
          </div>

          <div className="min-w-[160px] space-y-2 text-xs">
            {severityRows.map((row) => (
              <div key={row.name} className="flex items-center justify-between gap-4">
                <span className="inline-flex items-center gap-2 text-slate-700">
                  <span
                    className="h-2.5 w-2.5 shrink-0 rounded-sm"
                    style={{ backgroundColor: row.color }}
                    aria-hidden="true"
                  />
                  <span>{row.name}</span>
                </span>
                <span className="font-mono font-semibold text-slate-900 tabular-nums">
                  {row.value}
                </span>
              </div>
            ))}
          </div>
        </div>
      </Card>

      <div className="md:col-span-2">
        <Card
          title="Risk Score Velocity & Tier Distribution"
          subtitle="Stacked active risk volume by severity tier (Dark Violet, Amber, Crimson) with peak score trajectory"
        >
          {velocityBuckets.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-500">
              No active risk events recorded inside the current 30-minute decay window.
            </div>
          ) : (
            <div
              ref={velocityRef}
              aria-label="Stacked risk velocity chart"
              className="h-44 w-full"
            />
          )}
        </Card>
      </div>
    </div>
  );
};
