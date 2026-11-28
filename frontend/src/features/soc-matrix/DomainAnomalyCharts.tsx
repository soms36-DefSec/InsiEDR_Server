import React, { useMemo } from 'react';
import { Card } from '../../components/ui/Card';
import { formatScore } from '../../utils/formatters';
import {
  computeDomainAverages,
  isRiskEventActive,
  type RiskEventRecord,
} from './socMatrix.utils';

export interface DomainAnomalyChartsProps {
  riskCounts: { critical: number; high: number; medium: number; low: number };
  riskEvents: RiskEventRecord[];
}

const DONUT_SHADES = ['#d4d4d4', '#a3a3a3', '#525252', '#000000'];

export const DomainAnomalyCharts: React.FC<DomainAnomalyChartsProps> = ({
  riskCounts,
  riskEvents,
}) => {
  const domainAverages = useMemo(() => computeDomainAverages(riskEvents), [riskEvents]);

  const severityData = useMemo(() => {
    const crit = riskCounts.critical || 0;
    const high = riskCounts.high || 0;
    const med = riskCounts.medium || 0;
    const low = riskCounts.low || 0;
    const total = crit + high + med + low || 1;
    return [
      { label: 'Low', count: low, stroke: DONUT_SHADES[0], pct: (low / total) * 100 },
      { label: 'Medium', count: med, stroke: DONUT_SHADES[1], pct: (med / total) * 100 },
      { label: 'High', count: high, stroke: DONUT_SHADES[2], pct: (high / total) * 100 },
      { label: 'Critical', count: crit, stroke: DONUT_SHADES[3], pct: (crit / total) * 100 },
    ];
  }, [riskCounts]);

  const timelinePoints = useMemo(() => {
    const now = Date.now();
    return [...riskEvents]
      .filter((ev) => !ev.is_test && ev.created_at && isRiskEventActive(ev, now))
      .sort((a, b) => new Date(a.created_at || 0).getTime() - new Date(b.created_at || 0).getTime())
      .slice(-24)
      .map((ev) => ({
        host: ev.hostname || ev.username || 'Endpoint',
        score: Math.min(100, Math.max(0, parseFloat(String(ev.risk_score ?? 0)))),
        time: new Date(ev.created_at || '').toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false }),
      }));
  }, [riskEvents]);

  const totalNodes =
    (riskCounts.critical || 0) +
    (riskCounts.high || 0) +
    (riskCounts.medium || 0) +
    (riskCounts.low || 0);

  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const segments = useMemo(() => {
    let offset = 0;
    return severityData.map((item) => {
      const pct = Number.isFinite(item.pct) ? item.pct : 0;
      const seg = {
        ...item,
        dashArray: `${(pct / 100) * circumference} ${circumference}`,
        dashOffset: -offset,
      };
      offset += (pct / 100) * circumference;
      return seg;
    });
  }, [severityData, circumference]);

  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
      <Card
        title="Attack Surface & Domain Vectors"
        subtitle="Active collector domain scores across Logon, File, Device, and HTTP"
      >
        <div className="space-y-3.5">
          {domainAverages.map((domain) => (
            <div key={domain.name} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-neutral-800">{domain.name}</span>
                <span className="font-mono font-semibold text-black tabular-nums">
                  {domain.score === null ? 'Unavailable' : formatScore(domain.score)}
                </span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-sm border border-neutral-200 bg-neutral-100">
                <div
                  className="h-full bg-black"
                  style={{ width: `${Math.min(100, Math.max(0, domain.score ?? 0))}%` }}
                />
              </div>
            </div>
          ))}
        </div>
      </Card>

      <Card
        title="Fleet Severity Distribution"
        subtitle="Endpoints grouped by normalized active risk tier"
      >
        <div className="flex flex-wrap items-center justify-center gap-6 py-1">
          <div className="relative h-32 w-32 shrink-0">
            <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90 transform" aria-label="Severity distribution donut">
              <circle cx="50" cy="50" r={radius} stroke="#f5f5f5" strokeWidth="12" fill="transparent" />
              {segments.map((seg) => (
                <circle
                  key={seg.label}
                  cx="50"
                  cy="50"
                  r={radius}
                  stroke={seg.stroke}
                  strokeWidth="12"
                  strokeDasharray={seg.dashArray}
                  strokeDashoffset={seg.dashOffset}
                  fill="transparent"
                />
              ))}
            </svg>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="font-mono text-lg font-bold text-black tabular-nums">{totalNodes}</span>
              <span className="text-[10px] font-medium uppercase tracking-wide text-neutral-600">Nodes</span>
            </div>
          </div>

          <div className="min-w-[150px] space-y-2 text-xs">
            {segments.map((seg) => (
              <div key={seg.label} className="flex items-center justify-between gap-4">
                <span className="inline-flex items-center gap-2 text-neutral-800">
                  <span
                    className="h-2.5 w-2.5 shrink-0 rounded-sm border border-neutral-400"
                    style={{ backgroundColor: seg.stroke }}
                    aria-hidden="true"
                  />
                  <span>{seg.label}</span>
                </span>
                <span className="font-mono font-semibold text-black tabular-nums">{seg.count}</span>
              </div>
            ))}
          </div>
        </div>
      </Card>

      <div className="md:col-span-2">
        <Card title="Risk Score Velocity Timeline" subtitle="Recent active endpoint scores (0–100)">
          {timelinePoints.length === 0 ? (
            <div className="py-8 text-center text-xs text-neutral-600">
              No active risk events recorded inside the current 30-minute decay window.
            </div>
          ) : (
            <div className="w-full pt-2">
              <svg
                className="h-36 w-full overflow-visible"
                viewBox="0 0 800 120"
                preserveAspectRatio="none"
                aria-label="Risk score timeline chart"
              >
                <line x1="0" y1="20" x2="800" y2="20" stroke="#737373" strokeDasharray="4 4" strokeWidth="1" />
                <line x1="0" y1="45" x2="800" y2="45" stroke="#a3a3a3" strokeDasharray="3 3" strokeWidth="1" />
                <line x1="0" y1="75" x2="800" y2="75" stroke="#d4d4d4" strokeDasharray="2 2" strokeWidth="1" />

                {(() => {
                  let pathD: string;
                  if (timelinePoints.length === 1) {
                    const y = 115 - (timelinePoints[0].score / 100) * 105;
                    pathD = `M 0,${y} L 800,${y}`;
                  } else {
                    const pts = timelinePoints.map((p, i) => {
                      const x = (i / (timelinePoints.length - 1)) * 800;
                      const y = 115 - (p.score / 100) * 105;
                      return `${x},${y}`;
                    });
                    pathD = `M ${pts.join(' L ')}`;
                  }
                  return (
                    <>
                      <path d={pathD} fill="none" stroke="#000000" strokeWidth="2" />
                      {timelinePoints.map((p, i) => {
                        const x = (i / Math.max(1, timelinePoints.length - 1)) * 800;
                        const y = 115 - (p.score / 100) * 105;
                        return (
                          <circle
                            key={`${p.host}-${i}`}
                            cx={x}
                            cy={y}
                            r="3.5"
                            fill={p.score >= 70 ? '#000000' : '#ffffff'}
                            stroke="#000000"
                            strokeWidth="1.5"
                          />
                        );
                      })}
                    </>
                  );
                })()}
              </svg>
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-neutral-600 tabular-nums">
                <span>{timelinePoints[0]?.time}</span>
                <div className="flex gap-4 font-mono">
                  <span>-- 90 Critical</span>
                  <span>-- 70 High</span>
                  <span>-- 40 Medium</span>
                </div>
                <span>{timelinePoints[timelinePoints.length - 1]?.time}</span>
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
};
