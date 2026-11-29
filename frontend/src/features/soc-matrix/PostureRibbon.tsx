import React from 'react';
import { Activity, Monitor, ShieldAlert, TrendingUp } from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import type { RiskLevel, SystemHealthResponse } from '../../types/soc';
import { formatScore } from '../../utils/formatters';
import type { EndpointRiskRow } from './socMatrix.utils';

export interface PostureRibbonProps {
  totalEndpoints: number;
  onlineEndpoints: number;
  offlineEndpoints: number;
  riskCounts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  meanThreatScore: number;
  topRiskEntities: EndpointRiskRow[];
  totalRiskEvents: number;
  health: SystemHealthResponse | undefined;
  activeFilter: RiskLevel | null;
  onFilterLevel: (level: RiskLevel | null) => void;
  onSelectEntity: (username: string, hostname?: string, agentId?: string) => void;
}

const FILTER_BUCKETS: Array<{
  level: RiskLevel;
  label: string;
  threshold: string;
  accentDotClass: string;
}> = [
  { level: 'CRITICAL', label: 'Critical', threshold: '>=90', accentDotClass: 'bg-rose-700' },
  { level: 'HIGH', label: 'High', threshold: '70-89', accentDotClass: 'bg-amber-600' },
  { level: 'MEDIUM', label: 'Medium', threshold: '40-69', accentDotClass: 'bg-violet-700' },
  { level: 'LOW', label: 'Low', threshold: '<40', accentDotClass: 'bg-slate-400' },
];

export const PostureRibbon: React.FC<PostureRibbonProps> = ({
  totalEndpoints,
  onlineEndpoints,
  offlineEndpoints,
  riskCounts,
  meanThreatScore,
  topRiskEntities,
  totalRiskEvents,
  health,
  activeFilter,
  onFilterLevel,
  onSelectEntity,
}) => {
  const onlineRatioPct =
    totalEndpoints > 0 ? Math.min(100, Math.round((onlineEndpoints / totalEndpoints) * 1000) / 10) : 0;

  const detectionLabel = !health
    ? 'Checking'
    : health.detection_pipeline_enabled
      ? 'Active'
      : 'Disabled';

  const postureLevel: RiskLevel =
    riskCounts.critical > 0
      ? 'CRITICAL'
      : riskCounts.high > 0
        ? 'HIGH'
        : riskCounts.medium > 0
          ? 'MEDIUM'
          : 'LOW';

  const elevatedEntities = riskCounts.critical + riskCounts.high + riskCounts.medium;

  return (
    <section
      aria-label="Fleet Posture and Severity Summary"
      className="grid grid-cols-1 divide-y divide-slate-200 rounded-md border border-slate-200 bg-white shadow-xs lg:grid-cols-12 lg:divide-x lg:divide-y-0"
    >
      {/* 1. Online Fleet Ratio */}
      <div className="flex flex-col justify-between p-4 lg:col-span-3">
        <div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              Online Fleet Ratio
            </span>
            <Monitor className="h-3.5 w-3.5 text-violet-700" aria-hidden="true" />
          </div>

          <div className="mt-2 flex items-baseline justify-between gap-2">
            <div className="flex items-baseline gap-1.5">
              <span className="font-mono text-2xl font-bold text-slate-900 tabular-nums">
                {onlineEndpoints}
              </span>
              <span className="font-mono text-xs text-slate-500 tabular-nums">
                / {totalEndpoints}
              </span>
            </div>
            <span className="rounded border border-violet-200 bg-violet-50 px-1.5 py-0.5 font-mono text-xs font-semibold text-violet-900 tabular-nums">
              {onlineRatioPct.toFixed(1)}%
            </span>
          </div>

          <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
            <div
              className="h-full rounded-full bg-violet-800 transition-all"
              style={{ width: `${onlineRatioPct}%` }}
            />
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2.5 border-t border-slate-100 pt-2.5 text-xs text-slate-600 tabular-nums">
          <span>
            <strong className="font-mono text-slate-900">{offlineEndpoints}</strong> offline
          </span>
          <span className="text-slate-300">|</span>
          <span>
            Heuristics: <strong className="text-slate-900">{detectionLabel}</strong>
          </span>
        </div>
      </div>

      {/* 2. Mean Threat Score */}
      <div className="flex flex-col justify-between p-4 lg:col-span-3">
        <div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              Mean Threat Score
            </span>
            <Badge variant="risk" level={postureLevel} size="sm" />
          </div>

          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-slate-900 tabular-nums">
              {formatScore(meanThreatScore)}
            </span>
            <span className="font-mono text-xs text-slate-500">/ 100</span>
          </div>

          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {elevatedEntities > 0
              ? `${elevatedEntities} elevated risk entit${elevatedEntities === 1 ? 'y' : 'ies'} active`
              : 'Fleet risk baseline nominal'}
          </p>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2.5 text-xs text-slate-600 tabular-nums">
          <span className="inline-flex items-center gap-1">
            <TrendingUp className="h-3.5 w-3.5 text-violet-700" aria-hidden="true" />
            <span>30m decay window</span>
          </span>
          <span className="font-mono font-semibold text-slate-900">
            {totalRiskEvents.toLocaleString()} signals
          </span>
        </div>
      </div>

      {/* 3. Top Risk Entities */}
      <div className="flex flex-col justify-between p-4 lg:col-span-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            Top Risk Entities
          </span>
          <ShieldAlert className="h-3.5 w-3.5 text-violet-700" aria-hidden="true" />
        </div>

        {topRiskEntities.length === 0 ? (
          <div className="my-auto py-2 text-xs text-slate-500">
            No elevated entities in the active 30-minute window.
          </div>
        ) : (
          <div className="mt-2 space-y-1.5">
            {topRiskEntities.slice(0, 3).map((entity) => (
              <button
                key={entity.agentId}
                type="button"
                onClick={() => onSelectEntity(entity.user, entity.hostname, entity.agentId)}
                className={`flex w-full items-center justify-between gap-2 rounded border border-slate-200 bg-slate-50/70 px-2.5 py-1 text-left text-xs transition-colors hover:border-violet-400 hover:bg-violet-50 cursor-pointer ${FOCUS_RING_CLASS}`}
              >
                <span className="min-w-0 truncate font-medium text-slate-900">
                  {entity.user !== '—' ? entity.user : entity.hostname}
                  {entity.user !== '—' && (
                    <span className="ml-1 font-mono text-[10px] text-slate-500">
                      · {entity.hostname}
                    </span>
                  )}
                </span>
                <span className="shrink-0 font-mono text-[11px] font-semibold text-violet-900 tabular-nums">
                  {formatScore(entity.score)}
                </span>
              </button>
            ))}
          </div>
        )}

        <div className="mt-2 flex items-center justify-between border-t border-slate-100 pt-2 text-[11px] text-slate-500">
          <span className="inline-flex items-center gap-1">
            <Activity className="h-3 w-3 text-violet-700" aria-hidden="true" />
            Backend: <strong className="font-mono text-slate-800">{health?.telemetry_backend ?? 'auto'}</strong>
          </span>
          <span>Click to inspect</span>
        </div>
      </div>

      {/* 4. Interactive Risk Severity Breakdown */}
      <div className="flex flex-col justify-between p-4 lg:col-span-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            Risk Breakdown
          </span>
          {activeFilter ? (
            <button
              type="button"
              onClick={() => onFilterLevel(null)}
              className={`rounded text-xs font-medium text-violet-800 underline hover:text-violet-950 cursor-pointer ${FOCUS_RING_CLASS}`}
            >
              Clear ({activeFilter})
            </button>
          ) : (
            <span className="text-[11px] text-slate-500">Filter table</span>
          )}
        </div>

        <div className="mt-2.5 grid grid-cols-2 gap-1.5">
          {FILTER_BUCKETS.map((bucket) => {
            const count =
              bucket.level === 'CRITICAL'
                ? riskCounts.critical
                : bucket.level === 'HIGH'
                  ? riskCounts.high
                  : bucket.level === 'MEDIUM'
                    ? riskCounts.medium
                    : riskCounts.low;
            const selected = activeFilter === bucket.level;
            return (
              <button
                key={bucket.level}
                type="button"
                aria-pressed={selected}
                onClick={() => onFilterLevel(selected ? null : bucket.level)}
                className={`rounded border px-2.5 py-1.5 text-left transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
                  selected
                    ? 'border-violet-900 bg-violet-800 text-white shadow-xs'
                    : 'border-slate-200 bg-white text-slate-900 hover:border-violet-400 hover:bg-violet-50/70'
                }`}
              >
                <div className="flex items-center justify-between text-[11px]">
                  <span className="inline-flex items-center gap-1.5 font-semibold">
                    <span
                      className={`h-2 w-2 rounded-full ${selected ? 'bg-white' : bucket.accentDotClass}`}
                      aria-hidden="true"
                    />
                    {bucket.label}
                  </span>
                  <span className={`font-mono text-[10px] tabular-nums ${selected ? 'text-violet-200' : 'text-slate-500'}`}>
                    {bucket.threshold}
                  </span>
                </div>
                <div className="mt-0.5 font-mono text-base font-bold tabular-nums">{count}</div>
              </button>
            );
          })}
        </div>
      </div>
    </section>
  );
};
