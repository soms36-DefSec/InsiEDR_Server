import React from 'react';
import { Activity, Monitor } from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import type { RiskLevel, SystemHealthResponse } from '../../types/soc';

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
  totalRiskEvents: number;
  health: SystemHealthResponse | undefined;
  activeFilter: RiskLevel | null;
  onFilterLevel: (level: RiskLevel | null) => void;
}

const FILTER_BUCKETS: Array<{ level: RiskLevel; label: string; threshold: string }> = [
  { level: 'CRITICAL', label: 'Critical', threshold: '>=90' },
  { level: 'HIGH', label: 'High', threshold: '70-89' },
  { level: 'MEDIUM', label: 'Medium', threshold: '40-69' },
  { level: 'LOW', label: 'Low', threshold: '<40' },
];

export const PostureRibbon: React.FC<PostureRibbonProps> = ({
  totalEndpoints,
  onlineEndpoints,
  offlineEndpoints,
  riskCounts,
  totalRiskEvents,
  health,
  activeFilter,
  onFilterLevel,
}) => {
  const ingestionLabel = !health
    ? 'Unknown'
    : health.log_ingestion_enabled
      ? 'Enabled'
      : 'Paused';
  const detectionLabel = !health
    ? 'Unknown'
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
  const postureSummary =
    riskCounts.critical > 0
      ? `${riskCounts.critical} endpoint${riskCounts.critical === 1 ? '' : 's'} at critical risk`
      : riskCounts.high > 0
        ? `${riskCounts.high} endpoint${riskCounts.high === 1 ? '' : 's'} at high risk`
        : 'Fleet baseline nominal';

  return (
    <section
      aria-label="Fleet Posture and Severity Summary"
      className="grid grid-cols-1 divide-y divide-neutral-200 rounded-md border border-neutral-200 bg-white lg:grid-cols-12 lg:divide-x lg:divide-y-0"
    >
      {/* Fleet Inventory & Posture */}
      <div className="flex flex-col justify-between p-4 lg:col-span-4">
        <div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wide text-neutral-600">
              Fleet Threat Posture
            </span>
            <Badge variant="risk" level={postureLevel} size="sm" />
          </div>

          <div className="mt-2.5 flex items-baseline gap-2.5">
            <span className="font-mono text-2xl font-bold text-black tabular-nums">
              {totalEndpoints}
            </span>
            <span className="text-xs text-neutral-600">Total endpoints</span>
          </div>
          <p className="mt-0.5 text-xs text-neutral-600">{postureSummary}</p>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-3 border-t border-neutral-200 pt-2.5 text-xs text-neutral-700 tabular-nums">
          <span className="inline-flex items-center gap-1.5">
            <Monitor className="h-3.5 w-3.5 text-neutral-600" aria-hidden="true" />
            <strong className="font-mono text-black">{onlineEndpoints}</strong>
            <span>Online</span>
          </span>
          <span className="text-neutral-300">|</span>
          <span>
            <strong className="font-mono text-black">{offlineEndpoints}</strong> Offline
          </span>
          <span className="text-neutral-300">|</span>
          <span>
            Detection: <strong className="text-black">{detectionLabel}</strong>
          </span>
        </div>
      </div>

      {/* Interactive Severity Filter Strip */}
      <div className="flex flex-col justify-between p-4 lg:col-span-5">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-neutral-600">
            Risk Severity Breakdown
          </span>
          {activeFilter ? (
            <button
              type="button"
              onClick={() => onFilterLevel(null)}
              className={`rounded text-xs font-medium text-black underline cursor-pointer ${FOCUS_RING_CLASS}`}
            >
              Clear filter ({activeFilter})
            </button>
          ) : (
            <span className="text-[11px] text-neutral-600">Select level to filter matrix</span>
          )}
        </div>

        <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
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
                className={`rounded border p-2.5 text-left transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
                  selected
                    ? 'border-black bg-black text-white'
                    : 'border-neutral-300 bg-white text-black hover:border-black hover:bg-neutral-50'
                }`}
              >
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-semibold">{bucket.label}</span>
                  <span className={`font-mono tabular-nums ${selected ? 'text-neutral-300' : 'text-neutral-600'}`}>
                    {bucket.threshold}
                  </span>
                </div>
                <div className="mt-1 font-mono text-lg font-bold tabular-nums">{count}</div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Pipeline & Risk Events Counter */}
      <div className="flex flex-col justify-between p-4 lg:col-span-3">
        <div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wide text-neutral-600">
              Telemetry & Engine
            </span>
            <Activity className="h-4 w-4 text-neutral-700" aria-hidden="true" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-black tabular-nums">
              {totalRiskEvents.toLocaleString()}
            </span>
            <span className="text-xs text-neutral-600">Correlated alerts</span>
          </div>
        </div>

        <div className="mt-3 space-y-1 border-t border-neutral-200 pt-2.5 text-xs text-neutral-700">
          <div className="flex items-center justify-between">
            <span>Ingestion</span>
            <strong className="font-mono text-black">{ingestionLabel}</strong>
          </div>
          <div className="flex items-center justify-between">
            <span>Backend</span>
            <strong className="font-mono text-black">{health?.telemetry_backend ?? 'unknown'}</strong>
          </div>
        </div>
      </div>
    </section>
  );
};
