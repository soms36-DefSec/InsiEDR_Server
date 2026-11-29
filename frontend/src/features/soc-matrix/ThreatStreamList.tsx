import React from 'react';
import { CheckCircle2 } from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { Card } from '../../components/ui/Card';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import { formatScore, getRiskLevel, timeAgo } from '../../utils/formatters';
import { extractEventSummary, isRiskEventActive, type RiskEventRecord } from './socMatrix.utils';

export interface ThreatStreamListProps {
  riskEvents: RiskEventRecord[];
  isLoading: boolean;
  onSelectThreat: (username: string, hostname?: string, agentId?: string) => void;
}

export const ThreatStreamList: React.FC<ThreatStreamListProps> = ({
  riskEvents,
  isLoading,
  onSelectThreat,
}) => {
  const activeEvents = riskEvents.filter(
    (ev) => !ev.is_test && isRiskEventActive(ev) && Number(ev.risk_score ?? 0) >= 40,
  );

  return (
    <Card
      title="Recent Threat Detections"
      subtitle="Active behavioral heuristic signals inside 30-minute window"
    >
      {isLoading && activeEvents.length === 0 ? (
        <div className="py-8 text-center text-xs text-slate-600">
          Loading active threat telemetry…
        </div>
      ) : activeEvents.length === 0 ? (
        <div className="flex flex-col items-center justify-center rounded border border-dashed border-slate-300 bg-slate-50/50 p-6 text-center">
          <CheckCircle2 className="mb-2 h-5 w-5 text-violet-700" aria-hidden="true" />
          <div className="text-xs font-semibold text-slate-900">All Systems Nominal</div>
          <p className="mt-0.5 text-[11px] text-slate-600">
            No medium, high, or critical detections active in this window.
          </p>
        </div>
      ) : (
        <div className="max-h-[420px] divide-y divide-slate-200 overflow-y-auto">
          {activeEvents.slice(0, 30).map((ev, idx) => {
            const score = parseFloat(String(ev.risk_score ?? 0));
            const level = getRiskLevel(score);
            const summary = extractEventSummary(ev);
            const host = ev.hostname || ev.agent_id || 'Endpoint';
            const user = ev.username || ev.user_name || 'unknown';

            return (
              <button
                key={`${ev.id ?? idx}-${host}`}
                type="button"
                onClick={() => onSelectThreat(user, host, ev.agent_id || undefined)}
                className={`flex w-full items-start gap-2.5 px-2.5 py-2.5 text-left transition-colors hover:bg-violet-50/70 cursor-pointer ${FOCUS_RING_CLASS}`}
              >
                <div className="mt-0.5 shrink-0">
                  <Badge variant="risk" level={level} size="sm" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-semibold text-slate-900">
                      {user}
                      <span className="ml-1.5 font-normal text-slate-500">({host})</span>
                    </span>
                    <span className="shrink-0 font-mono text-[11px] font-semibold text-violet-900 tabular-nums">
                      {formatScore(score)}
                    </span>
                  </div>
                  <p className="mt-0.5 truncate text-[11px] text-slate-600" title={summary}>
                    {summary}
                  </p>
                  <div className="mt-1 flex items-center gap-2 text-[10px] text-slate-500 tabular-nums">
                    <span>{timeAgo(ev.created_at)}</span>
                    <span>·</span>
                    <span className="truncate font-mono">{host}</span>
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      )}
    </Card>
  );
};
