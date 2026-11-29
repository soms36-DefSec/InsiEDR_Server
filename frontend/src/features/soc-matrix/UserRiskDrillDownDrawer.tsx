import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { CheckCircle2, Download, ExternalLink, ShieldAlert } from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Drawer } from '../../components/ui/Drawer';
import { isRateLimitError } from '../../services/api.client';
import { formatDateTime, formatScore, getRiskLevel } from '../../utils/formatters';
import { exportAssessmentJSON, fetchUserRiskScores } from './socMatrix.api';
import {
  extractEntityDomainScores,
  isRiskEventActive,
  parseCorrelatedSignals,
  type HeuristicDetection,
  type RiskEventRecord,
} from './socMatrix.utils';

export interface UserRiskDrillDownDrawerProps {
  username: string | null;
  hostname?: string | null;
  agentId?: string | null;
  riskEvents: RiskEventRecord[];
  onClose: () => void;
}

export const UserRiskDrillDownDrawer: React.FC<UserRiskDrillDownDrawerProps> = ({
  username,
  hostname,
  riskEvents,
  onClose,
}) => {
  const navigate = useNavigate();
  const [fetchedEvent, setFetchedEvent] = useState<RiskEventRecord | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const localMatches = React.useMemo(() => {
    if (!username) return [];
    const matches = hostname
      ? riskEvents.filter((ev) => ev.hostname === hostname)
      : riskEvents.filter((ev) => (ev.username || ev.user_name) === username);
    return [...matches].sort(
      (a, b) => new Date(b.created_at || 0).getTime() - new Date(a.created_at || 0).getTime(),
    );
  }, [username, hostname, riskEvents]);

  useEffect(() => {
    if (!username || localMatches.length > 0) {
      setFetchedEvent(null);
      setIsLoading(false);
      setError(null);
      return;
    }

    const controller = new AbortController();
    setIsLoading(true);
    setError(null);

    fetchUserRiskScores(username, 20, controller.signal)
      .then((scores) => {
        if (controller.signal.aborted) return;
        const sorted = [...scores].sort(
          (a, b) => new Date(b.created_at || 0).getTime() - new Date(a.created_at || 0).getTime(),
        );
        setFetchedEvent(sorted[0] ?? null);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        if (!isRateLimitError(err)) {
          setError(`Heuristic assessment unavailable: ${String(err?.message || 'request failed')}`);
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setIsLoading(false);
      });

    return () => controller.abort();
  }, [username, localMatches.length]);

  const latestEvent = localMatches[0] ?? fetchedEvent;

  if (!username) return null;

  const currentScore =
    latestEvent && latestEvent.risk_score != null
      ? parseFloat(String(latestEvent.risk_score))
      : undefined;
  const currentLevel = getRiskLevel(currentScore ?? 0);
  const isActive = latestEvent ? isRiskEventActive(latestEvent) : false;

  const signals = parseCorrelatedSignals(latestEvent?.correlated_signals_json);
  const detections: HeuristicDetection[] = signals?.heuristics?.detections || [];
  const certScenarios = signals?.cert_scenarios || [];
  const processEvidence = signals?.process_evidence || [];
  const domainScores = extractEntityDomainScores(latestEvent);

  const recommendedAction =
    currentScore === undefined
      ? 'Risk assessment unavailable. Open telemetry in Log Explorer to verify recent identity activity.'
      : !isActive
        ? 'Historical finding outside 30-minute window. Review supporting evidence and timestamps before escalation.'
        : currentLevel === 'CRITICAL'
          ? 'Verify correlated behavioral evidence immediately and follow containment procedure.'
          : currentLevel === 'HIGH'
            ? 'Inspect matched process, file, and logon heuristics and escalate confirmed anomalies.'
            : 'Review heuristic detection context and continue monitoring.';

  const pivotQuery =
    username !== '—'
      ? `/log-explorer?user_name=${encodeURIComponent(username)}&time=24h`
      : hostname
        ? `/log-explorer?hostname=${encodeURIComponent(hostname)}&time=24h`
        : '/log-explorer?time=24h';

  return (
    <Drawer
      isOpen={Boolean(username)}
      onClose={onClose}
      title={
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-slate-900">
            {username !== '—' ? username : hostname}
          </span>
          {currentScore !== undefined && <Badge variant="risk" level={currentLevel} size="sm" />}
          {latestEvent && !isActive && (
            <span className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-700">
              Historical
            </span>
          )}
        </div>
      }
      subtitle={`Identity: ${username}${hostname ? ` · Host context: ${hostname}` : ''}`}
      width="2xl"
      footer={
        <>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => {
              onClose();
              navigate(pivotQuery);
            }}
          >
            Open in Log Explorer
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            icon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() =>
              exportAssessmentJSON({
                username,
                hostname,
                timestamp: new Date().toISOString(),
                score: currentScore ?? null,
                level: currentLevel,
                domainScores,
                latestEvent,
                heuristicDetections: detections,
              })
            }
          >
            Export JSON
          </Button>
          <Button type="button" variant="primary" size="sm" onClick={onClose}>
            Close
          </Button>
        </>
      }
    >
      {isLoading ? (
        <div className="py-12 text-center text-xs text-slate-500">
          Loading behavioral risk assessment…
        </div>
      ) : (
        <div className="space-y-5">
          {error && (
            <div role="alert" className="rounded border border-rose-300 bg-rose-50 px-3 py-2 text-xs text-rose-900">
              {error}
            </div>
          )}

          {/* Grouped Deterministic Summary Strip */}
          <div className="grid grid-cols-2 divide-y divide-slate-200 rounded-md border border-slate-200 bg-white md:grid-cols-4 md:divide-x md:divide-y-0">
            <div className="p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                Heuristic Risk Score
              </div>
              <div className="mt-1 font-mono text-lg font-bold text-slate-900 tabular-nums">
                {currentScore === undefined ? '—' : formatScore(currentScore)}
                <span className="ml-1 text-xs font-normal text-slate-500">/ 100</span>
              </div>
            </div>

            <div className="p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                Risk Level
              </div>
              <div className="mt-1.5">
                {currentScore === undefined ? (
                  <span className="text-xs text-slate-500">Unavailable</span>
                ) : (
                  <Badge variant="risk" level={currentLevel} size="sm" />
                )}
              </div>
            </div>

            <div className="p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                Window Status
              </div>
              <div className="mt-1 text-xs font-semibold text-slate-900">
                {!latestEvent ? 'Nominal' : isActive ? 'Active (30m window)' : 'Decayed (Historical)'}
              </div>
            </div>

            <div className="p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                Observed At
              </div>
              <div className="mt-1 truncate font-mono text-xs text-slate-800 tabular-nums">
                {latestEvent?.created_at ? formatDateTime(latestEvent.created_at) : '—'}
              </div>
            </div>
          </div>

          {/* Per-Entity Domain Behavioral Telemetry */}
          <section className="rounded-md border border-slate-200 bg-slate-50/70 p-4">
            <div className="mb-3 text-[11px] font-semibold uppercase tracking-wide text-violet-950">
              Domain Risk Vector Telemetry
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {domainScores.map((domain) => (
                <div key={domain.name} className="rounded border border-slate-200 bg-white p-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-700">{domain.name}</span>
                    <span className="font-mono font-semibold text-slate-900 tabular-nums">
                      {domain.score === null ? 'Nominal' : formatScore(domain.score)}
                    </span>
                  </div>
                  <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                    <div
                      className="h-full rounded-full bg-violet-800"
                      style={{ width: `${Math.min(100, Math.max(0, domain.score ?? 0))}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* SOC Action Protocol */}
          <div className="rounded-md border border-violet-200 bg-violet-50/50 p-4">
            <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-violet-950">
              <ShieldAlert className="h-4 w-4 shrink-0 text-violet-800" aria-hidden="true" />
              <span>SOC Action Protocol</span>
            </div>
            <p className="text-xs leading-relaxed text-slate-700">{recommendedAction}</p>
          </div>

          {/* Heuristic Rule Detections */}
          <div>
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
              Heuristic Evidence ({detections.length})
            </h4>
            {detections.length === 0 ? (
              <div className="flex items-center gap-2 rounded border border-slate-200 bg-white p-3 text-xs text-slate-600">
                <CheckCircle2 className="h-4 w-4 shrink-0 text-violet-700" aria-hidden="true" />
                <span>No heuristic rule triggers recorded with this event.</span>
              </div>
            ) : (
              <div className="space-y-2">
                {detections.map((d, idx) => (
                  <div
                    key={`${d.scenario}-${idx}`}
                    className="flex items-start justify-between gap-3 rounded border border-slate-200 bg-white p-3"
                  >
                    <div className="space-y-1">
                      <div className="text-xs font-semibold text-slate-900">{d.scenario}</div>
                      <div className="text-[11px] text-slate-600">
                        {d.reasons && d.reasons.length > 0
                          ? d.reasons.join(', ')
                          : 'Triggered deterministic behavioral threshold rules'}
                      </div>
                    </div>
                    <div className="shrink-0 text-right">
                      <Badge variant="risk" level={d.severity} size="sm" />
                      <div className="mt-1 font-mono text-[10px] text-slate-500 tabular-nums">
                        Score: {d.score ?? 0}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {certScenarios.length > 0 && (
            <section className="rounded border border-slate-200 bg-white p-4">
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
                Correlated Scenario Labels
              </h4>
              <div className="space-y-1 text-xs text-slate-700">
                {certScenarios.map((sc) => (
                  <div key={sc.id}>
                    <strong className="font-mono text-violet-950">{sc.id}</strong> · {sc.description}
                  </div>
                ))}
              </div>
            </section>
          )}

          {processEvidence.length > 0 && (
            <section className="rounded border border-slate-200 bg-white p-4">
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
                Matched Process Evidence
              </h4>
              <div className="space-y-2">
                {processEvidence.map((proc, index) => (
                  <div key={`${proc.pid ?? 'proc'}-${index}`} className="rounded border border-slate-200 bg-slate-50/50 p-2.5 text-xs text-slate-900">
                    <div className="font-mono font-semibold">
                      {proc.name || 'Unknown process'} · PID {proc.pid ?? 'unknown'} · {formatDateTime(proc.observed_at)}
                    </div>
                    {proc.command_line && (
                      <div className="mt-1 break-all font-mono text-[11px] text-slate-700">
                        {proc.command_line}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}
    </Drawer>
  );
};
