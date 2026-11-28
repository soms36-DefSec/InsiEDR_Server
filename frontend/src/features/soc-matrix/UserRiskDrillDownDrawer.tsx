import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { CheckCircle2, Download, ExternalLink, ShieldAlert } from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Drawer } from '../../components/ui/Drawer';
import { formatDateTime, formatScore, getRiskLevel } from '../../utils/formatters';
import {
  exportAssessmentJSON,
  fetchEndpointTrajectory,
  fetchUserRiskScores,
  type EndpointTrajectoryResponse,
} from './socMatrix.api';
import {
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
  agentId,
  riskEvents,
  onClose,
}) => {
  const navigate = useNavigate();
  const [trajectory, setTrajectory] = useState<EndpointTrajectoryResponse | null>(null);
  const [latestEvent, setLatestEvent] = useState<RiskEventRecord | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!username) {
      setTrajectory(null);
      setLatestEvent(null);
      return;
    }

    const controller = new AbortController();
    setIsLoading(true);
    setError(null);
    setTrajectory(null);

    Promise.allSettled([
      agentId ? fetchEndpointTrajectory(agentId, controller.signal) : Promise.resolve(null),
      hostname
        ? Promise.resolve(riskEvents.filter((ev) => ev.hostname === hostname))
        : fetchUserRiskScores(username, 20, controller.signal),
    ])
      .then(([trajRes, scoresRes]) => {
        if (controller.signal.aborted) return;
        const errors: string[] = [];
        if (trajRes.status === 'rejected') {
          errors.push(`Model prediction unavailable: ${String(trajRes.reason?.message || 'request failed')}`);
        } else if (trajRes.value) {
          setTrajectory(trajRes.value);
        }

        if (scoresRes.status === 'rejected') {
          errors.push(`Heuristic request failed: ${String(scoresRes.reason?.message || 'request failed')}`);
        } else {
          const sorted = [...scoresRes.value].sort(
            (a, b) => new Date(b.created_at || 0).getTime() - new Date(a.created_at || 0).getTime(),
          );
          setLatestEvent(sorted[0] ?? null);
        }

        if (errors.length > 0) setError(errors.join(' '));
      })
      .finally(() => {
        if (!controller.signal.aborted) setIsLoading(false);
      });

    return () => controller.abort();
  }, [username, hostname, agentId, riskEvents]);

  if (!username) return null;

  const prediction = trajectory?.prediction ?? null;
  const evaluatedPrediction = trajectory?.model_state === 'available' ? prediction : null;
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

  const recommendedAction =
    currentScore === undefined
      ? 'Risk assessment unavailable. Open telemetry in Log Explorer to verify recent host activity.'
      : !isActive
        ? 'Historical finding outside 30-minute window. Review supporting evidence and timestamps before containment.'
        : currentLevel === 'CRITICAL'
          ? 'Verify correlated evidence immediately and follow containment procedure.'
          : currentLevel === 'HIGH'
            ? 'Inspect matched process, file, and logon evidence and escalate confirmed anomalies.'
            : 'Review detection context and continue monitoring.';

  return (
    <Drawer
      isOpen={Boolean(username)}
      onClose={onClose}
      title={
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-black">{hostname || username}</span>
          {currentScore !== undefined && <Badge variant="risk" level={currentLevel} size="sm" />}
          {latestEvent && !isActive && (
            <span className="rounded border border-neutral-300 bg-neutral-100 px-1.5 py-0.5 text-[11px] text-black">
              Historical
            </span>
          )}
        </div>
      }
      subtitle={`User: ${username}${hostname ? ` · Host: ${hostname}` : ''}`}
      width="2xl"
      footer={
        <>
          {hostname && (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => {
                onClose();
                navigate(`/log-explorer?hostname=${encodeURIComponent(hostname)}&time=24h`);
              }}
            >
              Open in Log Explorer
            </Button>
          )}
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
                prediction,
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
        <div className="py-12 text-center text-xs text-neutral-600">
          Loading behavioral assessment and Model V3 trajectory…
        </div>
      ) : (
        <div className="space-y-5">
          {error && (
            <div role="alert" className="rounded border border-black bg-neutral-50 px-3 py-2 text-xs text-black">
              {error}
            </div>
          )}

          {/* Grouped Summary Strip */}
          <div className="grid grid-cols-2 divide-y divide-neutral-200 rounded-md border border-neutral-200 bg-white md:grid-cols-4 md:divide-x md:divide-y-0">
            <div className="p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-neutral-600">
                Heuristic Risk Score
              </div>
              <div className="mt-1 font-mono text-lg font-bold text-black tabular-nums">
                {currentScore === undefined ? '—' : formatScore(currentScore)}
                <span className="ml-1 text-xs font-normal text-neutral-600">/ 100</span>
              </div>
            </div>

            <div className="p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-neutral-600">
                Risk Level
              </div>
              <div className="mt-1.5">
                {currentScore === undefined ? (
                  <span className="text-xs text-neutral-600">Unavailable</span>
                ) : (
                  <Badge variant="risk" level={currentLevel} size="sm" />
                )}
              </div>
            </div>

            <div className="p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-neutral-600">
                RVFL Drift Error
              </div>
              <div className="mt-1 font-mono text-sm font-semibold text-black tabular-nums">
                {evaluatedPrediction?.drift_error == null
                  ? 'Not evaluated'
                  : evaluatedPrediction.drift_error.toFixed(5)}
              </div>
            </div>

            <div className="p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-neutral-600">
                V3 Scenario
              </div>
              <div
                className="mt-1 truncate text-xs font-semibold text-black"
                title={evaluatedPrediction?.predicted_scenario || undefined}
              >
                {evaluatedPrediction?.predicted_scenario || 'Not evaluated'}
              </div>
            </div>
          </div>

          {/* Model V3 Daily Metrics */}
          <section className="rounded-md border border-neutral-200 bg-neutral-50 p-4">
            <div className="mb-2.5 text-[11px] font-semibold uppercase tracking-wide text-black">
              Model V3 · Endpoint Daily Result
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs md:grid-cols-4">
              <div>
                <div className="text-neutral-600">Threat prob</div>
                <div className="mt-0.5 font-mono font-semibold text-black tabular-nums">
                  {evaluatedPrediction?.threat_probability == null
                    ? 'Not evaluated'
                    : `${(evaluatedPrediction.threat_probability * 100).toFixed(1)}%`}
                </div>
              </div>
              <div>
                <div className="text-neutral-600">V3 fused risk</div>
                <div className="mt-0.5 font-mono font-semibold text-black tabular-nums">
                  {evaluatedPrediction?.fused_risk == null
                    ? 'Not evaluated'
                    : evaluatedPrediction.fused_risk.toFixed(4)}
                </div>
              </div>
              <div>
                <div className="text-neutral-600">Isolation Forest</div>
                <div className="mt-0.5 font-mono font-semibold text-black tabular-nums">
                  {evaluatedPrediction?.if_risk == null
                    ? 'Not evaluated'
                    : evaluatedPrediction.if_risk.toFixed(4)}
                </div>
              </div>
              <div>
                <div className="text-neutral-600">Forecasted risk</div>
                <div className="mt-0.5 font-mono font-semibold text-black tabular-nums">
                  {evaluatedPrediction?.forecasted_risk == null
                    ? 'Not evaluated'
                    : evaluatedPrediction.forecasted_risk.toFixed(4)}
                </div>
              </div>
            </div>
            {trajectory && (
              <div className="mt-3 border-t border-neutral-200 pt-2 text-[11px] text-neutral-700">
                State: <strong className="text-black">{trajectory.model_state}</strong> ·{' '}
                {trajectory.consecutive_complete_days} consecutive complete day(s)
              </div>
            )}
          </section>

          {/* SOC Action Protocol */}
          <div className="rounded-md border border-neutral-200 bg-white p-4">
            <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-black">
              <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>SOC Action Protocol</span>
            </div>
            <p className="text-xs leading-relaxed text-neutral-700">{recommendedAction}</p>
          </div>

          {/* Heuristic Rule Detections */}
          <div>
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-neutral-600">
              Heuristic Evidence ({detections.length})
            </h4>
            {detections.length === 0 ? (
              <div className="flex items-center gap-2 rounded border border-neutral-200 bg-white p-3 text-xs text-neutral-700">
                <CheckCircle2 className="h-4 w-4 shrink-0 text-black" aria-hidden="true" />
                <span>No heuristic rule evidence recorded with this event.</span>
              </div>
            ) : (
              <div className="space-y-2">
                {detections.map((d, idx) => (
                  <div
                    key={`${d.scenario}-${idx}`}
                    className="flex items-start justify-between gap-3 rounded border border-neutral-200 bg-white p-3"
                  >
                    <div className="space-y-1">
                      <div className="text-xs font-semibold text-black">{d.scenario}</div>
                      <div className="text-[11px] text-neutral-700">
                        {d.reasons && d.reasons.length > 0
                          ? d.reasons.join(', ')
                          : 'Triggered heuristic threshold rules'}
                      </div>
                    </div>
                    <div className="shrink-0 text-right">
                      <Badge variant="risk" level={d.severity} size="sm" />
                      <div className="mt-1 font-mono text-[10px] text-neutral-600 tabular-nums">
                        Score: {d.score ?? 0}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {certScenarios.length > 0 && (
            <section className="rounded border border-neutral-200 bg-white p-4">
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-neutral-600">
                Correlated Scenario Labels
              </h4>
              <div className="space-y-1 text-xs text-neutral-800">
                {certScenarios.map((sc) => (
                  <div key={sc.id}>
                    <strong className="text-black">{sc.id}</strong> · {sc.description}
                  </div>
                ))}
              </div>
            </section>
          )}

          {processEvidence.length > 0 && (
            <section className="rounded border border-neutral-200 bg-white p-4">
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-neutral-600">
                Matched Process Evidence
              </h4>
              <div className="space-y-2">
                {processEvidence.map((proc, index) => (
                  <div key={`${proc.pid ?? 'proc'}-${index}`} className="rounded border border-neutral-200 p-2.5 text-xs text-black">
                    <div className="font-mono font-semibold">
                      {proc.name || 'Unknown process'} · PID {proc.pid ?? 'unknown'} · {formatDateTime(proc.observed_at)}
                    </div>
                    {proc.command_line && (
                      <div className="mt-1 break-all font-mono text-[11px] text-neutral-800">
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
