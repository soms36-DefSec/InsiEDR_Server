import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { ExternalLink, ShieldAlert } from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { Select } from '../../components/ui/Input';
import {
  fetchAlerts,
  fetchMlReviewQueue,
  updateAlertTriage,
  updateMlReviewTriage,
} from '../../services/api.client';
import { useSessionStore } from '../../stores/session.store';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import { formatDateTime } from '../../utils/formatters';

type AlertStatus = 'open' | 'triaged' | 'investigating' | 'resolved' | 'false_positive' | 'suppressed';

const ALERT_STATUSES: AlertStatus[] = [
  'open',
  'triaged',
  'investigating',
  'resolved',
  'false_positive',
  'suppressed',
];

export const DetectionsPage: React.FC = () => {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const canWriteAlerts = useSessionStore((s) => s.hasPermission('alerts:write'));

  const [tab, setTab] = useState<'alerts' | 'ml'>('alerts');
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const alertsQuery = useQuery({
    queryKey: ['detections-alerts', severityFilter, statusFilter],
    queryFn: ({ signal }) =>
      fetchAlerts(
        {
          severity: severityFilter || undefined,
          status: statusFilter || undefined,
          limit: 100,
        },
        signal,
      ),
    refetchInterval: 20_000,
  });

  const mlQueueQuery = useQuery({
    queryKey: ['ml-review-queue'],
    queryFn: ({ signal }) => fetchMlReviewQueue(signal),
    enabled: tab === 'ml',
  });

  const triageMutation = useMutation({
    mutationFn: ({ alertId, status }: { alertId: string; status: AlertStatus }) =>
      updateAlertTriage(alertId, { status }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['detections-alerts'] });
      void qc.invalidateQueries({ queryKey: ['alerts-nav'] });
    },
  });

  const mlTriageMutation = useMutation({
    mutationFn: ({
      asOf,
      agentId,
      analyst_status,
    }: {
      asOf: string;
      agentId: string;
      analyst_status:
        | 'needs_investigation'
        | 'benign_context'
        | 'confirmed_incident'
        | 'acknowledged_suppressed';
    }) => updateMlReviewTriage(asOf, agentId, { analyst_status }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['ml-review-queue'] });
    },
  });

  const counts = alertsQuery.data?.counts;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-baseline gap-2.5">
          <h1 className="text-base font-semibold tracking-tight text-black">Detection Center</h1>
          <p className="text-xs text-neutral-600">
            Alert triage queue and Model V3 daily behavioral review candidates
          </p>
        </div>

        <div className="inline-flex rounded border border-neutral-300 bg-white p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setTab('alerts')}
            aria-pressed={tab === 'alerts'}
            className={`rounded px-3 py-1.5 font-medium transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
              tab === 'alerts'
                ? 'bg-black text-white'
                : 'text-neutral-700 hover:bg-neutral-100 hover:text-black'
            }`}
          >
            Alerts &amp; Triage
          </button>
          <button
            type="button"
            onClick={() => setTab('ml')}
            aria-pressed={tab === 'ml'}
            className={`rounded px-3 py-1.5 font-medium transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
              tab === 'ml'
                ? 'bg-black text-white'
                : 'text-neutral-700 hover:bg-neutral-100 hover:text-black'
            }`}
          >
            ML Model V3 Queue
          </button>
        </div>
      </div>

      {tab === 'alerts' ? (
        <Card
          title="Detection Alerts"
          subtitle={
            counts
              ? `${counts.critical} critical · ${counts.high} high · ${counts.medium} medium · ${counts.low} low`
              : undefined
          }
          action={
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                aria-label="Filter by severity"
              >
                <option value="">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
              <Select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                aria-label="Filter by status"
              >
                <option value="">All statuses</option>
                {ALERT_STATUSES.map((st) => (
                  <option key={st} value={st}>
                    {st}
                  </option>
                ))}
              </Select>
            </div>
          }
          noPadding
        >
          <div className="divide-y divide-neutral-200">
            {alertsQuery.isLoading ? (
              <p className="p-4 text-xs text-neutral-600">Loading detections…</p>
            ) : (alertsQuery.data?.items || []).length === 0 ? (
              <p className="p-6 text-center text-xs text-neutral-600">
                No alerts match the selected filters.
              </p>
            ) : (
              (alertsQuery.data?.items || []).map((alert) => (
                <div
                  key={alert.alert_id}
                  className="flex flex-wrap items-center justify-between gap-4 px-5 py-3.5 text-xs hover:bg-neutral-50"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-black" aria-hidden="true" />
                      <Badge variant="risk" level={alert.severity} size="sm" />
                      <span className="font-mono text-neutral-700 tabular-nums">
                        {alert.risk_score.toFixed(1)}
                      </span>
                      <span className="font-mono font-semibold text-black">{alert.hostname}</span>
                      <span className="text-neutral-600">{alert.user_name || 'system'}</span>
                      <span className="font-mono text-neutral-600 tabular-nums">
                        {formatDateTime(alert.created_at)}
                      </span>
                    </div>
                    <p className="text-neutral-800">{alert.summary || 'Correlated detection trigger'}</p>
                  </div>

                  <div className="flex items-center gap-2">
                    <Select
                      value={alert.status}
                      disabled={!canWriteAlerts || triageMutation.isPending}
                      onChange={(e) =>
                        triageMutation.mutate({
                          alertId: alert.alert_id,
                          status: e.target.value as AlertStatus,
                        })
                      }
                      aria-label={`Status for alert ${alert.alert_id}`}
                    >
                      {ALERT_STATUSES.map((st) => (
                        <option key={st} value={st}>
                          {st}
                        </option>
                      ))}
                    </Select>

                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      onClick={() =>
                        navigate(
                          `/log-explorer?hostname=${encodeURIComponent(alert.hostname)}&time=24h`,
                        )
                      }
                    >
                      <span>Logs</span>
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>
      ) : (
        <Card title="Model V3 Behavior Review Queue" noPadding>
          <div className="divide-y divide-neutral-200">
            {mlQueueQuery.isLoading ? (
              <p className="p-4 text-xs text-neutral-600">Loading ML review queue…</p>
            ) : (mlQueueQuery.data?.queue || []).length === 0 ? (
              <p className="p-6 text-center text-xs text-neutral-600">
                No Model V3 review candidates available.
              </p>
            ) : (
              (mlQueueQuery.data?.queue || []).map((row) => (
                <div
                  key={`${row.as_of_date}-${row.agent_id}`}
                  className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-xs hover:bg-neutral-50"
                >
                  <div>
                    <div className="font-mono font-semibold text-black">
                      {row.agent_id} {row.username ? `(${row.username})` : ''}
                    </div>
                    <div className="text-neutral-600 tabular-nums">
                      As of {row.as_of_date} · Threat prob:{' '}
                      {row.threat_probability != null
                        ? `${(row.threat_probability * 100).toFixed(1)}%`
                        : '—'}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Select
                      value={row.analyst_status || 'needs_investigation'}
                      disabled={!canWriteAlerts || mlTriageMutation.isPending}
                      onChange={(e) =>
                        mlTriageMutation.mutate({
                          asOf: row.as_of_date,
                          agentId: row.agent_id,
                          analyst_status: e.target.value as
                            | 'needs_investigation'
                            | 'benign_context'
                            | 'confirmed_incident'
                            | 'acknowledged_suppressed',
                        })
                      }
                      aria-label={`Triage status for ${row.agent_id}`}
                    >
                      <option value="needs_investigation">needs_investigation</option>
                      <option value="benign_context">benign_context</option>
                      <option value="confirmed_incident">confirmed_incident</option>
                      <option value="acknowledged_suppressed">acknowledged_suppressed</option>
                    </Select>
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>
      )}
    </div>
  );
};
