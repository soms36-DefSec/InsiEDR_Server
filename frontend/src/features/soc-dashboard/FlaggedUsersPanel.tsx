import React, { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ExternalLink } from 'lucide-react';
import type { AlertItem } from '../../types/soc';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import { formatDateTime } from '../../utils/formatters';

export interface FlaggedUsersPanelProps {
  alerts: AlertItem[];
  isLoading: boolean;
  error?: Error | null;
}

type SeverityFilter = 'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

const FILTER_OPTIONS: SeverityFilter[] = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

function severityPillClass(level: string): string {
  const norm = level.toUpperCase();
  if (norm === 'CRITICAL') return 'border-rose-300 bg-rose-50 text-rose-800 font-semibold';
  if (norm === 'HIGH') return 'border-amber-400 bg-amber-50 text-amber-900 font-semibold';
  if (norm === 'MEDIUM') return 'border-violet-300 bg-violet-50 text-violet-900 font-medium';
  return 'border-slate-300 bg-slate-50 text-slate-700 font-medium';
}

export const FlaggedUsersPanel: React.FC<FlaggedUsersPanelProps> = ({
  alerts,
  isLoading,
  error,
}) => {
  const [filter, setFilter] = useState<SeverityFilter>('ALL');

  const filtered = useMemo(() => {
    const list =
      filter === 'ALL'
        ? alerts
        : alerts.filter((a) => a.severity.toUpperCase() === filter);
    return [...list].sort((a, b) => b.risk_score - a.risk_score).slice(0, 8);
  }, [alerts, filter]);

  return (
    <div className="overflow-hidden rounded-md border border-slate-200 bg-white shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-4 py-2.5 text-xs">
        <div className="flex items-center gap-2">
          <span className="font-semibold text-slate-900">Flagged Users by Severity</span>
          <span className="rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[11px] text-slate-700 tabular-nums">
            {filtered.length}
          </span>
        </div>

        <div className="inline-flex overflow-hidden rounded border border-slate-300 bg-white">
          {FILTER_OPTIONS.map((opt) => {
            const active = filter === opt;
            return (
              <button
                key={opt}
                type="button"
                onClick={() => setFilter(opt)}
                className={`h-7 px-2 text-[11px] font-medium transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
                  active
                    ? 'bg-violet-800 text-white'
                    : 'text-slate-700 hover:bg-violet-50 hover:text-violet-950'
                }`}
              >
                {opt === 'ALL' ? 'All' : opt.charAt(0) + opt.slice(1).toLowerCase()}
              </button>
            );
          })}
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
              <th className="px-4 py-2">User</th>
              <th className="px-3 py-2">PC / Hostname</th>
              <th className="px-3 py-2">Severity</th>
              <th className="px-3 py-2 text-right">Score</th>
              <th className="px-3 py-2">Detected</th>
              <th className="px-4 py-2 text-right">Logs</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {error ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-xs text-rose-700">
                  Failed to load flagged users: {error.message}
                </td>
              </tr>
            ) : filtered.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-xs text-slate-500">
                  {isLoading
                    ? 'Loading ML & heuristic alerts…'
                    : 'No flagged users match the selected severity level.'}
                </td>
              </tr>
            ) : (
              filtered.map((alert) => {
                const sev = alert.severity.toUpperCase();
                const params = new URLSearchParams();
                if (alert.hostname) params.set('hostname', alert.hostname);
                if (alert.user_name) params.set('user_name', alert.user_name);
                return (
                  <tr
                    key={alert.alert_id}
                    className="hover:bg-violet-50/50 transition-colors"
                    title={alert.summary || undefined}
                  >
                    <td className="px-4 py-2.5 font-medium text-slate-900">
                      {alert.user_name || 'unknown'}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-700">
                      {alert.hostname || alert.endpoint_id || '—'}
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`inline-flex items-center rounded border px-2 py-0.5 text-[10px] tracking-wide ${severityPillClass(sev)}`}
                      >
                        {sev}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono text-slate-900 tabular-nums">
                      {Math.round(alert.risk_score)}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-600 tabular-nums whitespace-nowrap">
                      {alert.created_at ? formatDateTime(alert.created_at) : '—'}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <Link
                        to={`/log-explorer?${params.toString()}`}
                        className={`inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:border-violet-400 hover:bg-violet-50 hover:text-violet-950 ${FOCUS_RING_CLASS}`}
                      >
                        <span>Inspect</span>
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </Link>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
