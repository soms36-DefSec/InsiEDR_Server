import React, { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ExternalLink, Search, X } from 'lucide-react';
import type { EndpointSummary } from '../../types/soc';
import { Input } from '../../components/ui/Input';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import { formatDateTime } from '../../utils/formatters';

export interface EndpointTableProps {
  endpoints: EndpointSummary[];
  eventCountByHost: Map<string, number>;
  isLoading: boolean;
  error?: Error | null;
}

type StatusFilter = 'all' | 'online' | 'offline';

export const EndpointTable: React.FC<EndpointTableProps> = ({
  endpoints,
  eventCountByHost,
  isLoading,
  error,
}) => {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return endpoints.filter((ep) => {
      if (statusFilter !== 'all' && ep.status !== statusFilter) {
        return false;
      }
      if (!q) return true;
      return (
        ep.hostname.toLowerCase().includes(q) ||
        ep.agent_id.toLowerCase().includes(q) ||
        ep.endpoint_id.toLowerCase().includes(q) ||
        ep.user_name.toLowerCase().includes(q) ||
        ep.os_version.toLowerCase().includes(q)
      );
    });
  }, [endpoints, search, statusFilter]);

  return (
    <div className="overflow-hidden rounded-md border border-slate-200 bg-white shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-4 py-2.5 text-xs">
        <div className="flex items-center gap-2">
          <span className="font-semibold text-slate-900">Connected PCs &amp; Endpoints</span>
          <span className="rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[11px] text-slate-700 tabular-nums">
            {filtered.length} / {endpoints.length}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-64 max-w-full">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <Input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search PC, hostname, agent ID, user..."
              aria-label="Search endpoints"
              className="h-7 w-full pl-8 pr-7 text-xs"
            />
            {search && (
              <button
                type="button"
                onClick={() => setSearch('')}
                aria-label="Clear endpoint search"
                className={`absolute right-1.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:bg-violet-50 hover:text-violet-900 cursor-pointer ${FOCUS_RING_CLASS}`}
              >
                <X className="h-3 w-3" aria-hidden="true" />
              </button>
            )}
          </div>

          <div className="inline-flex overflow-hidden rounded border border-slate-300 bg-white">
            {(['all', 'online', 'offline'] as StatusFilter[]).map((st) => {
              const active = statusFilter === st;
              return (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStatusFilter(st)}
                  className={`h-7 px-2.5 text-[11px] font-medium capitalize transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
                    active
                      ? 'bg-violet-800 text-white'
                      : 'text-slate-700 hover:bg-violet-50 hover:text-violet-950'
                  }`}
                >
                  {st}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
              <th className="px-4 py-2">PC / Hostname</th>
              <th className="px-3 py-2">Agent ID</th>
              <th className="px-3 py-2">Username</th>
              <th className="px-3 py-2">Status</th>
              <th className="px-3 py-2">Last Heartbeat</th>
              <th className="px-3 py-2 text-right">Events (Window)</th>
              <th className="px-3 py-2">OS Version</th>
              <th className="px-4 py-2 text-right">Logs</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {error ? (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-xs text-rose-700">
                  Failed to load endpoints: {error.message}
                </td>
              </tr>
            ) : filtered.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-xs text-slate-500">
                  {isLoading
                    ? 'Loading registered endpoints…'
                    : 'No endpoints match the current search and status filter.'}
                </td>
              </tr>
            ) : (
              filtered.map((ep) => {
                const isOnline = ep.status === 'online';
                const evCount =
                  eventCountByHost.get(ep.hostname) ??
                  eventCountByHost.get(ep.endpoint_id) ??
                  0;
                return (
                  <tr key={ep.agent_id} className="hover:bg-violet-50/50 transition-colors">
                    <td className="px-4 py-2.5 font-mono font-medium text-slate-900">
                      {ep.hostname || ep.agent_id}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-600" title={ep.agent_id}>
                      {ep.agent_id.length > 18 ? `${ep.agent_id.slice(0, 18)}…` : ep.agent_id}
                    </td>
                    <td className="px-3 py-2.5 text-slate-800">
                      {ep.user_name || '—'}
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-medium ${
                          isOnline
                            ? 'border-emerald-300 bg-emerald-50 text-emerald-800'
                            : 'border-slate-300 bg-slate-50 text-slate-600'
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            isOnline ? 'bg-emerald-600' : 'bg-slate-400'
                          }`}
                          aria-hidden="true"
                        />
                        {isOnline ? 'Online' : 'Offline'}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-600 tabular-nums whitespace-nowrap">
                      {ep.last_seen_at ? formatDateTime(ep.last_seen_at) : '—'}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono text-slate-900 tabular-nums">
                      {evCount.toLocaleString()}
                    </td>
                    <td className="px-3 py-2.5 text-slate-600">
                      {ep.os_version || '—'}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <Link
                        to={`/log-explorer?hostname=${encodeURIComponent(ep.hostname || ep.agent_id)}`}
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
