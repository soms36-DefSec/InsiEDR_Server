import React, { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpDown, ChevronLeft, ChevronRight, ExternalLink, Monitor, Search } from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { Input, Select } from '../../components/ui/Input';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import type { EndpointSummary, RiskLevel } from '../../types/soc';
import { formatScore, timeAgo } from '../../utils/formatters';
import { buildEndpointRiskRows, type RiskEventRecord } from './socMatrix.utils';

export interface UserRiskTableProps {
  endpoints: EndpointSummary[];
  riskEvents: RiskEventRecord[];
  selectedHostname?: string | null;
  selectedUser?: string | null;
  filterLevel?: RiskLevel | null;
  onClearFilterLevel?: () => void;
  onSelectEndpoint: (username: string, hostname?: string, agentId?: string) => void;
}

type SortField = 'user' | 'hostname' | 'score' | 'lastSeen';

export const UserRiskTable: React.FC<UserRiskTableProps> = ({
  endpoints,
  riskEvents,
  selectedHostname,
  selectedUser,
  filterLevel,
  onClearFilterLevel,
  onSelectEndpoint,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [sortField, setSortField] = useState<SortField>('score');
  const [sortAsc, setSortAsc] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  const endpointRows = useMemo(
    () => buildEndpointRiskRows(endpoints, riskEvents),
    [endpoints, riskEvents],
  );

  const filtered = useMemo(() => {
    let list = endpointRows.filter((row) => !row.isTest);
    if (filterLevel) {
      list = list.filter((r) => r.level === filterLevel);
    }
    const q = searchTerm.toLowerCase().trim();
    if (!q) return list;
    return list.filter(
      (r) =>
        r.user.toLowerCase().includes(q) ||
        r.hostname.toLowerCase().includes(q) ||
        r.level.toLowerCase().includes(q),
    );
  }, [endpointRows, filterLevel, searchTerm]);

  const sorted = useMemo(() => {
    return [...filtered].sort((a, b) => {
      let cmp: number;
      if (sortField === 'score') cmp = a.score - b.score;
      else if (sortField === 'user') cmp = a.user.localeCompare(b.user);
      else if (sortField === 'hostname') cmp = a.hostname.localeCompare(b.hostname);
      else cmp = new Date(a.lastSeen || 0).getTime() - new Date(b.lastSeen || 0).getTime();
      return sortAsc ? cmp : -cmp;
    });
  }, [filtered, sortField, sortAsc]);

  const totalItems = sorted.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  const currentPage = Math.min(page, totalPages);
  const startIdx = (currentPage - 1) * pageSize;
  const paginated = sorted.slice(startIdx, startIdx + pageSize);

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortAsc((prev) => !prev);
    } else {
      setSortField(field);
      setSortAsc(field === 'hostname' || field === 'user');
    }
  };

  return (
    <Card
      title="Endpoint & User Risk Matrix"
      subtitle="30-minute active threat decay · Select any row to open behavioral assessment"
      action={
        <div className="flex flex-wrap items-center gap-2">
          {filterLevel && onClearFilterLevel && (
            <button
              type="button"
              onClick={onClearFilterLevel}
              className={`rounded text-xs font-medium text-black underline cursor-pointer ${FOCUS_RING_CLASS}`}
            >
              Reset ({filterLevel})
            </button>
          )}
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-500"
              aria-hidden="true"
            />
            <Input
              type="text"
              placeholder="Filter hostname or user..."
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setPage(1);
              }}
              aria-label="Filter matrix endpoints"
              className="w-52 pl-8"
            />
          </div>
        </div>
      }
      noPadding
    >
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-neutral-200 bg-neutral-50 text-[11px] font-semibold uppercase tracking-wide text-neutral-700">
              <th className="px-4 py-2.5 w-28">Status</th>
              <th className="px-4 py-2.5">
                <button
                  type="button"
                  onClick={() => toggleSort('hostname')}
                  className={`inline-flex items-center gap-1 uppercase hover:text-black cursor-pointer ${FOCUS_RING_CLASS}`}
                >
                  <span>Hostname</span>
                  <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                </button>
              </th>
              <th className="px-4 py-2.5">
                <button
                  type="button"
                  onClick={() => toggleSort('user')}
                  className={`inline-flex items-center gap-1 uppercase hover:text-black cursor-pointer ${FOCUS_RING_CLASS}`}
                >
                  <span>User</span>
                  <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                </button>
              </th>
              <th className="px-4 py-2.5 w-44 text-right">
                <button
                  type="button"
                  onClick={() => toggleSort('score')}
                  className={`inline-flex items-center justify-end gap-1 uppercase hover:text-black cursor-pointer ${FOCUS_RING_CLASS}`}
                >
                  <span>Risk Score</span>
                  <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                </button>
              </th>
              <th className="px-4 py-2.5 w-28">Severity</th>
              <th className="px-4 py-2.5">Active Scenarios</th>
              <th className="px-4 py-2.5 w-28 text-right">
                <button
                  type="button"
                  onClick={() => toggleSort('lastSeen')}
                  className={`inline-flex items-center justify-end gap-1 uppercase hover:text-black cursor-pointer ${FOCUS_RING_CLASS}`}
                >
                  <span>Last Seen</span>
                  <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                </button>
              </th>
              <th className="px-4 py-2.5 w-20 text-right">Logs</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-neutral-200 bg-white">
            {paginated.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-xs text-neutral-600">
                  No endpoint records match the filter criteria.
                </td>
              </tr>
            ) : (
              paginated.map((row) => {
                const isSelected = selectedHostname
                  ? selectedHostname === row.hostname
                  : selectedUser === row.user;
                return (
                  <tr
                    key={row.agentId}
                    tabIndex={0}
                    onClick={() => onSelectEndpoint(row.user, row.hostname, row.agentId)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelectEndpoint(row.user, row.hostname, row.agentId);
                      }
                    }}
                    className={`cursor-pointer transition-colors ${FOCUS_RING_CLASS} ${
                      isSelected ? 'bg-neutral-100 font-medium' : 'bg-white hover:bg-neutral-50'
                    }`}
                  >
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <Badge variant="status" level={row.isOnline ? 'online' : 'offline'} size="sm" />
                    </td>
                    <td className="px-4 py-2.5 max-w-[180px]">
                      <div className="flex min-w-0 items-center gap-1.5 font-mono font-semibold text-black">
                        <Monitor className="h-3.5 w-3.5 shrink-0 text-neutral-700" aria-hidden="true" />
                        <span className="truncate" title={row.hostname}>
                          {row.hostname}
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-2.5 max-w-[140px]">
                      <span className="block truncate text-neutral-800" title={row.user}>
                        {row.user}
                      </span>
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center justify-end gap-2">
                        <div className="h-1.5 w-20 overflow-hidden rounded-sm border border-neutral-200 bg-neutral-100">
                          <div
                            className="h-full bg-black"
                            style={{ width: `${Math.min(100, Math.max(0, row.score))}%` }}
                          />
                        </div>
                        <span className="w-11 text-right font-mono font-semibold text-black tabular-nums">
                          {formatScore(row.score)}
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-2.5">
                      <Badge variant="risk" level={row.level} size="sm" />
                    </td>
                    <td className="px-4 py-2.5 max-w-[220px]">
                      <div className="flex flex-wrap items-center gap-1">
                        {row.scenarios.length > 0 ? (
                          row.scenarios.slice(0, 2).map((s, idx) => (
                            <span
                              key={`${s.id}-${idx}`}
                              className="max-w-[140px] truncate rounded border border-neutral-300 bg-white px-1.5 py-0.5 text-[11px] font-medium text-black"
                              title={s.desc}
                            >
                              {s.id}
                            </span>
                          ))
                        ) : (
                          <span className="text-[11px] text-neutral-600">
                            {row.isDecayed && row.historicalScore
                              ? `Historical (${formatScore(row.historicalScore)})`
                              : 'Nominal'}
                          </span>
                        )}
                        {row.scenarios.length > 2 && (
                          <span className="font-mono text-[10px] text-neutral-600">
                            +{row.scenarios.length - 2}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-neutral-700 tabular-nums whitespace-nowrap">
                      {timeAgo(row.lastSeen)}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <Link
                        to={`/log-explorer?hostname=${encodeURIComponent(row.hostname)}&time=24h`}
                        onClick={(e) => e.stopPropagation()}
                        title={`Explore logs for ${row.hostname}`}
                        className={`inline-flex items-center gap-1 rounded border border-neutral-300 bg-white px-2 py-0.5 text-[11px] font-medium text-black hover:border-black hover:bg-neutral-100 ${FOCUS_RING_CLASS}`}
                      >
                        <span>Logs</span>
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

      {/* Pagination Footer */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-neutral-200 bg-white px-4 py-2.5 text-xs text-neutral-700">
        <div className="tabular-nums">
          Showing <strong className="font-mono text-black">{totalItems === 0 ? 0 : startIdx + 1}</strong>–
          <strong className="font-mono text-black">{Math.min(startIdx + pageSize, totalItems)}</strong> of{' '}
          <strong className="font-mono text-black">{totalItems}</strong> endpoints
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5">
            <span>Rows</span>
            <Select
              value={pageSize}
              onChange={(e) => {
                setPageSize(Number(e.target.value));
                setPage(1);
              }}
              aria-label="Rows per page"
              className="h-7 px-2"
            >
              <option value={10}>10</option>
              <option value={25}>25</option>
              <option value={50}>50</option>
            </Select>
          </div>

          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={currentPage <= 1}
              icon={<ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Prev
            </Button>
            <span className="px-1.5 font-mono tabular-nums text-black">
              {currentPage}/{totalPages}
            </span>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={currentPage >= totalPages}
              icon={<ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Next
            </Button>
          </div>
        </div>
      </div>
    </Card>
  );
};
