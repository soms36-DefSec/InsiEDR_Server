import React, { useEffect, useState } from 'react';
import { Filter, Lock, Search, X } from 'lucide-react';
import { useSessionStore } from '../../stores/session.store';
import type { EventQueryState, FacetsResponse, SearchScope } from './event.types';

export interface FilterBuilderProps {
  queryState: EventQueryState;
  facets?: FacetsResponse;
  onUpdateState: (updater: (prev: EventQueryState) => EventQueryState) => void;
  onResetFilters: () => void;
}

const CATEGORY_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'process', label: 'Process' },
  { value: 'file', label: 'File' },
  { value: 'network', label: 'Network' },
  { value: 'usb', label: 'USB' },
  { value: 'auth', label: 'Auth' },
  { value: 'registry', label: 'Registry' },
  { value: 'dns', label: 'DNS' },
];

const SEVERITY_OPTIONS = [
  { value: 0, label: 'All severities' },
  { value: 20, label: 'Low+ (20+)' },
  { value: 40, label: 'Medium+ (40+)' },
  { value: 70, label: 'High+ (70+)' },
  { value: 90, label: 'Critical (90+)' },
];

export const FilterBuilder: React.FC<FilterBuilderProps> = ({
  queryState,
  facets,
  onUpdateState,
  onResetFilters,
}) => {
  const canSearchPayload = useSessionStore((s) => s.hasPermission('events:search_payload'));

  const [searchDraft, setSearchDraft] = useState(queryState.search);
  const [hostDraft, setHostDraft] = useState(queryState.filters.hostname || '');
  const [userDraft, setUserDraft] = useState(queryState.filters.user_name || '');
  const [procDraft, setProcDraft] = useState(queryState.filters.process_name || '');

  useEffect(() => {
    setSearchDraft(queryState.search);
  }, [queryState.search]);

  useEffect(() => {
    setHostDraft(queryState.filters.hostname || '');
  }, [queryState.filters.hostname]);

  useEffect(() => {
    setUserDraft(queryState.filters.user_name || '');
  }, [queryState.filters.user_name]);

  useEffect(() => {
    setProcDraft(queryState.filters.process_name || '');
  }, [queryState.filters.process_name]);

  // Debounce text search 350ms to protect ClickHouse & HDD IOPS while typing
  useEffect(() => {
    if (searchDraft === queryState.search) return;
    const timer = setTimeout(() => {
      onUpdateState((prev) => ({ ...prev, search: searchDraft }));
    }, 350);
    return () => clearTimeout(timer);
  }, [searchDraft, queryState.search, onUpdateState]);

  const toggleCategory = (category: string) => {
    onUpdateState((prev) => {
      const existing = prev.filters.event_types;
      const next = existing.includes(category)
        ? existing.filter((c) => c !== category)
        : [...existing, category];
      return {
        ...prev,
        filters: { ...prev.filters, event_types: next },
      };
    });
  };

  const handleScopeChange = (scope: SearchScope) => {
    if (scope === 'payload' && !canSearchPayload) return;
    onUpdateState((prev) => ({ ...prev, searchScope: scope }));
  };

  const applyEntityFilters = (e: React.FormEvent) => {
    e.preventDefault();
    onUpdateState((prev) => ({
      ...prev,
      search: searchDraft,
      filters: {
        ...prev.filters,
        hostname: hostDraft.trim() || null,
        user_name: userDraft.trim() || null,
        process_name: procDraft.trim() || null,
      },
    }));
  };

  const hasActiveFilters =
    Boolean(queryState.search) ||
    queryState.filters.event_types.length > 0 ||
    queryState.filters.endpoint_ids.length > 0 ||
    queryState.filters.statuses.length > 0 ||
    queryState.filters.severity_min > 0 ||
    Boolean(queryState.filters.hostname) ||
    Boolean(queryState.filters.user_name) ||
    Boolean(queryState.filters.process_name);

  return (
    <div className="space-y-3 rounded-lg border border-slate-200 bg-white p-4 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
      <form onSubmit={applyEntityFilters} className="grid grid-cols-1 gap-2.5 lg:grid-cols-12">
        <div className="relative lg:col-span-5">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input
            type="search"
            value={searchDraft}
            onChange={(e) => setSearchDraft(e.target.value)}
            placeholder="Search hostname, user, collector or event text..."
            aria-label="Search telemetry events"
            data-testid="event-search-input"
            className="w-full rounded-md border border-slate-300 bg-white py-1.5 pl-9 pr-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
          />
        </div>

        <div className="lg:col-span-2">
          <input
            type="text"
            list="soc-facet-hosts"
            value={hostDraft}
            onChange={(e) => setHostDraft(e.target.value)}
            onBlur={() =>
              onUpdateState((prev) => ({
                ...prev,
                filters: { ...prev.filters, hostname: hostDraft.trim() || null },
              }))
            }
            placeholder="Host filter..."
            aria-label="Filter by hostname"
            className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
          />
          <datalist id="soc-facet-hosts">
            {(facets?.hostnames || []).map((f) => (
              <option key={f.value} value={f.value} />
            ))}
          </datalist>
        </div>

        <div className="lg:col-span-2">
          <input
            type="text"
            list="soc-facet-users"
            value={userDraft}
            onChange={(e) => setUserDraft(e.target.value)}
            onBlur={() =>
              onUpdateState((prev) => ({
                ...prev,
                filters: { ...prev.filters, user_name: userDraft.trim() || null },
              }))
            }
            placeholder="User filter..."
            aria-label="Filter by username"
            className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
          />
          <datalist id="soc-facet-users">
            {(facets?.users || []).map((f) => (
              <option key={f.value} value={f.value} />
            ))}
          </datalist>
        </div>

        <div className="lg:col-span-2">
          <input
            type="text"
            list="soc-facet-processes"
            value={procDraft}
            onChange={(e) => setProcDraft(e.target.value)}
            onBlur={() =>
              onUpdateState((prev) => ({
                ...prev,
                filters: { ...prev.filters, process_name: procDraft.trim() || null },
              }))
            }
            placeholder="Process filter..."
            aria-label="Filter by process name"
            className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
          />
          <datalist id="soc-facet-processes">
            {(facets?.processes || []).map((f) => (
              <option key={f.value} value={f.value} />
            ))}
          </datalist>
        </div>

        <div className="flex items-center justify-end lg:col-span-1">
          <button
            type="submit"
            className="w-full rounded-md bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 transition-colors cursor-pointer"
          >
            Apply
          </button>
        </div>
      </form>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 inline-flex items-center gap-1 text-xs font-medium text-slate-500">
            <Filter className="h-3.5 w-3.5" />
            Category:
          </span>
          <button
            type="button"
            onClick={() =>
              onUpdateState((prev) => ({
                ...prev,
                filters: { ...prev.filters, event_types: [] },
              }))
            }
            className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
              queryState.filters.event_types.length === 0
                ? 'border-blue-600 bg-blue-50 text-blue-700'
                : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
            }`}
          >
            All
          </button>
          {CATEGORY_OPTIONS.map((cat) => {
            const selected = queryState.filters.event_types.includes(cat.value);
            return (
              <button
                key={cat.value}
                type="button"
                onClick={() => toggleCategory(cat.value)}
                data-testid={`category-chip-${cat.value}`}
                className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                  selected
                    ? 'border-blue-600 bg-blue-600 text-white'
                    : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
                }`}
              >
                {cat.label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={queryState.filters.severity_min}
            onChange={(e) =>
              onUpdateState((prev) => ({
                ...prev,
                filters: { ...prev.filters, severity_min: Number(e.target.value) },
              }))
            }
            aria-label="Minimum severity"
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700"
          >
            {SEVERITY_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <div className="inline-flex rounded-md border border-slate-200 bg-slate-50 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => handleScopeChange('metadata')}
              className={`rounded px-2 py-1 font-medium cursor-pointer ${
                queryState.searchScope === 'metadata'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Metadata
            </button>
            <button
              type="button"
              onClick={() => handleScopeChange('payload')}
              disabled={!canSearchPayload}
              title={
                canSearchPayload
                  ? 'Deep search inside JSON payloads'
                  : 'Requires soc_analyst role (events:search_payload)'
              }
              className={`inline-flex items-center gap-1 rounded px-2 py-1 font-medium ${
                !canSearchPayload
                  ? 'cursor-not-allowed text-slate-400'
                  : queryState.searchScope === 'payload'
                    ? 'bg-white text-slate-900 shadow-xs cursor-pointer'
                    : 'text-slate-600 hover:text-slate-900 cursor-pointer'
              }`}
            >
              {!canSearchPayload && <Lock className="h-3 w-3" />}
              Payload
            </button>
          </div>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={onResetFilters}
              className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 cursor-pointer"
            >
              <X className="h-3.5 w-3.5" />
              Clear filters
            </button>
          )}
        </div>
      </div>

      {queryState.filters.endpoint_ids.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <span className="text-slate-500">Pinned endpoints:</span>
          {queryState.filters.endpoint_ids.map((eid) => (
            <span
              key={eid}
              className="inline-flex items-center gap-1 rounded bg-slate-100 px-2 py-0.5 font-mono text-slate-800"
            >
              {eid}
              <button
                type="button"
                onClick={() =>
                  onUpdateState((prev) => ({
                    ...prev,
                    filters: {
                      ...prev.filters,
                      endpoint_ids: prev.filters.endpoint_ids.filter((id) => id !== eid),
                    },
                  }))
                }
                aria-label={`Remove endpoint ${eid}`}
                className="text-slate-500 hover:text-slate-900 cursor-pointer"
              >
                <X className="h-3 w-3" />
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  );
};
