import React, { useMemo } from 'react';
import { FilterX, Search, X } from 'lucide-react';
import { Button } from '../../components/ui/Button';
import { Input, Select } from '../../components/ui/Input';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import type { EventQueryState, FacetsResponse, SearchScope } from './event.types';

export interface FilterBuilderProps {
  queryState: EventQueryState;
  facets: FacetsResponse | undefined;
  onPatchFilters: (patch: Partial<EventQueryState['filters']>) => void;
  onChangeSearch: (search: string) => void;
  onChangeScope: (scope: SearchScope) => void;
  onReset: () => void;
}

const DEFAULT_CATEGORIES = ['usb', 'process', 'file', 'network', 'registry', 'auth'];

const SEVERITY_OPTIONS = [
  { label: 'All severities', value: 0 },
  { label: 'Info (>=10)', value: 10 },
  { label: 'Low (>=25)', value: 25 },
  { label: 'Medium (>=40)', value: 40 },
  { label: 'High (>=60)', value: 60 },
  { label: 'Critical (>=80)', value: 80 },
];

export const FilterBuilder: React.FC<FilterBuilderProps> = ({
  queryState,
  facets,
  onPatchFilters,
  onChangeSearch,
  onChangeScope,
  onReset,
}) => {
  const { filters } = queryState;

  const categories = useMemo(() => {
    const merged = new Set(DEFAULT_CATEGORIES);
    for (const item of facets?.event_types || []) {
      if (item.value) merged.add(item.value);
    }
    return Array.from(merged).slice(0, 10);
  }, [facets]);

  const toggleCategory = (cat: string) => {
    const current = new Set(filters.event_types);
    if (current.has(cat)) {
      current.delete(cat);
    } else {
      current.add(cat);
    }
    onPatchFilters({ event_types: Array.from(current) });
  };

  const hasActiveFilters =
    Boolean(queryState.search.trim()) ||
    filters.event_types.length > 0 ||
    filters.endpoint_ids.length > 0 ||
    filters.severity_min > 0 ||
    Boolean(filters.hostname) ||
    Boolean(filters.user_name) ||
    Boolean(filters.process_name);

  return (
    <div className="space-y-2.5 bg-white px-4 py-2.5">
      {/* Search, Scope, Host, User, Process, Severity */}
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-12">
        <div className="relative lg:col-span-4">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-500"
            aria-hidden="true"
          />
          <Input
            type="text"
            value={queryState.search}
            onChange={(e) => onChangeSearch(e.target.value)}
            placeholder="Search hostname, user, process, path, command..."
            aria-label="Search events"
            data-testid="log-search-input"
            className="w-full pl-8 pr-7"
          />
          {queryState.search && (
            <button
              type="button"
              onClick={() => onChangeSearch('')}
              aria-label="Clear search query"
              className={`absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-neutral-500 hover:bg-neutral-100 hover:text-black cursor-pointer ${FOCUS_RING_CLASS}`}
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>

        <div className="lg:col-span-2">
          <Select
            value={queryState.searchScope}
            onChange={(e) => onChangeScope(e.target.value as SearchScope)}
            aria-label="Search scope"
            className="w-full"
          >
            <option value="metadata">Scope: Metadata</option>
            <option value="payload">Scope: Full Payload</option>
          </Select>
        </div>

        <div className="lg:col-span-2">
          <Input
            type="text"
            list="soc-hostname-facets"
            value={filters.hostname || ''}
            onChange={(e) => onPatchFilters({ hostname: e.target.value || null })}
            placeholder="Endpoint / Host..."
            aria-label="Filter by hostname"
            className="w-full font-mono"
          />
          <datalist id="soc-hostname-facets">
            {(facets?.hostnames || []).map((h) => (
              <option key={h.value} value={h.value} />
            ))}
          </datalist>
        </div>

        <div className="lg:col-span-1">
          <Input
            type="text"
            list="soc-user-facets"
            value={filters.user_name || ''}
            onChange={(e) => onPatchFilters({ user_name: e.target.value || null })}
            placeholder="User..."
            aria-label="Filter by username"
            className="w-full"
          />
          <datalist id="soc-user-facets">
            {(facets?.users || []).map((u) => (
              <option key={u.value} value={u.value} />
            ))}
          </datalist>
        </div>

        <div className="lg:col-span-1">
          <Input
            type="text"
            list="soc-process-facets"
            value={filters.process_name || ''}
            onChange={(e) => onPatchFilters({ process_name: e.target.value || null })}
            placeholder="Process..."
            aria-label="Filter by process"
            className="w-full font-mono"
          />
          <datalist id="soc-process-facets">
            {(facets?.processes || []).map((p) => (
              <option key={p.value} value={p.value} />
            ))}
          </datalist>
        </div>

        <div className="lg:col-span-2">
          <Select
            value={filters.severity_min}
            onChange={(e) => onPatchFilters({ severity_min: Number(e.target.value) })}
            aria-label="Minimum severity"
            className="w-full"
          >
            {SEVERITY_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </Select>
        </div>
      </div>

      {/* Category Chips & Active Endpoint Chips */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[11px] font-semibold uppercase tracking-wide text-neutral-600">
            Category
          </span>
          {categories.map((cat) => {
            const active = filters.event_types.includes(cat);
            return (
              <button
                key={cat}
                type="button"
                onClick={() => toggleCategory(cat)}
                aria-pressed={active}
                data-testid={`filter-category-${cat}`}
                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] font-medium transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
                  active
                    ? 'border-black bg-black text-white'
                    : 'border-neutral-300 bg-white text-neutral-800 hover:border-black hover:bg-neutral-100'
                }`}
              >
                {cat}
              </button>
            );
          })}
          {filters.endpoint_ids.length > 0 && (
            <span className="inline-flex items-center gap-1 rounded border border-black bg-neutral-100 px-2 py-0.5 font-mono text-[11px] font-medium text-black">
              Endpoint: {filters.endpoint_ids.join(', ')}
            </span>
          )}
        </div>

        {hasActiveFilters && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={onReset}
            data-testid="reset-filters-btn"
            className="h-7 px-2 text-xs text-black"
            icon={<FilterX className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            Reset filters
          </Button>
        )}
      </div>
    </div>
  );
};
