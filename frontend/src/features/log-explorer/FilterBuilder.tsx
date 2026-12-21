import React, { useEffect, useMemo, useRef, useState } from 'react';
import { FilterX, Search, X } from 'lucide-react';
import { Button } from '../../components/ui/Button';
import { Input, Select } from '../../components/ui/Input';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import type { EventQueryState, FacetsResponse, SearchScope } from './event.types';

export interface FilterBuilderProps {
  allowPayload?: boolean;
  queryState: EventQueryState;
  facets: FacetsResponse | undefined;
  onPatchFilters: (patch: Partial<EventQueryState['filters']>) => void;
  onChangeSearch: (search: string) => void;
  onChangeScope: (scope: SearchScope) => void;
  onReset: () => void;
}

const DEFAULT_CATEGORIES = ['usb', 'process', 'file', 'network', 'registry', 'auth'];
const SEARCH_DEBOUNCE_MS = 250;

export const FilterBuilder: React.FC<FilterBuilderProps> = ({
  queryState,
  facets,
  onPatchFilters,
  onChangeSearch,
  allowPayload = false,
  onChangeScope,
  onReset,
}) => {
  const { filters } = queryState;
  const [searchDraft, setSearchDraft] = useState(queryState.search);
  const [userDraft, setUserDraft] = useState(filters.user_name || '');
  const [hostDraft, setHostDraft] = useState(filters.hostname || '');

  const searchTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const userTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const hostTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    setSearchDraft(queryState.search);
  }, [queryState.search]);

  useEffect(() => {
    setUserDraft(filters.user_name || '');
  }, [filters.user_name]);

  useEffect(() => {
    setHostDraft(filters.hostname || '');
  }, [filters.hostname]);

  useEffect(() => {
    return () => {
      if (searchTimerRef.current) clearTimeout(searchTimerRef.current);
      if (userTimerRef.current) clearTimeout(userTimerRef.current);
      if (hostTimerRef.current) clearTimeout(hostTimerRef.current);
    };
  }, []);

  const handleSearchInputChange = (nextVal: string) => {
    setSearchDraft(nextVal);
    if (searchTimerRef.current) clearTimeout(searchTimerRef.current);
    searchTimerRef.current = setTimeout(() => {
      onChangeSearch(nextVal);
    }, SEARCH_DEBOUNCE_MS);
  };

  const handleUserInputChange = (nextVal: string) => {
    setUserDraft(nextVal);
    if (userTimerRef.current) clearTimeout(userTimerRef.current);
    userTimerRef.current = setTimeout(() => {
      onPatchFilters({ user_name: nextVal.trim() || null });
    }, SEARCH_DEBOUNCE_MS);
  };

  const flushSearchImmediately = (val: string) => {
    if (searchTimerRef.current) clearTimeout(searchTimerRef.current);
    setSearchDraft(val);
    onChangeSearch(val);
  };

  const flushUserImmediately = (val: string) => {
    if (userTimerRef.current) clearTimeout(userTimerRef.current);
    setUserDraft(val);
    onPatchFilters({ user_name: val.trim() || null });
  };

  const handleHostInputChange = (nextVal: string) => {
    setHostDraft(nextVal);
    if (hostTimerRef.current) clearTimeout(hostTimerRef.current);
    hostTimerRef.current = setTimeout(() => {
      onPatchFilters({ hostname: nextVal.trim() || null });
    }, SEARCH_DEBOUNCE_MS);
  };

  const flushHostImmediately = (val: string) => {
    if (hostTimerRef.current) clearTimeout(hostTimerRef.current);
    setHostDraft(val);
    onPatchFilters({ hostname: val.trim() || null });
  };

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
      {/* Streamlined Search, Scope, Username, and PC/Hostname Filters */}
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-12">
        <div className="relative lg:col-span-6">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <Input
            type="text"
            value={searchDraft}
            onChange={(e) => handleSearchInputChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                flushSearchImmediately(searchDraft);
              }
            }}
            placeholder="Search PC, hostname, agent ID, username, category, action, or parameters..."
            aria-label="Search events"
            data-testid="log-search-input"
            className="w-full pl-8 pr-7"
          />
          {searchDraft && (
            <button
              type="button"
              onClick={() => flushSearchImmediately('')}
              aria-label="Clear search query"
              className={`absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:bg-violet-50 hover:text-violet-900 cursor-pointer ${FOCUS_RING_CLASS}`}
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
            {allowPayload && <option value="payload">Scope: Full Payload</option>}
          </Select>
        </div>

        <div className="lg:col-span-2">
          <Input
            type="text"
            list="soc-user-facets"
            value={userDraft}
            onChange={(e) => handleUserInputChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                flushUserImmediately(userDraft);
              }
            }}
            placeholder="Filter username..."
            aria-label="Filter by username"
            className="w-full"
          />
          <datalist id="soc-user-facets">
            {(facets?.users || []).map((u) => (
              <option key={u.value} value={u.value} />
            ))}
          </datalist>
        </div>

        <div className="lg:col-span-2">
          <Input
            type="text"
            list="soc-host-facets"
            value={hostDraft}
            onChange={(e) => handleHostInputChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                flushHostImmediately(hostDraft);
              }
            }}
            placeholder="Filter PC / hostname..."
            aria-label="Filter by hostname"
            className="w-full"
          />
          <datalist id="soc-host-facets">
            {(facets?.hostnames || []).map((h) => (
              <option key={h.value} value={h.value} />
            ))}
          </datalist>
        </div>
      </div>

      {/* Category Chips & Active Scope Chips */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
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
                    ? 'border-violet-900 bg-violet-800 text-white shadow-xs'
                    : 'border-slate-300 bg-white text-slate-700 hover:border-violet-400 hover:bg-violet-50 hover:text-violet-950'
                }`}
              >
                {cat}
              </button>
            );
          })}
          {filters.endpoint_ids.length > 0 && (
            <span className="inline-flex items-center gap-1 rounded border border-violet-300 bg-violet-50 px-2 py-0.5 font-mono text-[11px] font-medium text-violet-900">
              Endpoint: {filters.endpoint_ids.join(', ')}
            </span>
          )}
          {filters.hostname && (
            <button
              type="button"
              onClick={() => onPatchFilters({ hostname: null })}
              title="Clear host scope filter"
              className={`inline-flex items-center gap-1 rounded border border-violet-300 bg-violet-50 px-2 py-0.5 font-mono text-[11px] font-medium text-violet-900 hover:bg-violet-100 cursor-pointer ${FOCUS_RING_CLASS}`}
            >
              Host: {filters.hostname}
              <X className="h-3 w-3" aria-hidden="true" />
            </button>
          )}
        </div>

        {hasActiveFilters && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={onReset}
            data-testid="reset-filters-btn"
            className="h-7 px-2 text-xs text-violet-900"
            icon={<FilterX className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            Reset filters
          </Button>
        )}
      </div>
    </div>
  );
};
