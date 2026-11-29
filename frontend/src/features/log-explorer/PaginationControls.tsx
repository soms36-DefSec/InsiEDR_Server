import React from 'react';
import { ArrowUp, ChevronDown } from 'lucide-react';
import { Button } from '../../components/ui/Button';

export interface PaginationControlsProps {
  loadedCount: number;
  hasMore: boolean;
  isFetchingNextPage: boolean;
  queryTimeMs?: number;
  dataLagMs?: number;
  partial?: boolean;
  backend?: string;
  onLoadMore: () => void;
  onScrollToTop: () => void;
}

export const PaginationControls: React.FC<PaginationControlsProps> = ({
  loadedCount,
  hasMore,
  isFetchingNextPage,
  queryTimeMs,
  dataLagMs,
  partial,
  backend,
  onLoadMore,
  onScrollToTop,
}) => {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-slate-200 bg-white px-4 py-2 text-xs text-slate-600 shadow-xs">
      <div className="flex flex-wrap items-center gap-3 tabular-nums">
        <span>
          Showing <strong className="font-mono font-semibold text-slate-900">{loadedCount.toLocaleString()}</strong> events
        </span>
        {queryTimeMs !== undefined && (
          <span className="font-mono text-[11px] text-slate-500">
            Query: {queryTimeMs}ms
          </span>
        )}
        {dataLagMs !== undefined && (
          <span className="font-mono text-[11px] text-slate-500">
            Lag: {(dataLagMs / 1000).toFixed(1)}s
          </span>
        )}
        {backend && (
          <span className="rounded border border-violet-200 bg-violet-50 px-1.5 py-0.5 font-mono text-[11px] text-violet-900">
            {backend}
          </span>
        )}
        {partial && (
          <span className="rounded border border-amber-400 bg-amber-50 px-2 py-0.5 text-[11px] font-medium text-amber-900">
            Partial backend results
          </span>
        )}
      </div>

      <div className="flex items-center gap-2">
        <Button
          type="button"
          size="sm"
          variant="secondary"
          onClick={onScrollToTop}
          icon={<ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />}
        >
          Top
        </Button>

        {hasMore ? (
          <Button
            type="button"
            size="sm"
            variant="secondary"
            onClick={onLoadMore}
            isLoading={isFetchingNextPage}
            icon={<ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            Load older events
          </Button>
        ) : (
          <span className="px-2 text-[11px] text-slate-400">End of window</span>
        )}
      </div>
    </div>
  );
};
