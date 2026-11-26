import React from 'react';
import { ArrowUp, ChevronDown, Database, AlertTriangle } from 'lucide-react';
import { Button } from '../../components/ui/Button';

export interface PaginationControlsProps {
  loadedCount: number;
  hasMore: boolean;
  isFetchingNextPage: boolean;
  isAtTop: boolean;
  queryTimeMs?: number;
  dataLagMs?: number;
  snapshotSeq?: number;
  watermark?: string;
  backend?: string;
  partial?: boolean;
  onLoadMore: () => void;
  onScrollToTop: () => void;
}

export const PaginationControls: React.FC<PaginationControlsProps> = ({
  loadedCount,
  hasMore,
  isFetchingNextPage,
  isAtTop,
  queryTimeMs,
  dataLagMs,
  snapshotSeq,
  watermark,
  backend,
  partial,
  onLoadMore,
  onScrollToTop,
}) => {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 bg-slate-50/90 px-4 py-2.5 text-xs text-slate-600">
      <div className="flex flex-wrap items-center gap-4">
        <span className="font-medium text-slate-800" data-testid="loaded-event-count">
          {loadedCount.toLocaleString()} events loaded
        </span>

        {backend && (
          <span className="inline-flex items-center gap-1 font-mono text-slate-500">
            <Database className="h-3.5 w-3.5" />
            {backend}
          </span>
        )}

        {snapshotSeq !== undefined && snapshotSeq > 0 && (
          <span className="font-mono text-slate-500" title={watermark || undefined}>
            snapshot seq #{snapshotSeq.toLocaleString()}
          </span>
        )}

        {queryTimeMs !== undefined && (
          <span className="font-mono text-slate-500">{queryTimeMs} ms</span>
        )}

        {dataLagMs !== undefined && (
          <span className="font-mono text-slate-500">
            lag {(dataLagMs / 1000).toFixed(1)}s
          </span>
        )}

        {partial && (
          <span className="inline-flex items-center gap-1 rounded bg-amber-100 px-2 py-0.5 font-medium text-amber-800">
            <AlertTriangle className="h-3 w-3" />
            Partial snapshot results
          </span>
        )}
      </div>

      <div className="flex items-center gap-2">
        {!isAtTop && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={onScrollToTop}
            icon={<ArrowUp className="h-3.5 w-3.5" />}
          >
            Top
          </Button>
        )}

        {hasMore ? (
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={onLoadMore}
            isLoading={isFetchingNextPage}
            icon={<ChevronDown className="h-3.5 w-3.5" />}
            data-testid="load-more-events-btn"
          >
            Load older events
          </Button>
        ) : (
          <span className="text-slate-400">End of matching snapshot</span>
        )}
      </div>
    </div>
  );
};
