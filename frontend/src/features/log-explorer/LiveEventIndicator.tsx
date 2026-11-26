import React from 'react';
import { ArrowUp, Pause, Play, Radio, RefreshCw } from 'lucide-react';
import type { ExplorerMode, WSConnectionState } from '../../types/soc';

export interface LiveEventIndicatorProps {
  mode: ExplorerMode;
  wsStatus: WSConnectionState;
  pendingEvents: number;
  lastWatermark: string | null;
  onToggleLivePause: () => void;
  onJumpToLatest: () => void;
}

const WS_BADGE_MAP: Record<WSConnectionState, { label: string; dotClass: string; badgeClass: string }> = {
  connected: {
    label: 'Stream live',
    dotClass: 'bg-emerald-500 animate-pulse',
    badgeClass: 'bg-emerald-50 text-emerald-800 border-emerald-200',
  },
  connecting: {
    label: 'Connecting',
    dotClass: 'bg-sky-500 animate-pulse',
    badgeClass: 'bg-sky-50 text-sky-800 border-sky-200',
  },
  reconnecting: {
    label: 'Reconnecting',
    dotClass: 'bg-amber-500 animate-pulse',
    badgeClass: 'bg-amber-50 text-amber-800 border-amber-200',
  },
  resyncing: {
    label: 'Resyncing watermark',
    dotClass: 'bg-amber-500 animate-spin',
    badgeClass: 'bg-amber-50 text-amber-800 border-amber-200',
  },
  degraded: {
    label: 'Degraded',
    dotClass: 'bg-orange-500',
    badgeClass: 'bg-orange-50 text-orange-800 border-orange-200',
  },
  disconnected: {
    label: 'Offline',
    dotClass: 'bg-slate-400',
    badgeClass: 'bg-slate-100 text-slate-600 border-slate-200',
  },
  failed: {
    label: 'Auth/Stream failed',
    dotClass: 'bg-red-500',
    badgeClass: 'bg-red-50 text-red-700 border-red-200',
  },
};

export const LiveEventIndicator: React.FC<LiveEventIndicatorProps> = ({
  mode,
  wsStatus,
  pendingEvents,
  lastWatermark,
  onToggleLivePause,
  onJumpToLatest,
}) => {
  const wsMeta = WS_BADGE_MAP[wsStatus];

  return (
    <div className="flex flex-wrap items-center gap-2" role="status" aria-live="polite">
      <span
        className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium ${wsMeta.badgeClass}`}
        title={lastWatermark ? `Watermark: ${lastWatermark}` : 'Notification WebSocket status'}
      >
        <span className={`h-2 w-2 rounded-full ${wsMeta.dotClass}`} />
        {wsMeta.label}
      </span>

      <button
        type="button"
        onClick={onToggleLivePause}
        data-testid="live-pause-toggle"
        className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
          mode === 'live'
            ? 'bg-emerald-600 text-white border-emerald-600 hover:bg-emerald-700'
            : mode === 'historical'
              ? 'bg-slate-100 text-slate-700 border-slate-300 hover:bg-slate-200'
              : 'bg-amber-50 text-amber-900 border-amber-300 hover:bg-amber-100'
        }`}
      >
        {mode === 'live' ? (
          <>
            <Pause className="h-3.5 w-3.5" />
            Pause
          </>
        ) : mode === 'historical' ? (
          <>
            <Radio className="h-3.5 w-3.5" />
            Historical · Go Live
          </>
        ) : (
          <>
            <Play className="h-3.5 w-3.5" />
            Resume Live
          </>
        )}
      </button>

      {pendingEvents > 0 && (
        <button
          type="button"
          onClick={onJumpToLatest}
          data-testid="jump-to-latest-btn"
          className="inline-flex items-center gap-1.5 rounded-md border border-blue-300 bg-blue-50 px-3 py-1.5 text-xs font-semibold text-blue-800 hover:bg-blue-100 transition-colors cursor-pointer"
        >
          <ArrowUp className="h-3.5 w-3.5" />
          {pendingEvents.toLocaleString()} new events · Jump to latest
        </button>
      )}

      {wsStatus === 'resyncing' && (
        <span className="inline-flex items-center gap-1 text-xs text-amber-700">
          <RefreshCw className="h-3 w-3 animate-spin" />
          Reconciling sequence
        </span>
      )}
    </div>
  );
};
