import React from 'react';
import {
  AlertTriangle,
  ArrowUp,
  History,
  Pause,
  PauseCircle,
  Play,
  Radio,
  RefreshCw,
  WifiOff,
} from 'lucide-react';
import type { ExplorerMode, WSConnectionState } from '../../types/soc';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';

export interface LiveEventIndicatorProps {
  mode: ExplorerMode;
  wsStatus: WSConnectionState;
  pendingEvents: number;
  lastWatermark: string | null;
  onToggleLivePause: () => void;
  onJumpToLatest: () => void;
}

interface WsBadgeMeta {
  label: string;
  className: string;
  Icon: React.ComponentType<{ className?: string }>;
}

const WS_BADGE_MAP: Record<WSConnectionState, WsBadgeMeta> = {
  connected: {
    label: 'Live',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-800 font-medium',
    Icon: Radio,
  },
  connecting: {
    label: 'Connecting',
    className: 'border-slate-300 bg-slate-50 text-slate-700',
    Icon: RefreshCw,
  },
  reconnecting: {
    label: 'Reconnecting',
    className: 'border-amber-400 bg-amber-50 text-amber-900 font-medium',
    Icon: RefreshCw,
  },
  resyncing: {
    label: 'Syncing',
    className: 'border-violet-300 bg-violet-50 text-violet-900 font-medium',
    Icon: RefreshCw,
  },
  degraded: {
    label: 'Degraded',
    className: 'border-amber-500 bg-amber-50 text-amber-900 font-semibold',
    Icon: AlertTriangle,
  },
  disconnected: {
    label: 'Disconnected',
    className: 'border-rose-800 bg-rose-700 text-white font-semibold',
    Icon: WifiOff,
  },
  failed: {
    label: 'Disconnected',
    className: 'border-rose-800 bg-rose-700 text-white font-semibold',
    Icon: WifiOff,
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
  const WsIcon = wsMeta.Icon;

  return (
    <div className="flex flex-wrap items-center gap-2">
      <span
        data-testid="ws-status-indicator"
        className={`inline-flex h-8 items-center gap-1.5 rounded border px-2.5 text-xs ${wsMeta.className}`}
        title={lastWatermark ? `Watermark: ${lastWatermark}` : 'Notification channel status'}
      >
        <WsIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{wsMeta.label}</span>
      </span>

      <button
        type="button"
        onClick={onToggleLivePause}
        data-testid="live-pause-toggle"
        className={`inline-flex h-8 items-center gap-1.5 rounded border px-3 text-xs font-medium transition-colors cursor-pointer ${FOCUS_RING_CLASS} ${
          mode === 'live'
            ? 'border-violet-900 bg-violet-800 text-white hover:bg-violet-900'
            : 'border-slate-300 bg-white text-slate-800 hover:border-violet-400 hover:bg-violet-50'
        }`}
      >
        {mode === 'live' ? (
          <>
            <Pause className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>Stream live · Pause</span>
          </>
        ) : mode === 'paused' ? (
          <>
            <PauseCircle className="h-3.5 w-3.5 shrink-0 text-violet-700" aria-hidden="true" />
            <span>Paused · Resume</span>
          </>
        ) : (
          <>
            <History className="h-3.5 w-3.5 shrink-0 text-violet-700" aria-hidden="true" />
            <span>Historical · Resume</span>
          </>
        )}
      </button>

      {pendingEvents > 0 && mode !== 'live' && (
        <button
          type="button"
          onClick={onJumpToLatest}
          data-testid="jump-to-latest-btn"
          className={`inline-flex h-8 items-center gap-1.5 rounded border border-violet-400 bg-violet-50 px-3 text-xs font-semibold text-violet-950 hover:bg-violet-100 cursor-pointer tabular-nums ${FOCUS_RING_CLASS}`}
        >
          <Play className="h-3 w-3 shrink-0" aria-hidden="true" />
          <ArrowUp className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Jump to latest (+{pendingEvents})</span>
        </button>
      )}
    </div>
  );
};
