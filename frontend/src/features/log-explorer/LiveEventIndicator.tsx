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
    className: 'border-black bg-white text-black font-medium',
    Icon: Radio,
  },
  connecting: {
    label: 'Connecting',
    className: 'border-neutral-400 bg-neutral-50 text-neutral-800',
    Icon: RefreshCw,
  },
  reconnecting: {
    label: 'Reconnecting',
    className: 'border-neutral-600 bg-neutral-100 text-black font-medium',
    Icon: RefreshCw,
  },
  resyncing: {
    label: 'Syncing',
    className: 'border-neutral-600 bg-neutral-100 text-black font-medium',
    Icon: RefreshCw,
  },
  degraded: {
    label: 'Degraded',
    className: 'border-black bg-neutral-100 text-black font-semibold',
    Icon: AlertTriangle,
  },
  disconnected: {
    label: 'Disconnected',
    className: 'border-black bg-black text-white font-semibold',
    Icon: WifiOff,
  },
  failed: {
    label: 'Disconnected',
    className: 'border-black bg-black text-white font-semibold',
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
            ? 'border-black bg-black text-white hover:bg-neutral-800'
            : 'border-neutral-300 bg-white text-black hover:border-black hover:bg-neutral-100'
        }`}
      >
        {mode === 'live' ? (
          <>
            <Pause className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>Stream live · Pause</span>
          </>
        ) : mode === 'paused' ? (
          <>
            <PauseCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>Paused · Resume</span>
          </>
        ) : (
          <>
            <History className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>Historical · Resume</span>
          </>
        )}
      </button>

      {pendingEvents > 0 && mode !== 'live' && (
        <button
          type="button"
          onClick={onJumpToLatest}
          data-testid="jump-to-latest-btn"
          className={`inline-flex h-8 items-center gap-1.5 rounded border border-black bg-white px-3 text-xs font-semibold text-black hover:bg-neutral-100 cursor-pointer tabular-nums ${FOCUS_RING_CLASS}`}
        >
          <Play className="h-3 w-3 shrink-0" aria-hidden="true" />
          <ArrowUp className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Jump to latest (+{pendingEvents})</span>
        </button>
      )}
    </div>
  );
};
