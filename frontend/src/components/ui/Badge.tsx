import React from 'react';
import {
  AlertCircle,
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  CircleSlash,
  Info,
  PauseCircle,
  WifiOff,
  XCircle,
} from 'lucide-react';
import type { RiskLevel } from '../../types/soc';
import {
  getSeverityMeta,
  getStatusToneClass,
  normalizeSeverityTier,
} from '../../styles/monochrome';

export interface BadgeProps {
  level?: RiskLevel | string | number;
  children?: React.ReactNode;
  variant?: 'risk' | 'status' | 'neutral' | 'collector';
  className?: string;
  size?: 'sm' | 'md';
}

function renderSeverityIcon(level: RiskLevel | string | number | undefined): React.ReactNode {
  const tier = normalizeSeverityTier(level);
  if (tier === 'CRITICAL') return <AlertOctagon className="h-3 w-3 shrink-0" aria-hidden="true" />;
  if (tier === 'HIGH') return <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />;
  if (tier === 'MEDIUM') return <AlertCircle className="h-3 w-3 shrink-0" aria-hidden="true" />;
  return <Info className="h-3 w-3 shrink-0" aria-hidden="true" />;
}

function renderStatusIcon(rawStatus: string | undefined): React.ReactNode {
  const s = String(rawStatus || '').trim().toLowerCase();
  if (s === 'online' || s === 'active' || s === 'healthy' || s === 'live' || s === 'ok' || s === 'enabled') {
    return <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />;
  }
  if (s === 'paused' || s === 'partial' || s === 'warning') {
    return <PauseCircle className="h-3 w-3 shrink-0" aria-hidden="true" />;
  }
  if (s === 'disconnected' || s === 'offline') {
    return <WifiOff className="h-3 w-3 shrink-0" aria-hidden="true" />;
  }
  if (s === 'failed' || s === 'error' || s === 'critical') {
    return <XCircle className="h-3 w-3 shrink-0" aria-hidden="true" />;
  }
  return <CircleSlash className="h-3 w-3 shrink-0" aria-hidden="true" />;
}

function formatStatusLabel(rawStatus: string | undefined): string {
  const s = String(rawStatus || '').trim();
  if (!s) return 'Unknown';
  return s.charAt(0).toUpperCase() + s.slice(1).toLowerCase();
}

export const Badge: React.FC<BadgeProps> = ({
  level,
  children,
  variant = 'risk',
  className = '',
  size = 'md',
}) => {
  const sizeClass =
    size === 'sm' ? 'px-1.5 py-0.5 text-[11px] gap-1' : 'px-2 py-0.5 text-xs gap-1.5';

  if (variant === 'neutral' || variant === 'collector') {
    return (
      <span
        className={`inline-flex items-center rounded border border-violet-200 bg-violet-50 font-mono font-medium text-violet-900 ${sizeClass} ${className}`}
      >
        {children ?? level}
      </span>
    );
  }

  if (variant === 'status') {
    const raw = level !== undefined ? String(level) : '';
    const toneClass = getStatusToneClass(raw);
    return (
      <span
        className={`inline-flex items-center rounded border whitespace-nowrap ${sizeClass} ${toneClass} ${className}`}
      >
        {renderStatusIcon(raw)}
        <span>{children ?? formatStatusLabel(raw)}</span>
      </span>
    );
  }

  const meta = getSeverityMeta(level);
  return (
    <span
      className={`inline-flex items-center rounded border whitespace-nowrap ${sizeClass} ${meta.badgeClass} ${className}`}
    >
      {renderSeverityIcon(level)}
      <span>{children ?? meta.label}</span>
    </span>
  );
};
