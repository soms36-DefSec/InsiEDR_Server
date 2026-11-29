import type { RiskLevel } from '../types/soc';

export const ENTERPRISE_FONT_FAMILY =
  'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';

export const VIOLET_THEME = {
  navBg: '#2E1065',
  primary: '#5B21B6',
  primaryDark: '#4C1D95',
  focus: '#7C3AED',
  softBg: '#F5F3FF',
  amber: '#D97706',
  crimson: '#BE123C',
  slate: '#64748B',
  border: '#E2E8F0',
  canvas: '#F8FAFC',
} as const;

export const FOCUS_RING_CLASS =
  'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-violet-600';

export const SURFACE_PANEL_CLASS = 'rounded-md border border-slate-200 bg-white shadow-xs';

export const SURFACE_HEADER_STRIP_CLASS =
  'border-b border-slate-200 bg-slate-50';

export const CONTROL_INPUT_CLASS =
  'h-8 rounded border border-slate-300 bg-white px-2.5 text-xs text-slate-900 placeholder:text-slate-400 transition-colors focus:border-violet-600 focus:outline-none focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-violet-600';

export const CONTROL_SELECT_CLASS =
  'h-8 rounded border border-slate-300 bg-white px-2.5 text-xs text-slate-900 transition-colors focus:border-violet-600 focus:outline-none focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-violet-600';

export type NormalizedSeverityTier = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface SeverityMeta {
  tier: NormalizedSeverityTier;
  label: string;
  badgeClass: string;
  barClass: string;
  thresholdLabel: string;
  color: string;
}

const SEVERITY_META_MAP: Record<NormalizedSeverityTier, SeverityMeta> = {
  CRITICAL: {
    tier: 'CRITICAL',
    label: 'Critical',
    badgeClass: 'border-rose-800 bg-rose-700 text-white font-semibold',
    barClass: 'bg-rose-700',
    thresholdLabel: '>=90',
    color: '#BE123C',
  },
  HIGH: {
    tier: 'HIGH',
    label: 'High',
    badgeClass: 'border-amber-500 bg-amber-50 text-amber-900 font-semibold border-[1.5px]',
    barClass: 'bg-amber-600',
    thresholdLabel: '70-89',
    color: '#D97706',
  },
  MEDIUM: {
    tier: 'MEDIUM',
    label: 'Medium',
    badgeClass: 'border-violet-400 bg-violet-50 text-violet-900 font-medium',
    barClass: 'bg-violet-700',
    thresholdLabel: '40-69',
    color: '#5B21B6',
  },
  LOW: {
    tier: 'LOW',
    label: 'Low',
    badgeClass: 'border-slate-300 bg-slate-50 text-slate-700 font-medium',
    barClass: 'bg-slate-400',
    thresholdLabel: '<40',
    color: '#64748B',
  },
  INFO: {
    tier: 'INFO',
    label: 'Info',
    badgeClass: 'border-slate-200 bg-white text-slate-600 font-normal',
    barClass: 'bg-slate-300',
    thresholdLabel: '<25',
    color: '#94A3B8',
  },
};

export function normalizeSeverityTier(level: RiskLevel | string | number | undefined | null): NormalizedSeverityTier {
  if (typeof level === 'number') {
    if (level >= 80) return 'CRITICAL';
    if (level >= 60) return 'HIGH';
    if (level >= 40) return 'MEDIUM';
    if (level >= 25) return 'LOW';
    return 'INFO';
  }
  const normalized = String(level || '').trim().toUpperCase();
  if (normalized === 'CRITICAL' || normalized === 'CRIT') return 'CRITICAL';
  if (normalized === 'HIGH') return 'HIGH';
  if (normalized === 'MEDIUM' || normalized === 'MED' || normalized === 'WARNING' || normalized === 'PARTIAL') return 'MEDIUM';
  if (normalized === 'INFO' || normalized === 'INFORMATIONAL') return 'INFO';
  return 'LOW';
}

export function getSeverityMeta(level: RiskLevel | string | number | undefined | null): SeverityMeta {
  return SEVERITY_META_MAP[normalizeSeverityTier(level)];
}

export function getStatusToneClass(rawStatus: string | undefined | null): string {
  const s = String(rawStatus || '').trim().toLowerCase();
  if (s === 'online' || s === 'active' || s === 'healthy' || s === 'live' || s === 'ok' || s === 'enabled') {
    return 'border-emerald-300 bg-emerald-50 text-emerald-800 font-medium';
  }
  if (s === 'failed' || s === 'error' || s === 'disconnected' || s === 'down' || s === 'critical') {
    return 'border-rose-800 bg-rose-700 text-white font-semibold';
  }
  if (s === 'paused' || s === 'partial' || s === 'warning' || s === 'reconnecting' || s === 'resyncing') {
    return 'border-amber-400 bg-amber-50 text-amber-900 font-medium';
  }
  return 'border-slate-300 bg-slate-50 text-slate-700 font-medium';
}
