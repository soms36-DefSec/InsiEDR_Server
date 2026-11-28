import type { RiskLevel } from '../types/soc';

export const FOCUS_RING_CLASS =
  'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-black';

export const SURFACE_PANEL_CLASS = 'rounded-md border border-neutral-200 bg-white';

export const SURFACE_HEADER_STRIP_CLASS =
  'border-b border-neutral-200 bg-neutral-50';

export const CONTROL_INPUT_CLASS =
  'h-8 rounded border border-neutral-300 bg-white px-2.5 text-xs text-black placeholder:text-neutral-500 transition-colors focus:border-black focus:outline-none focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-black';

export const CONTROL_SELECT_CLASS =
  'h-8 rounded border border-neutral-300 bg-white px-2.5 text-xs text-black transition-colors focus:border-black focus:outline-none focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-black';

export type NormalizedSeverityTier = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface SeverityMeta {
  tier: NormalizedSeverityTier;
  label: string;
  badgeClass: string;
  barClass: string;
  thresholdLabel: string;
}

const SEVERITY_META_MAP: Record<NormalizedSeverityTier, SeverityMeta> = {
  CRITICAL: {
    tier: 'CRITICAL',
    label: 'Critical',
    badgeClass: 'border-black bg-black text-white font-semibold',
    barClass: 'bg-black',
    thresholdLabel: '>=90',
  },
  HIGH: {
    tier: 'HIGH',
    label: 'High',
    badgeClass: 'border-black bg-white text-black font-semibold border-[1.5px]',
    barClass: 'bg-neutral-800',
    thresholdLabel: '70-89',
  },
  MEDIUM: {
    tier: 'MEDIUM',
    label: 'Medium',
    badgeClass: 'border-neutral-600 bg-neutral-100 text-black font-medium',
    barClass: 'bg-neutral-500',
    thresholdLabel: '40-69',
  },
  LOW: {
    tier: 'LOW',
    label: 'Low',
    badgeClass: 'border-neutral-300 bg-white text-neutral-800 font-medium',
    barClass: 'bg-neutral-400',
    thresholdLabel: '<40',
  },
  INFO: {
    tier: 'INFO',
    label: 'Info',
    badgeClass: 'border-neutral-200 bg-white text-neutral-600 font-normal',
    barClass: 'bg-neutral-300',
    thresholdLabel: '<25',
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
    return 'border-black bg-white text-black font-medium';
  }
  if (s === 'failed' || s === 'error' || s === 'disconnected' || s === 'down' || s === 'critical') {
    return 'border-black bg-black text-white font-semibold';
  }
  return 'border-neutral-400 bg-neutral-100 text-neutral-800 font-medium';
}
