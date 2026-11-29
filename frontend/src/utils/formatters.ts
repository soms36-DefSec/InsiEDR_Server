import type { RiskLevel } from '../types/soc';

export const THREAT_DECAY_WINDOW_MS = 30 * 60 * 1000;

export function formatScore(score: number | string | null | undefined): string {
  if (score === null || score === undefined || score === '') return '0.0';
  const num = typeof score === 'number' ? score : parseFloat(score);
  if (Number.isNaN(num) || num === 0) return '0.0';
  if (num < 1.0) {
    let s = num.toFixed(6).replace(/0+$/, '');
    if (s.endsWith('.')) s += '0';
    return s;
  }
  if (num < 10.0) {
    let s = num.toFixed(4).replace(/0+$/, '');
    if (s.endsWith('.')) s += '0';
    return s;
  }
  return num.toFixed(2);
}

export function getRiskLevel(score: number | string | null | undefined): RiskLevel {
  const num = typeof score === 'number' ? score : parseFloat(String(score || 0));
  if (num >= 90.0) return 'CRITICAL';
  if (num >= 70.0) return 'HIGH';
  if (num >= 40.0) return 'MEDIUM';
  return 'LOW';
}

export function timeAgo(dateStr: string | null | undefined): string {
  if (!dateStr) return 'N/A';
  const date = new Date(dateStr);
  if (Number.isNaN(date.getTime())) return String(dateStr);

  const seconds = Math.floor((Date.now() - date.getTime()) / 1000);
  if (seconds < 5) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

export function formatDateTime(dateStr: string | null | undefined): string {
  if (!dateStr) return '—';
  const date = new Date(dateStr);
  if (Number.isNaN(date.getTime())) return String(dateStr);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}
