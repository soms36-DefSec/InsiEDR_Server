import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Activity, LogOut, Menu, ShieldAlert } from 'lucide-react';
import { fetchAlerts, fetchSystemHealth, logoutAuthSession } from '../services/api.client';
import { useConnectionStore } from '../stores/connection.store';
import { useSessionStore } from '../stores/session.store';
import { useWorkspaceStore } from '../stores/workspace.store';

export interface GlobalStatusBarProps {
  onToggleMobileNav: () => void;
}

export const GlobalStatusBar: React.FC<GlobalStatusBarProps> = ({ onToggleMobileNav }) => {
  const session = useSessionStore((s) => s.session);
  const wsStatus = useConnectionStore((s) => s.status);
  const mode = useWorkspaceStore((s) => s.mode);

  const healthQuery = useQuery({
    queryKey: ['system-health'],
    queryFn: ({ signal }) => fetchSystemHealth(signal),
    refetchInterval: () => (typeof document !== 'undefined' && document.visibilityState === 'visible' ? 30_000 : false),
    staleTime: 15_000,
  });

  const alertsQuery = useQuery({
    queryKey: ['alerts', 'summary'],
    queryFn: ({ signal }) => fetchAlerts({ limit: 50 }, signal),
    refetchInterval: () => (typeof document !== 'undefined' && document.visibilityState === 'visible' ? 30_000 : false),
    staleTime: 15_000,
  });

  const health = healthQuery.data;
  const openAlerts = alertsQuery.data?.counts.open ?? 0;

  const healthTone = !health
    ? 'bg-slate-100 text-slate-600 border-slate-200'
    : health.status === 'healthy'
      ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
      : health.status === 'degraded'
        ? 'bg-amber-50 text-amber-800 border-amber-200'
        : 'bg-red-50 text-red-800 border-red-200';

  const handleLogout = async () => {
    try {
      const next = await logoutAuthSession();
      useSessionStore.getState().setSession(next);
      useSessionStore.getState().clearAuthExpired();
    } catch {
      useSessionStore.getState().setSession({
        authenticated: false,
        auth_required: true,
        roles: [],
        permissions: [],
      });
    }
  };

  return (
    <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-white px-4 py-2.5 lg:px-6">
      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={onToggleMobileNav}
          aria-label="Toggle navigation"
          className="rounded-md border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-50 lg:hidden cursor-pointer"
        >
          <Menu className="h-4 w-4" />
        </button>

        <Link
          to="/storage-health"
          className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold ${healthTone}`}
        >
          <Activity className="h-3.5 w-3.5" />
          System {health?.status ?? 'checking'}
        </Link>

        <div className="hidden items-center gap-4 text-xs text-slate-600 sm:flex">
          <span>
            Online endpoints:{' '}
            <strong className="font-mono text-slate-900">
              {health ? `${health.endpoints.online} / ${health.endpoints.total}` : '—'}
            </strong>
          </span>
          <span>
            Queue lag:{' '}
            <strong className="font-mono text-slate-900">
              {health ? `${health.ingestion.oldest_queued_seconds.toFixed(1)}s` : '—'}
            </strong>
          </span>
          <Link to="/detections" className="inline-flex items-center gap-1 hover:text-slate-900">
            <ShieldAlert className="h-3.5 w-3.5 text-amber-600" />
            Open detections:{' '}
            <strong className="font-mono text-slate-900">{openAlerts}</strong>
          </Link>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="rounded border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-700">
          {mode.toUpperCase()} · WS {wsStatus}
        </span>

        {session?.actor && (
          <span className="hidden rounded border border-slate-200 bg-white px-2 py-1 text-slate-700 md:inline-flex">
            {session.actor} ({(session.roles || []).join(', ') || 'viewer'})
          </span>
        )}

        {session?.auth_required && session.authenticated && (
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign out
          </button>
        )}
      </div>
    </header>
  );
};
