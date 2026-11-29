import React, { useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  Menu,
  Monitor,
  ScrollText,
  Shield,
  WifiOff,
  X,
} from 'lucide-react';
import type { SystemHealthResponse } from '../types/soc';

interface NavItem {
  to: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { to: '/log-explorer', label: 'Log Explorer', icon: ScrollText },
  { to: '/overview', label: 'SOC Overview', icon: Activity },
];

const NAV_FOCUS_RING =
  'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-violet-400';

export interface TopNavbarProps {
  health: SystemHealthResponse | undefined;
  healthError: boolean;
}

export const TopNavbar: React.FC<TopNavbarProps> = ({
  health,
  healthError,
}) => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const endpointsOnline = health?.endpoints.online ?? 0;
  const endpointsTotal = health?.endpoints.total ?? 0;

  const isHealthy = !healthError && health?.status === 'healthy';
  const isDegraded = Boolean(health && health.status !== 'healthy');

  return (
    <header className="sticky top-0 z-40 border-b border-violet-900 bg-violet-950 text-white shadow-sm">
      <div className="mx-auto flex h-12 max-w-[1800px] items-center justify-between gap-3 px-4 sm:px-6">
        {/* Brand & Strictly Two Core Operational Tabs */}
        <div className="flex min-w-0 items-center gap-5">
          <div className="flex shrink-0 items-center gap-2.5">
            <div className="flex h-7 w-7 items-center justify-center rounded border border-violet-600/70 bg-violet-800 text-white shadow-xs">
              <Shield className="h-3.5 w-3.5" aria-hidden="true" />
            </div>
            <div className="flex items-baseline gap-1.5">
              <span className="text-sm font-semibold tracking-tight text-white">InsiEDR</span>
              <span className="hidden text-[11px] font-medium tracking-wide text-violet-300 sm:inline">
                SOC
              </span>
            </div>
          </div>

          <nav aria-label="SOC Modules" className="hidden items-center gap-1.5 md:flex">
            {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                className={({ isActive }) =>
                  `inline-flex items-center gap-1.5 rounded border px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${NAV_FOCUS_RING} ${
                    isActive
                      ? 'border-violet-500/60 bg-violet-800 text-white shadow-xs'
                      : 'border-transparent text-violet-200 hover:bg-violet-900/70 hover:text-white'
                  }`
                }
              >
                <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>{label}</span>
              </NavLink>
            ))}
          </nav>
        </div>

        {/* Status Indicators */}
        <div className="flex shrink-0 items-center gap-2 sm:gap-3">
          <div className="hidden items-center gap-1.5 border-r border-violet-800 pr-3 text-xs text-violet-200 sm:flex">
            <Monitor className="h-3.5 w-3.5 text-violet-300" aria-hidden="true" />
            <span className="font-mono font-semibold text-white tabular-nums">
              {health ? `${endpointsOnline}/${endpointsTotal}` : '—'}
            </span>
            <span className="hidden text-violet-300 lg:inline">online</span>
          </div>

          {healthError ? (
            <span className="hidden items-center gap-1 rounded border border-rose-400/50 bg-rose-950/70 px-2 py-0.5 text-[11px] font-medium text-rose-100 lg:inline-flex">
              <WifiOff className="h-3 w-3 shrink-0" aria-hidden="true" />
              Health unavailable
            </span>
          ) : isHealthy ? (
            <span className="hidden items-center gap-1 rounded border border-emerald-400/40 bg-emerald-950/60 px-2 py-0.5 text-[11px] font-medium text-emerald-100 lg:inline-flex">
              <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
              System healthy
            </span>
          ) : isDegraded ? (
            <span className="hidden items-center gap-1 rounded border border-amber-400/50 bg-amber-950/60 px-2 py-0.5 text-[11px] font-medium text-amber-100 lg:inline-flex">
              <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
              Degraded
            </span>
          ) : (
            <span className="hidden items-center gap-1 rounded border border-violet-700 bg-violet-900/70 px-2 py-0.5 text-[11px] font-medium text-violet-200 lg:inline-flex">
              Checking
            </span>
          )}

          {health?.telemetry_backend && (
            <span
              className="hidden items-center gap-1 rounded border border-violet-700/80 bg-violet-900/80 px-2 py-0.5 font-mono text-[11px] text-violet-100 xl:inline-flex"
              title="Active telemetry backend"
            >
              <Database className="h-3 w-3 text-violet-300" aria-hidden="true" />
              {health.telemetry_backend}
            </span>
          )}

          <button
            type="button"
            onClick={() => setMobileMenuOpen((o) => !o)}
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileMenuOpen}
            className={`inline-flex h-8 w-8 items-center justify-center rounded border border-violet-700 bg-violet-900 text-white hover:bg-violet-800 md:hidden cursor-pointer ${NAV_FOCUS_RING}`}
          >
            {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {/* Responsive Narrow-Width Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="border-t border-violet-900 bg-violet-950 px-4 py-3 md:hidden">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-violet-800 pb-2 text-xs text-violet-200">
            <span className="flex items-center gap-1.5 font-mono tabular-nums">
              {healthError ? (
                <WifiOff className="h-3.5 w-3.5 text-rose-300" aria-hidden="true" />
              ) : isDegraded ? (
                <AlertTriangle className="h-3.5 w-3.5 text-amber-300" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-300" aria-hidden="true" />
              )}
              {health ? `${endpointsOnline}/${endpointsTotal} endpoints online` : 'Checking health'}
            </span>
          </div>
          <nav aria-label="Mobile SOC Modules" className="grid grid-cols-2 gap-2">
            {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                onClick={() => setMobileMenuOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-1.5 rounded border px-3 py-2 text-xs font-medium ${NAV_FOCUS_RING} ${
                    isActive
                      ? 'border-violet-500/60 bg-violet-800 text-white'
                      : 'border-violet-800 bg-violet-900/60 text-violet-100 hover:bg-violet-900'
                  }`
                }
              >
                <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>{label}</span>
              </NavLink>
            ))}
          </nav>
        </div>
      )}
    </header>
  );
};
