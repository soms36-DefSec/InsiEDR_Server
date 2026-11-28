import React, { useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  Grid2x2,
  HardDrive,
  LogOut,
  Menu,
  Monitor,
  ScrollText,
  Shield,
  ShieldAlert,
  WifiOff,
  X,
} from 'lucide-react';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { FOCUS_RING_CLASS } from '../styles/monochrome';
import type { AlertsResponse, SystemHealthResponse } from '../types/soc';

interface NavItem {
  to: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { to: '/log-explorer', label: 'Log Explorer', icon: ScrollText },
  { to: '/matrix', label: 'SOC Matrix', icon: Grid2x2 },
  { to: '/overview', label: 'SOC Overview', icon: Activity },
  { to: '/endpoints', label: 'Endpoints', icon: Monitor },
  { to: '/detections', label: 'Detections', icon: ShieldAlert },
  { to: '/storage-health', label: 'Storage Health', icon: HardDrive },
];

export interface TopNavbarProps {
  health: SystemHealthResponse | undefined;
  healthError: boolean;
  alerts: AlertsResponse | undefined;
  actor: string;
  onSignOut: () => void;
}

export const TopNavbar: React.FC<TopNavbarProps> = ({
  health,
  healthError,
  alerts,
  actor,
  onSignOut,
}) => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const openAlerts = alerts?.counts.open ?? 0;
  const criticalAlerts = alerts?.counts.critical ?? 0;
  const endpointsOnline = health?.endpoints.online ?? 0;
  const endpointsTotal = health?.endpoints.total ?? 0;

  const isHealthy = !healthError && health?.status === 'healthy';
  const isDegraded = Boolean(health && health.status !== 'healthy');

  return (
    <header className="sticky top-0 z-40 border-b border-neutral-200 bg-white">
      <div className="mx-auto flex h-12 max-w-[1800px] items-center justify-between gap-3 px-4 sm:px-6">
        {/* Brand & Compact Navigation */}
        <div className="flex min-w-0 items-center gap-4">
          <div className="flex shrink-0 items-center gap-2">
            <div className="flex h-7 w-7 items-center justify-center rounded border border-black bg-black text-white">
              <Shield className="h-3.5 w-3.5" aria-hidden="true" />
            </div>
            <div className="flex items-baseline gap-1.5">
              <span className="text-sm font-semibold tracking-tight text-black">InsiEDR</span>
              <span className="hidden text-[11px] font-medium text-neutral-600 sm:inline">SOC</span>
            </div>
          </div>

          <nav aria-label="SOC Modules" className="hidden items-center gap-1 md:flex">
            {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                className={({ isActive }) =>
                  `inline-flex items-center gap-1.5 rounded px-2.5 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${FOCUS_RING_CLASS} ${
                    isActive
                      ? 'bg-black text-white'
                      : 'text-neutral-700 hover:bg-neutral-100 hover:text-black'
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>{label}</span>
                    {to === '/detections' && openAlerts > 0 && (
                      <span
                        aria-hidden="true"
                        title={`${openAlerts} open detections`}
                        className={`ml-0.5 rounded px-1.5 py-0.5 font-mono text-[10px] tabular-nums leading-none ${
                          isActive
                            ? 'bg-white text-black'
                            : criticalAlerts > 0
                              ? 'bg-black text-white'
                              : 'border border-neutral-300 bg-white text-black'
                        }`}
                      >
                        {openAlerts}
                      </span>
                    )}
                  </>
                )}
              </NavLink>
            ))}
          </nav>
        </div>

        {/* Status Indicators & Operator Actions */}
        <div className="flex shrink-0 items-center gap-2 sm:gap-3">
          <div className="hidden items-center gap-1.5 border-r border-neutral-200 pr-3 text-xs text-neutral-700 sm:flex">
            <Monitor className="h-3.5 w-3.5 text-neutral-600" aria-hidden="true" />
            <span className="font-mono font-semibold text-black tabular-nums">
              {health ? `${endpointsOnline}/${endpointsTotal}` : '—'}
            </span>
            <span className="hidden text-neutral-600 lg:inline">online</span>
          </div>

          {healthError ? (
            <Badge variant="status" level="disconnected" size="sm" className="hidden lg:inline-flex">
              Health unavailable
            </Badge>
          ) : isHealthy ? (
            <Badge variant="status" level="healthy" size="sm" className="hidden lg:inline-flex">
              System healthy
            </Badge>
          ) : isDegraded ? (
            <Badge variant="status" level="warning" size="sm" className="hidden lg:inline-flex">
              Degraded
            </Badge>
          ) : (
            <Badge variant="status" level="unknown" size="sm" className="hidden lg:inline-flex">
              Checking
            </Badge>
          )}

          {health?.telemetry_backend && (
            <span
              className="hidden items-center gap-1 rounded border border-neutral-200 bg-white px-2 py-0.5 font-mono text-[11px] text-neutral-700 xl:inline-flex"
              title="Active telemetry backend"
            >
              <Database className="h-3 w-3 text-neutral-600" aria-hidden="true" />
              {health.telemetry_backend}
            </span>
          )}

          <span className="hidden max-w-[140px] truncate font-mono text-xs text-neutral-600 xl:inline">
            {actor}
          </span>

          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={onSignOut}
            icon={<LogOut className="h-3.5 w-3.5" aria-hidden="true" />}
          >
            <span className="hidden sm:inline">Sign out</span>
          </Button>

          <button
            type="button"
            onClick={() => setMobileMenuOpen((o) => !o)}
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileMenuOpen}
            className={`inline-flex h-8 w-8 items-center justify-center rounded border border-neutral-300 bg-white text-black hover:bg-neutral-100 md:hidden cursor-pointer ${FOCUS_RING_CLASS}`}
          >
            {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {/* Responsive Narrow-Width Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="border-t border-neutral-200 bg-white px-4 py-3 md:hidden">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-neutral-200 pb-2 text-xs text-neutral-700">
            <span className="flex items-center gap-1.5 font-mono tabular-nums">
              {healthError ? (
                <WifiOff className="h-3.5 w-3.5" aria-hidden="true" />
              ) : isDegraded ? (
                <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              {health ? `${endpointsOnline}/${endpointsTotal} endpoints online` : 'Checking health'}
            </span>
            <span className="font-mono text-neutral-600">{actor}</span>
          </div>
          <nav aria-label="Mobile SOC Modules" className="grid grid-cols-2 gap-1.5">
            {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                onClick={() => setMobileMenuOpen(false)}
                className={({ isActive }) =>
                  `flex items-center justify-between rounded border px-2.5 py-2 text-xs font-medium ${FOCUS_RING_CLASS} ${
                    isActive
                      ? 'border-black bg-black text-white'
                      : 'border-neutral-200 bg-white text-black hover:bg-neutral-100'
                  }`
                }
              >
                <span className="flex items-center gap-1.5">
                  <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{label}</span>
                </span>
                {to === '/detections' && openAlerts > 0 && (
                  <span className="font-mono text-[10px] tabular-nums">{openAlerts}</span>
                )}
              </NavLink>
            ))}
          </nav>
        </div>
      )}
    </header>
  );
};
