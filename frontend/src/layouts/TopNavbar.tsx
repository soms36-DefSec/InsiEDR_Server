import { useEffect, useState } from 'react';
import { NavLink, useHref } from 'react-router-dom';
import { LayoutDashboard, ScrollText, Users, LogOut, PanelLeftClose, PanelLeftOpen, Moon, Sun } from 'lucide-react';
import type { SystemHealthResponse } from '../types/soc';
import logo from '../assets/logo.png';
import { requestSession, roleNames, useOperator } from '../features/session/session';

export function TopNavbar({ health, healthError }: { health?: SystemHealthResponse; healthError: boolean }) {
  const operator = useOperator();
  const login = useHref('/login');
  const [compact, setCompact] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [dark, setDark] = useState(() => {
    try {
      return localStorage.getItem('insiedr_theme') === 'dark';
    } catch {
      return false;
    }
  });

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    try {
      localStorage.setItem('insiedr_theme', dark ? 'dark' : 'light');
    } catch {
      // ignore storage errors
    }
  }, [dark]);

  const isAdmin = operator?.roles.some((r) => r === 'admin' || r === 'administrator');

  async function logout() {
    setBusy(true);
    try {
      await requestSession('DELETE');
      window.location.replace(login);
    } catch {
      setBusy(false);
      setError('Sign-out failed. Please retry.');
    }
  }

  const status = healthError
    ? 'Health unavailable'
    : !health
      ? 'Checking health'
      : health.status === 'healthy'
        ? 'System healthy'
        : 'Degraded';

  return (
    <header className={'soc-rail' + (compact ? ' compact' : '')}>
      <div className="rail-head">
        <img src={logo} alt="InsiEDR" />
        <div className="flex items-center gap-1">
          <button
            className="rail-toggle"
            aria-label={dark ? 'Switch to light mode' : 'Switch to dark mode'}
            title={dark ? 'Light mode' : 'Dark mode'}
            onClick={() => setDark(!dark)}
          >
            {dark ? <Sun size={15} /> : <Moon size={15} />}
          </button>
          <button
            className="rail-toggle"
            aria-label={compact ? 'Expand navigation' : 'Collapse navigation'}
            onClick={() => setCompact(!compact)}
          >
            {compact ? <PanelLeftOpen /> : <PanelLeftClose />}
          </button>
        </div>
      </div>

      <strong className="rail-label">InsiEDR</strong>
      <nav aria-label="SOC Modules">
        <NavLink to="/soc-dashboard" aria-label="SOC Dashboard" title="SOC Dashboard">
          <LayoutDashboard />
          <span>SOC Dashboard</span>
        </NavLink>
        <NavLink to="/log-explorer" aria-label="Log Explorer" title="Log Explorer">
          <ScrollText />
          <span>Log Explorer</span>
        </NavLink>
        {isAdmin && (
          <NavLink to="/users" aria-label="Users and access" title="Users and access">
            <Users />
            <span>Users and access</span>
          </NavLink>
        )}
      </nav>

      <div className="rail-footer">
        <div className="rail-health">
          <span className={'status-dot ' + (!healthError && health?.status === 'healthy' ? 'healthy' : '')} />
          {status}
        </div>
        {health && (
          <small>
            {health.endpoints.online}/{health.endpoints.total} endpoints online · {health.telemetry_backend}
          </small>
        )}
        <div className="operator-card">
          <strong>{operator?.actor}</strong>
          <span>{operator?.roles.map((role) => roleNames[role] || role).join(' · ')}</span>
        </div>
        {operator?.auth_required && (
          <button aria-label="Sign out" title="Sign out" disabled={busy} onClick={() => void logout()}>
            <LogOut />
            <span>{busy ? 'Signing out…' : 'Sign out'}</span>
          </button>
        )}
        {error && <p role="alert">{error}</p>}
      </div>
    </header>
  );
}
