import { useEffect } from 'react';
import { BrowserRouter, Navigate, Route, Routes, Outlet, useLocation } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { SOCLayout } from '../layouts/SOCLayout';
import { LogExplorerPage } from '../features/log-explorer/LogExplorerPage';
import { SocDashboardPage } from '../features/soc-dashboard/SocDashboardPage';
import { LoginPage } from '../features/session/LoginPage';
import { UsersPage } from '../features/session/UsersPage';
import { OperatorContext, requestSession } from '../features/session/session';

function SessionRoutes() {
  const location = useLocation();
  const session = useQuery({
    queryKey: ['operator-session'],
    queryFn: ({ signal }) => requestSession('GET', undefined, signal),
    retry: false,
    refetchInterval: 60_000,
    refetchOnWindowFocus: 'always',
  });
  const operator = session.data?.authenticated ? session.data : null;
  const expires = operator?.expires_at;
  const { refetch } = session;

  useEffect(() => {
    if (!expires) return;
    const timer = window.setTimeout(() => void refetch(), Math.max(0, expires * 1000 - Date.now()));
    return () => window.clearTimeout(timer);
  }, [expires, refetch]);

  const allowed = !session.isError && operator && (!expires || expires * 1000 > Date.now());
  const from = location.pathname + location.search + location.hash;
  const destination = location.state?.from;
  const safeFrom =
    typeof destination === 'string' && /^\/(soc-dashboard|log-explorer|users)([?#]|$)/.test(destination)
      ? destination
      : '/soc-dashboard';

  return (
    <Routes>
      <Route
        path="/login"
        element={
          allowed ? (
            <Navigate to={safeFrom} replace />
          ) : (
            <LoginPage unavailable={session.isError} checking={session.isPending} retry={() => void refetch()} />
          )
        }
      />
      <Route
        element={
          session.isPending ? (
            <p role="status" className="p-6">Checking operator session…</p>
          ) : allowed ? (
            <OperatorContext.Provider value={operator}>
              <Outlet />
            </OperatorContext.Provider>
          ) : (
            <Navigate to="/login" replace state={{ from }} />
          )
        }
      >
        <Route element={<SOCLayout />}>
          <Route index element={<Navigate to="/soc-dashboard" replace />} />
          <Route path="/soc-dashboard" element={<SocDashboardPage />} />
          <Route path="/log-explorer" element={<LogExplorerPage />} />
          <Route path="/users" element={<UsersPage />} />
          <Route path="*" element={<Navigate to="/soc-dashboard" replace />} />
        </Route>
      </Route>
    </Routes>
  );
}

export function AppRouter() {
  const basename = /^\/dashboard(?:\/|$)/.test(window.location.pathname) ? '/dashboard' : '/';
  return (
    <BrowserRouter basename={basename}>
      <SessionRoutes />
    </BrowserRouter>
  );
}
