import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { SOCLayout } from '../layouts/SOCLayout';
import { LogExplorerPage } from '../features/log-explorer/LogExplorerPage';
import { SocOverviewPage } from '../features/soc-matrix/SocOverviewPage';

function detectRouterBasename(): string {
  if (typeof window === 'undefined') return '/';
  const pathname = window.location.pathname || '/';
  return pathname === '/dashboard' || pathname.startsWith('/dashboard/') ? '/dashboard' : '/';
}

export const AppRouter: React.FC = () => (
  <BrowserRouter basename={detectRouterBasename()}>
    <Routes>
      <Route element={<SOCLayout />}>
        <Route index element={<Navigate to="/overview" replace />} />
        <Route path="/overview" element={<SocOverviewPage />} />
        <Route path="/matrix" element={<Navigate to="/overview" replace />} />
        <Route path="/log-explorer" element={<LogExplorerPage />} />
        <Route path="*" element={<Navigate to="/overview" replace />} />
      </Route>
    </Routes>
  </BrowserRouter>
);
