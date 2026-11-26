import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { SOCLayout } from '../layouts/SOCLayout';
import { DetectionsPage } from '../features/detections/DetectionsPage';
import { EndpointsPage } from '../features/endpoints/EndpointsPage';
import { LogExplorerPage } from '../features/log-explorer/LogExplorerPage';
import { OverviewPage } from '../features/overview/OverviewPage';
import { StorageHealthPage } from '../features/storage-health/StorageHealthPage';

function detectRouterBasename(): string {
  if (typeof window === 'undefined') return '/';
  return window.location.pathname.startsWith('/dashboard') ? '/dashboard' : '/';
}

export const AppRouter: React.FC = () => {
  const basename = detectRouterBasename();

  return (
    <BrowserRouter basename={basename}>
      <Routes>
        <Route element={<SOCLayout />}>
          <Route index element={<Navigate to="/log-explorer" replace />} />
          <Route path="log-explorer" element={<LogExplorerPage />} />
          <Route path="overview" element={<OverviewPage />} />
          <Route path="endpoints" element={<EndpointsPage />} />
          <Route path="detections" element={<DetectionsPage />} />
          <Route path="storage-health" element={<StorageHealthPage />} />
          <Route path="*" element={<Navigate to="/log-explorer" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
};
