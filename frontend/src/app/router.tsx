import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { SOCLayout } from '../layouts/SOCLayout';
import { LogExplorerPage } from '../features/log-explorer/LogExplorerPage';
import { SocMatrixPage } from '../features/soc-matrix/SocMatrixPage';
import { OverviewPage } from '../features/overview/OverviewPage';
import { EndpointsPage } from '../features/endpoints/EndpointsPage';
import { DetectionsPage } from '../features/detections/DetectionsPage';
import { StorageHealthPage } from '../features/storage-health/StorageHealthPage';

function detectRouterBasename(): string {
  if (typeof window === 'undefined') return '/';
  const pathname = window.location.pathname || '/';
  return pathname === '/dashboard' || pathname.startsWith('/dashboard/') ? '/dashboard' : '/';
}

export const AppRouter: React.FC = () => (
  <BrowserRouter basename={detectRouterBasename()}>
    <Routes>
      <Route element={<SOCLayout />}>
        <Route index element={<Navigate to="/log-explorer" replace />} />
        <Route path="/log-explorer" element={<LogExplorerPage />} />
        <Route path="/matrix" element={<SocMatrixPage />} />
        <Route path="/overview" element={<OverviewPage />} />
        <Route path="/endpoints" element={<EndpointsPage />} />
        <Route path="/detections" element={<DetectionsPage />} />
        <Route path="/storage-health" element={<StorageHealthPage />} />
        <Route path="*" element={<Navigate to="/log-explorer" replace />} />
      </Route>
    </Routes>
  </BrowserRouter>
);
