import React, { useEffect } from 'react';
import { Outlet } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { TopNavbar } from './TopNavbar';
import { ErrorBoundary } from '../components/ui/ErrorBoundary';
import { fetchAlerts, fetchSystemHealth } from '../services/api.client';
import { socWebSocket } from '../services/websocket.client';
import { invalidateForRiskMessage } from '../services/socInvalidation';

export const SOCLayout: React.FC = () => {
  useEffect(() => {
    socWebSocket.acquire();
    return () => {
      socWebSocket.release();
    };
  }, []);
  // Live risk updates refresh endpoint and alert views on every page.
  const queryClient = useQueryClient();
  useEffect(() => socWebSocket.subscribe((msg) => {
    invalidateForRiskMessage(queryClient, msg);
  }), [queryClient]);

  const healthQuery = useQuery({
    queryKey: ['system-health'],
    queryFn: ({ signal }) => fetchSystemHealth(signal),
    refetchInterval: 20_000,
    staleTime: 10_000,
  });

  const alertsQuery = useQuery({
    queryKey: ['alerts-nav'],
    queryFn: ({ signal }) => fetchAlerts({ status: 'open', limit: 1 }, signal),
    refetchInterval: 25_000,
    staleTime: 15_000,
  });

  return (
    <div className="flex min-h-screen flex-col bg-white text-black">
      <TopNavbar
        health={healthQuery.data}
        healthError={healthQuery.isError}
        alerts={alertsQuery.data}
      />

      <main className="mx-auto w-full max-w-[1800px] flex-1 px-4 py-4 sm:px-6">
        <ErrorBoundary>
          <Outlet />
        </ErrorBoundary>
      </main>

    </div>
  );
};
