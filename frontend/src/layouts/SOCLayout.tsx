import React, { useEffect } from 'react';
import { Outlet } from 'react-router-dom';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { TopNavbar } from './TopNavbar';
import { ErrorBoundary } from '../components/ui/ErrorBoundary';
import { fetchSystemHealth, isRateLimitError } from '../services/api.client';
import { socWebSocket } from '../services/websocket.client';
import { invalidateForRiskMessage } from '../services/socInvalidation';

export const SOCLayout: React.FC = () => {
  useEffect(() => {
    socWebSocket.acquire();
    return () => {
      socWebSocket.release();
    };
  }, []);

  // Live risk updates refresh SOC overview views on every page.
  const queryClient = useQueryClient();
  useEffect(() => socWebSocket.subscribe((msg) => {
    invalidateForRiskMessage(queryClient, msg);
  }), [queryClient]);

  const healthQuery = useQuery({
    queryKey: ['system-health'],
    queryFn: ({ signal }) => fetchSystemHealth(signal),
    refetchInterval: 20_000,
    staleTime: 15_000,
    placeholderData: keepPreviousData,
  });

  const nonRateLimitHealthError =
    healthQuery.isError && !isRateLimitError(healthQuery.error);

  return (
    <div className="soc-shell">
      <TopNavbar
        health={healthQuery.data}
        healthError={nonRateLimitHealthError}
      />

      <main className="soc-main">
        <ErrorBoundary>
          <Outlet />
        </ErrorBoundary>
      </main>
    </div>
  );
};
