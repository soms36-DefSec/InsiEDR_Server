import React, { useMemo, useState } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import { Button } from '../../components/ui/Button';
import {
  fetchEndpoints,
  fetchSystemHealth,
  isRateLimitError,
} from '../../services/api.client';
import type { RiskLevel } from '../../types/soc';
import { DomainAnomalyCharts } from './DomainAnomalyCharts';
import { PostureRibbon } from './PostureRibbon';
import { fetchRiskEvents } from './socMatrix.api';
import { buildEndpointRiskRows } from './socMatrix.utils';
import { ThreatStreamList } from './ThreatStreamList';
import { UserRiskDrillDownDrawer } from './UserRiskDrillDownDrawer';
import { UserRiskTable } from './UserRiskTable';

export const SocOverviewPage: React.FC = () => {
  const [filterLevel, setFilterLevel] = useState<RiskLevel | null>(null);
  const [selectedIdentity, setSelectedIdentity] = useState<{
    username: string;
    hostname?: string;
    agentId?: string;
  } | null>(null);

  const endpointsQuery = useQuery({
    queryKey: ['matrix-endpoints'],
    queryFn: ({ signal }) => fetchEndpoints(signal),
    refetchInterval: 20_000,
    staleTime: 10_000,
    placeholderData: keepPreviousData,
  });

  // Stagger secondary risk events query until primary fleet inventory request has settled
  const riskEventsQuery = useQuery({
    queryKey: ['matrix-risk-events'],
    queryFn: ({ signal }) => fetchRiskEvents(500, signal),
    enabled: endpointsQuery.isFetched,
    refetchInterval: 20_000,
    staleTime: 10_000,
    placeholderData: keepPreviousData,
  });

  const healthQuery = useQuery({
    queryKey: ['system-health'],
    queryFn: ({ signal }) => fetchSystemHealth(signal),
    refetchInterval: 20_000,
    staleTime: 15_000,
    placeholderData: keepPreviousData,
  });

  const endpoints = useMemo(() => endpointsQuery.data?.items || [], [endpointsQuery.data]);
  const riskEvents = useMemo(() => riskEventsQuery.data || [], [riskEventsQuery.data]);

  const computedRows = useMemo(
    () => buildEndpointRiskRows(endpoints, riskEvents),
    [endpoints, riskEvents],
  );

  const { riskCounts, meanThreatScore, topRiskEntities } = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    const activeRows = computedRows.filter((r) => !r.isTest);
    let scoreSum = 0;

    for (const row of activeRows) {
      scoreSum += row.score;
      if (row.level === 'CRITICAL') counts.critical += 1;
      else if (row.level === 'HIGH') counts.high += 1;
      else if (row.level === 'MEDIUM') counts.medium += 1;
      else counts.low += 1;
    }

    const mean = activeRows.length > 0 ? scoreSum / activeRows.length : 0;
    const top = [...activeRows]
      .filter((r) => r.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, 3);

    return {
      riskCounts: counts,
      meanThreatScore: mean,
      topRiskEntities: top,
    };
  }, [computedRows]);

  const summary = endpointsQuery.data?.summary;
  const totalEndpoints = summary?.total ?? computedRows.length;
  const onlineEndpoints = summary?.online ?? computedRows.filter((r) => r.isOnline).length;
  const offlineEndpoints = summary?.offline ?? Math.max(0, totalEndpoints - onlineEndpoints);

  const refreshAll = () => {
    void endpointsQuery.refetch();
    void riskEventsQuery.refetch();
    void healthQuery.refetch();
  };

  const hasVisibleError =
    (endpointsQuery.isError && !isRateLimitError(endpointsQuery.error)) ||
    (riskEventsQuery.isError && !isRateLimitError(riskEventsQuery.error));

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-baseline gap-2.5">
          <h1 className="text-base font-semibold tracking-tight text-slate-900">SOC Overview</h1>
          <p className="text-xs text-slate-600">
            Deterministic fleet posture, multi-domain behavioral vectors, and entity risk stratification
          </p>
        </div>

        <Button
          type="button"
          size="sm"
          variant="secondary"
          isLoading={endpointsQuery.isFetching || riskEventsQuery.isFetching}
          icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
          onClick={refreshAll}
        >
          Refresh Overview
        </Button>
      </div>

      {hasVisibleError && (
        <div role="alert" className="rounded-md border border-rose-300 bg-white p-3 text-xs text-rose-900">
          Some SOC overview telemetry could not be loaded. Refresh to retry.
        </div>
      )}

      <PostureRibbon
        totalEndpoints={totalEndpoints}
        onlineEndpoints={onlineEndpoints}
        offlineEndpoints={offlineEndpoints}
        riskCounts={riskCounts}
        meanThreatScore={meanThreatScore}
        topRiskEntities={topRiskEntities}
        totalRiskEvents={riskEvents.length}
        health={healthQuery.data}
        activeFilter={filterLevel}
        onFilterLevel={setFilterLevel}
        onSelectEntity={(username, hostname, agentId) =>
          setSelectedIdentity({ username, hostname, agentId })
        }
      />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="xl:col-span-8">
          <UserRiskTable
            endpoints={endpoints}
            riskEvents={riskEvents}
            selectedHostname={selectedIdentity?.hostname}
            selectedUser={selectedIdentity?.username}
            filterLevel={filterLevel}
            onClearFilterLevel={() => setFilterLevel(null)}
            onSelectEndpoint={(username, hostname, agentId) =>
              setSelectedIdentity({ username, hostname, agentId })
            }
          />
        </div>

        <div className="xl:col-span-4">
          <ThreatStreamList
            riskEvents={riskEvents}
            isLoading={riskEventsQuery.isLoading}
            onSelectThreat={(username, hostname, agentId) =>
              setSelectedIdentity({ username, hostname, agentId })
            }
          />
        </div>
      </div>

      <DomainAnomalyCharts riskCounts={riskCounts} riskEvents={riskEvents} />

      <UserRiskDrillDownDrawer
        username={selectedIdentity?.username ?? null}
        hostname={selectedIdentity?.hostname ?? null}
        agentId={selectedIdentity?.agentId ?? null}
        riskEvents={riskEvents}
        onClose={() => setSelectedIdentity(null)}
      />
    </div>
  );
};
