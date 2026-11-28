import { z } from 'zod';
import { ApiError, TIMEOUT_CONFIG } from '../../services/api.client';
import { useSessionStore } from '../../stores/session.store';
import type { RiskEventRecord } from './socMatrix.utils';

const RiskEventRecordSchema = z
  .object({
    id: z.union([z.number(), z.string()]).optional(),
    agent_id: z.string().nullable().optional(),
    hostname: z.string().nullable().optional(),
    username: z.string().nullable().optional(),
    user_name: z.string().nullable().optional(),
    risk_score: z.union([z.number(), z.string()]).nullable().optional(),
    risk_level: z.string().nullable().optional(),
    is_active: z.boolean().nullable().optional(),
    is_test: z.boolean().nullable().optional(),
    created_at: z.string().nullable().optional(),
    summary: z.string().nullable().optional(),
    correlated_signals_json: z.unknown().optional(),
  })
  .passthrough();

const RiskEventsResponseSchema = z.object({
  ok: z.boolean().default(true),
  risk_events: z.array(RiskEventRecordSchema).default([]),
});

const UserRiskScoresResponseSchema = z.object({
  ok: z.boolean().default(true),
  username: z.string().default(''),
  risk_scores: z.array(RiskEventRecordSchema).default([]),
});

export interface EndpointModelPrediction {
  agent_id: string;
  review_date: string;
  threat_probability?: number | null;
  fused_risk?: number | null;
  if_risk?: number | null;
  forecasted_risk?: number | null;
  drift_error?: number | null;
  predicted_scenario?: string | null;
  scenario_probabilities?: Record<string, number> | null;
  selection_status?: string | null;
  observation_complete?: boolean;
  feature_contract_version?: string | null;
  model_version?: string | null;
  source_kind?: string | null;
}

export interface EndpointTrajectoryResponse {
  ok: boolean;
  agent_id: string;
  as_of: string;
  model_state: string;
  freshness_days?: number | null;
  consecutive_complete_days: number;
  forecast_ready: boolean;
  review_eligible: boolean;
  prediction: EndpointModelPrediction | null;
}

async function fetchJsonChecked<T>(url: string, schema: z.ZodType<T>, signal?: AbortSignal): Promise<T> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), TIMEOUT_CONFIG.DEFAULT_MS);
  const onAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) {
      clearTimeout(timeoutId);
      throw new DOMException('Request aborted', 'AbortError');
    }
    signal.addEventListener('abort', onAbort, { once: true });
  }

  try {
    const res = await fetch(url, {
      credentials: 'same-origin',
      signal: controller.signal,
    });
    if (!res.ok) {
      if (res.status === 401) {
        useSessionStore.getState().markSessionExpired();
      }
      throw new ApiError(`Request failed (${res.status})`, res.status);
    }
    const raw: unknown = await res.json();
    return schema.parse(raw);
  } finally {
    clearTimeout(timeoutId);
    signal?.removeEventListener('abort', onAbort);
  }
}

export async function fetchRiskEvents(limit = 500, signal?: AbortSignal): Promise<RiskEventRecord[]> {
  const res = await fetchJsonChecked(`/api/risk-events?limit=${limit}`, RiskEventsResponseSchema, signal);
  return res.risk_events;
}

export async function fetchUserRiskScores(
  username: string,
  limit = 20,
  signal?: AbortSignal,
): Promise<RiskEventRecord[]> {
  const res = await fetchJsonChecked(
    `/api/user-risk-scores/${encodeURIComponent(username)}?limit=${limit}`,
    UserRiskScoresResponseSchema,
    signal,
  );
  return res.risk_scores;
}

export async function fetchEndpointTrajectory(
  agentId: string,
  signal?: AbortSignal,
): Promise<EndpointTrajectoryResponse> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), TIMEOUT_CONFIG.DEFAULT_MS);
  const onAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) {
      clearTimeout(timeoutId);
      throw new DOMException('Request aborted', 'AbortError');
    }
    signal.addEventListener('abort', onAbort, { once: true });
  }
  try {
    const res = await fetch(`/api/v1/detection/ml/endpoints/${encodeURIComponent(agentId)}/trajectory`, {
      credentials: 'same-origin',
      signal: controller.signal,
    });
    if (!res.ok) {
      if (res.status === 401) {
        useSessionStore.getState().markSessionExpired();
      }
      throw new ApiError(`Trajectory request failed (${res.status})`, res.status);
    }
    return (await res.json()) as EndpointTrajectoryResponse;
  } finally {
    clearTimeout(timeoutId);
    signal?.removeEventListener('abort', onAbort);
  }
}

export function exportAssessmentJSON(data: Record<string, unknown>, filenamePrefix = 'insiedr-assessment'): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${filenamePrefix}-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
}
