import type { QueryClient } from '@tanstack/react-query';
import type { WSMessage } from '../types/soc';

/** Queries whose data depends on endpoint risk scores. */
const RISK_QUERY_KEYS: ReadonlyArray<readonly string[]> = [
  ['matrix-endpoints'],
  ['matrix-risk-events'],
];

/**
 * Refresh SOC overview views when the server pushes risk or endpoint state changes on /ws/soc.
 * Returns true when the message was handled.
 */
export function invalidateForRiskMessage(qc: QueryClient, msg: WSMessage): boolean {
  if (msg.type === 'endpoint.status') {
    void qc.invalidateQueries({ queryKey: ['matrix-endpoints'] });
    void qc.invalidateQueries({ queryKey: ['soc-endpoints'] });
    return true;
  }
  if (msg.type === 'alert.created' || msg.type === 'alert.updated') {
    void qc.invalidateQueries({ queryKey: ['soc-alerts'] });
    return true;
  }
  if (msg.type !== 'risk.updated') {
    return false;
  }
  for (const queryKey of RISK_QUERY_KEYS) {
    void qc.invalidateQueries({ queryKey });
  }
  void qc.invalidateQueries({ queryKey: ['soc-alerts'] });
  return true;
}
