import type { QueryClient } from '@tanstack/react-query';
import type { WSMessage } from '../types/soc';

/** Queries whose data depends on endpoint risk scores. */
const RISK_QUERY_KEYS: ReadonlyArray<readonly string[]> = [
  ['endpoints'],
  ['matrix-endpoints'],
  ['matrix-risk-events'],
];

/** Queries that list alerts. */
const ALERT_QUERY_KEYS: ReadonlyArray<readonly string[]> = [
  ['alerts'],
  ['alerts-nav'],
  ['detections-alerts'],
  ['overview-alerts'],
];

/**
 * Refresh risk and alert views when the server pushes a risk change on /ws/soc.
 * Returns true when the message was handled.
 */
export function invalidateForRiskMessage(qc: QueryClient, msg: WSMessage): boolean {
  if (msg.type !== 'risk.updated' && msg.type !== 'alert.created') {
    return false;
  }
  for (const queryKey of RISK_QUERY_KEYS) {
    void qc.invalidateQueries({ queryKey });
  }
  if (msg.type === 'alert.created') {
    for (const queryKey of ALERT_QUERY_KEYS) {
      void qc.invalidateQueries({ queryKey });
    }
  }
  return true;
}
