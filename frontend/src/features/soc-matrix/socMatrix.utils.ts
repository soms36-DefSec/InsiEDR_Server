import type { EndpointSummary, RiskLevel } from '../../types/soc';
import { getRiskLevel, THREAT_DECAY_WINDOW_MS } from '../../utils/formatters';

export interface HeuristicDetection {
  scenario: string;
  severity: RiskLevel | string;
  score?: number;
  reasons?: string[];
}

export interface ProcessEvidenceItem {
  name?: string;
  pid?: number | string | null;
  observed_at?: string | null;
  command_line?: string | null;
  source?: string | null;
}

export interface CorrelatedSignals {
  cert_scenarios?: Array<{ id: string; description: string }>;
  heuristics?: {
    detections?: HeuristicDetection[];
    detected_scenarios?: string[];
    domain_scores?: Record<string, number>;
  };
  domain_scores?: Record<string, number>;
  logon_risk?: number;
  file_risk?: number;
  device_risk?: number;
  http_risk?: number;
  tamper_detector?: { is_anomaly?: boolean; reason?: string };
  process_evidence?: ProcessEvidenceItem[];
}

export interface RiskEventRecord {
  id?: number | string;
  agent_id?: string | null;
  hostname?: string | null;
  username?: string | null;
  user_name?: string | null;
  risk_score?: number | string | null;
  risk_level?: string | null;
  is_active?: boolean | null;
  is_test?: boolean | null;
  created_at?: string | null;
  summary?: string | null;
  correlated_signals_json?: unknown;
}

export interface EndpointRiskRow {
  agentId: string;
  endpointId: string;
  hostname: string;
  user: string;
  score: number;
  level: RiskLevel;
  isDecayed: boolean;
  historicalScore?: number;
  isTest: boolean;
  scenarios: Array<{ id: string; desc: string }>;
  lastSeen: string;
  isOnline: boolean;
}

export interface DomainVectorAverage {
  name: string;
  score: number | null;
}

export interface RiskVelocityBucket {
  label: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  peakScore: number;
}

export function parseCorrelatedSignals(signals: unknown): CorrelatedSignals | null {
  if (!signals) return null;
  if (typeof signals === 'object') return signals as CorrelatedSignals;
  if (typeof signals === 'string') {
    try {
      return JSON.parse(signals) as CorrelatedSignals;
    } catch {
      return null;
    }
  }
  return null;
}

export function extractEventSummary(event: RiskEventRecord | null | undefined): string {
  if (!event) return 'Security event';
  const signals = parseCorrelatedSignals(event.correlated_signals_json);

  if (signals?.cert_scenarios && signals.cert_scenarios.length > 0) {
    return signals.cert_scenarios.map((s) => s.description || s.id).join(', ');
  }
  if (signals?.heuristics?.detections && signals.heuristics.detections.length > 0) {
    return signals.heuristics.detections[0].scenario;
  }
  if (signals?.heuristics?.detected_scenarios && signals.heuristics.detected_scenarios.length > 0) {
    return signals.heuristics.detected_scenarios[0];
  }
  return event.summary || 'Behavioral telemetry event logged';
}

export function isRiskEventActive(event: RiskEventRecord, nowMs = Date.now()): boolean {
  if (typeof event.is_active === 'boolean') return event.is_active;
  const t = event.created_at ? new Date(event.created_at).getTime() : NaN;
  if (Number.isNaN(t)) return false;
  const age = nowMs - t;
  return age >= -120_000 && age <= THREAT_DECAY_WINDOW_MS;
}

export function buildEndpointRiskRows(
  endpoints: EndpointSummary[],
  riskEvents: RiskEventRecord[],
  nowMs = Date.now(),
): EndpointRiskRow[] {
  const hostRiskMap: Record<string, RiskEventRecord> = {};
  const agentRiskMap: Record<string, RiskEventRecord> = {};

  for (const ev of riskEvents) {
    if (ev.hostname && !hostRiskMap[ev.hostname]) hostRiskMap[ev.hostname] = ev;
    if (ev.agent_id && !agentRiskMap[ev.agent_id]) agentRiskMap[ev.agent_id] = ev;
  }

  const seen = new Set<string>();
  const rows: EndpointRiskRow[] = [];

  for (const ep of endpoints) {
    const hostname = ep.hostname || ep.endpoint_id || '—';
    const user = ep.user_name || '—';
    const agentId = ep.agent_id || ep.endpoint_id || `${hostname}_${user}`;
    const dedupKey = agentId || hostname;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);

    const risk = (ep.agent_id && agentRiskMap[ep.agent_id]) || hostRiskMap[hostname];
    let score = ep.risk_score ?? 0;
    let isDecayed = false;
    let historicalScore: number | undefined;

    if (risk) {
      historicalScore = parseFloat(String(risk.risk_score ?? 0));
      const active = isRiskEventActive(risk, nowMs);
      score = active ? historicalScore : 0;
      isDecayed = !active;
    }

    const level = getRiskLevel(score);
    const scenarioTags: Array<{ id: string; desc: string }> = [];

    if (risk && risk.correlated_signals_json && !isDecayed) {
      const signals = parseCorrelatedSignals(risk.correlated_signals_json);
      if (signals?.cert_scenarios) {
        for (const s of signals.cert_scenarios) {
          scenarioTags.push({ id: s.id, desc: s.description });
        }
      }
      if (signals?.heuristics?.detections) {
        for (const d of signals.heuristics.detections) {
          if (d.scenario && !scenarioTags.some((t) => t.id === d.scenario)) {
            scenarioTags.push({ id: d.scenario, desc: d.scenario });
          }
        }
      }
      if (signals?.heuristics?.detected_scenarios) {
        for (const sc of signals.heuristics.detected_scenarios) {
          if (sc && !scenarioTags.some((t) => t.id === sc)) {
            scenarioTags.push({ id: sc, desc: sc });
          }
        }
      }
      if (signals?.tamper_detector?.is_anomaly) {
        scenarioTags.push({
          id: 'Tamper Alert',
          desc: signals.tamper_detector.reason || 'Agent integrity anomaly detected',
        });
      }
    }

    if (scenarioTags.length === 0 && score >= 40.0) {
      scenarioTags.push({ id: 'Heuristic Anomaly', desc: 'Behavioral Heuristic Threshold Exceeded' });
    }

    rows.push({
      agentId,
      endpointId: ep.endpoint_id || agentId,
      hostname,
      user,
      score,
      level,
      isDecayed,
      historicalScore,
      isTest: Boolean(risk?.is_test),
      scenarios: scenarioTags,
      lastSeen: ep.last_seen_at || '',
      isOnline: ep.status === 'online' || ep.raw_status === 'active',
    });
  }

  return rows;
}

export function extractEntityDomainScores(
  event: RiskEventRecord | null | undefined,
): DomainVectorAverage[] {
  const signals = parseCorrelatedSignals(event?.correlated_signals_json);
  const hDomain = signals?.heuristics?.domain_scores || signals?.domain_scores;
  const pick = (direct: unknown, nestedUpper: unknown, nestedLower: unknown): number | null => {
    for (const val of [direct, nestedUpper, nestedLower]) {
      if (val != null && Number.isFinite(Number(val))) {
        return Math.min(100, Math.max(0, Number(val)));
      }
    }
    return null;
  };
  return [
    { name: 'Logon Vectors', score: pick(signals?.logon_risk, hDomain?.LOGON, hDomain?.logon) },
    { name: 'File I/O Activity', score: pick(signals?.file_risk, hDomain?.FILE, hDomain?.file) },
    { name: 'USB / Devices', score: pick(signals?.device_risk, hDomain?.DEVICE, hDomain?.device) },
    { name: 'HTTP & Web Traffic', score: pick(signals?.http_risk, hDomain?.HTTP, hDomain?.http) },
  ];
}

export function computeDomainAverages(riskEvents: RiskEventRecord[], nowMs = Date.now()): DomainVectorAverage[] {
  const domains = {
    Logon: [] as number[],
    File: [] as number[],
    Device: [] as number[],
    HTTP: [] as number[],
  };

  for (const ev of riskEvents) {
    if (ev.is_test || !isRiskEventActive(ev, nowMs)) continue;
    const signals = parseCorrelatedSignals(ev.correlated_signals_json);
    if (!signals) continue;

    if (signals.logon_risk != null && Number.isFinite(Number(signals.logon_risk))) {
      domains.Logon.push(Number(signals.logon_risk));
    }
    if (signals.file_risk != null && Number.isFinite(Number(signals.file_risk))) {
      domains.File.push(Number(signals.file_risk));
    }
    if (signals.device_risk != null && Number.isFinite(Number(signals.device_risk))) {
      domains.Device.push(Number(signals.device_risk));
    }
    if (signals.http_risk != null && Number.isFinite(Number(signals.http_risk))) {
      domains.HTTP.push(Number(signals.http_risk));
    }

    const hDomain = signals.heuristics?.domain_scores || signals.domain_scores;
    if (hDomain) {
      const l = hDomain.LOGON ?? hDomain.logon;
      const f = hDomain.FILE ?? hDomain.file;
      const d = hDomain.DEVICE ?? hDomain.device;
      const h = hDomain.HTTP ?? hDomain.http;
      if (l != null && Number.isFinite(Number(l))) domains.Logon.push(Number(l));
      if (f != null && Number.isFinite(Number(f))) domains.File.push(Number(f));
      if (d != null && Number.isFinite(Number(d))) domains.Device.push(Number(d));
      if (h != null && Number.isFinite(Number(h))) domains.HTTP.push(Number(h));
    }
  }

  const avg = (arr: number[]) => (arr.length > 0 ? arr.reduce((a, b) => a + b, 0) / arr.length : null);
  return [
    { name: 'Logon Vectors', score: avg(domains.Logon) },
    { name: 'File I/O Activity', score: avg(domains.File) },
    { name: 'USB / Devices', score: avg(domains.Device) },
    { name: 'HTTP & Web Traffic', score: avg(domains.HTTP) },
  ];
}

export function computeVelocityBuckets(
  riskEvents: RiskEventRecord[],
  nowMs = Date.now(),
): RiskVelocityBucket[] {
  const active = [...riskEvents]
    .filter((ev) => !ev.is_test && ev.created_at && isRiskEventActive(ev, nowMs))
    .sort((a, b) => new Date(a.created_at || 0).getTime() - new Date(b.created_at || 0).getTime());

  if (active.length === 0) return [];

  const buckets = new Map<string, RiskVelocityBucket>();
  for (const ev of active) {
    const dt = new Date(ev.created_at || '');
    if (Number.isNaN(dt.getTime())) continue;
    const pad = (n: number) => String(n).padStart(2, '0');
    const key = `${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
    const score = Math.min(100, Math.max(0, Number(ev.risk_score ?? 0) || 0));
    const level = getRiskLevel(score);

    const existing = buckets.get(key) ?? {
      label: key,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      peakScore: 0,
    };

    if (level === 'CRITICAL') existing.critical += 1;
    else if (level === 'HIGH') existing.high += 1;
    else if (level === 'MEDIUM') existing.medium += 1;
    else existing.low += 1;

    if (score > existing.peakScore) existing.peakScore = score;
    buckets.set(key, existing);
  }

  return Array.from(buckets.values()).slice(-24);
}
