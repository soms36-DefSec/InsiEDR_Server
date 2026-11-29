import type { EventDetail, SecurityEvent } from '../../types/soc';
import { formatDateTime } from '../../utils/formatters';

export interface ParameterItem {
  key: string;
  value: string;
}

export interface ParameterBreakdown {
  domain: string;
  items: ParameterItem[];
  summaryText: string;
}

export interface ParameterGroup {
  id: string;
  title: string;
  domain: string;
  entries: ParameterItem[];
}

function pathBasename(rawPath: string): string {
  const clean = rawPath.trim();
  if (!clean) return '';
  const parts = clean.split(/[/\\]+/).filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : clean;
}

function shortId(value: string, maxLen = 12): string {
  const clean = value.trim();
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, maxLen)}…`;
}

export function resolveEventDomain(eventType: string | null | undefined): string {
  const raw = String(eventType || '').trim().toLowerCase();
  if (!raw) return 'Telemetry';
  if (raw.includes('auth') || raw.includes('logon') || raw.includes('session')) return 'Auth';
  if (raw.includes('usb') || raw.includes('device')) return 'Device';
  if (raw.includes('network') || raw.includes('http') || raw.includes('dns') || raw.includes('browser')) {
    return 'Network';
  }
  if (
    raw.includes('process') ||
    raw.includes('lsass') ||
    raw.includes('memory') ||
    raw.includes('driver') ||
    raw.includes('wmi')
  ) {
    return 'Process';
  }
  if (raw.includes('file') || raw.includes('usn') || raw.includes('decoy')) return 'File';
  if (raw.includes('registry') || raw.includes('persistence')) return 'Registry';
  return raw.charAt(0).toUpperCase() + raw.slice(1);
}

function parseSummaryPairs(summary: string, domain: string): ParameterItem[] {
  const items: ParameterItem[] = [];
  const trimmed = summary.trim();
  if (!trimmed) return items;

  // Match explicit key=value segments (e.g., "Protocol=TLS, DestPort=443, Bytes=4096")
  const kvMatches = Array.from(trimmed.matchAll(/\b([A-Za-z0-9_.-]{2,32})\s*=\s*([^,;\]\n]+)/g));
  if (kvMatches.length > 0) {
    for (const m of kvMatches) {
      const key = m[1].trim();
      const val = m[2].trim();
      if (key && val) {
        items.push({ key, value: val });
      }
    }
    return items;
  }

  if (domain === 'Process') {
    const procPid = trimmed.match(/^Process:\s*(.+?)\s*\(PID:\s*([^)]+)\)/i);
    if (procPid) {
      items.push({ key: 'Image', value: pathBasename(procPid[1]) });
      items.push({ key: 'PID', value: procPid[2].trim() });
      return items;
    }
    const procOnly = trimmed.match(/^Process:\s*(.+)$/i);
    if (procOnly) {
      items.push({ key: 'Image', value: pathBasename(procOnly[1]) });
      return items;
    }
  }

  if (domain === 'Network') {
    const connMatch = trimmed.match(/^Conn:\s*([^:]+):(\d+)\s*(?:\(([^)]+)\))?/i);
    if (connMatch) {
      items.push({ key: 'DestIP', value: connMatch[1].trim() });
      items.push({ key: 'DestPort', value: connMatch[2].trim() });
      if (connMatch[3]) items.push({ key: 'Protocol', value: connMatch[3].trim() });
      return items;
    }
    const httpMatch = trimmed.match(/^HTTP\s+([A-Z]+):\s*(.+)$/i);
    if (httpMatch) {
      items.push({ key: 'Method', value: httpMatch[1].toUpperCase() });
      items.push({ key: 'Target', value: shortId(httpMatch[2].trim(), 32) });
      return items;
    }
  }

  if (domain === 'Auth') {
    const logonMatch = trimmed.match(/^Logon:\s*([^\s(]+)\s*(?:\(([^)]+)\))?/i);
    if (logonMatch) {
      items.push({ key: 'LogonType', value: (logonMatch[2] || 'Interactive').trim() });
      items.push({ key: 'TargetUser', value: logonMatch[1].trim() });
      return items;
    }
  }

  if (domain === 'Device') {
    const devMatch = trimmed.match(/^Device:\s*(.+)$/i);
    if (devMatch) {
      items.push({ key: 'Device', value: shortId(devMatch[1].trim(), 28) });
      return items;
    }
  }

  if (domain === 'File') {
    const fileMatch = trimmed.match(/^File\s+([^:]+):\s*(.+)$/i);
    if (fileMatch) {
      items.push({ key: 'Op', value: fileMatch[1].trim() });
      items.push({ key: 'Artifact', value: pathBasename(fileMatch[2].trim()) });
      return items;
    }
  }

  return items;
}

function addUniqueParam(items: ParameterItem[], key: string, rawValue: unknown): void {
  if (rawValue === null || rawValue === undefined) return;
  const value = String(rawValue).trim();
  if (!value) return;
  if (items.some((item) => item.key.toLowerCase() === key.toLowerCase())) return;
  items.push({ key, value });
}

export function extractParameterBreakdown(event: SecurityEvent): ParameterBreakdown {
  const domain = resolveEventDomain(event.event_type);
  const items: ParameterItem[] = [];

  // 1. Explicit structured features/parameters if attached to the event record
  const rawFeatures = event.parameters ?? event.features;
  if (rawFeatures && typeof rawFeatures === 'object') {
    for (const [k, v] of Object.entries(rawFeatures)) {
      if (v !== null && v !== undefined && typeof v !== 'object') {
        addUniqueParam(items, k, v);
      }
    }
  }

  // 2. Domain-specific tokens parsed from summary_preview
  if (event.summary_preview) {
    for (const parsed of parseSummaryPairs(event.summary_preview, domain)) {
      addUniqueParam(items, parsed.key, parsed.value);
    }
  }

  // 3. Projected scalar attributes (without dumping raw paths)
  if (domain === 'Network' || event.dest_ip) {
    addUniqueParam(items, 'DestIP', event.dest_ip);
  }
  if (domain === 'Device' || event.usb_device_id) {
    addUniqueParam(items, 'Serial', event.usb_device_id);
  }
  if (domain === 'Process' && event.process_name) {
    addUniqueParam(items, 'Image', pathBasename(event.process_name));
  }
  if (event.process_guid) {
    addUniqueParam(items, 'GUID', shortId(event.process_guid, 10));
  }
  if (domain === 'File' && event.file_path) {
    addUniqueParam(items, 'Artifact', pathBasename(event.file_path));
  }
  if (event.file_hash) {
    addUniqueParam(items, 'Hash', shortId(event.file_hash, 12));
  }
  if (event.status && event.status !== 'unknown') {
    addUniqueParam(items, 'Status', event.status);
  }
  if (items.length === 0 && event.event_action) {
    addUniqueParam(items, 'Action', event.event_action);
  }
  if (items.length < 2 && event.correlation_id) {
    addUniqueParam(items, 'CorrID', shortId(event.correlation_id, 12));
  }

  const bounded = items.slice(0, 4);
  const formattedPairs = bounded.map((it) => `${it.key}=${it.value}`).join(', ');
  const summaryText = formattedPairs ? `${domain}: [${formattedPairs}]` : `${domain}: [Status=${event.status || 'observed'}]`;

  return {
    domain,
    items: bounded,
    summaryText,
  };
}

function flattenEntries(obj: Record<string, unknown>, prefix = ''): ParameterItem[] {
  const out: ParameterItem[] = [];
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined) continue;
    const key = prefix ? `${prefix}.${k}` : k;
    if (v === null || typeof v !== 'object') {
      out.push({ key, value: v === null ? 'null' : String(v) });
    } else if (Array.isArray(v)) {
      const scalar = v.every((el) => el === null || typeof el !== 'object');
      out.push({
        key,
        value: scalar ? v.map(String).join(', ') || '[]' : JSON.stringify(v),
      });
    } else {
      const nested = flattenEntries(v as Record<string, unknown>, key);
      if (nested.length === 0) {
        out.push({ key, value: '{}' });
      } else {
        out.push(...nested);
      }
    }
  }
  return out;
}

function classifyDomainGroup(key: string, defaultDomain: string): string {
  const k = key.toLowerCase();
  if (k.includes('logon') || k.includes('auth') || k.includes('user') || k.includes('session')) {
    return 'Auth';
  }
  if (k.includes('usb') || k.includes('device') || k.includes('serial') || k.includes('vendor')) {
    return 'Device';
  }
  if (
    k.includes('ip') ||
    k.includes('port') ||
    k.includes('proto') ||
    k.includes('http') ||
    k.includes('url') ||
    k.includes('dns') ||
    k.includes('domain') ||
    k.includes('bytes')
  ) {
    return 'Network';
  }
  if (
    k.includes('process') ||
    k.includes('pid') ||
    k.includes('command') ||
    k.includes('cmd') ||
    k.includes('file') ||
    k.includes('path') ||
    k.includes('hash') ||
    k.includes('guid')
  ) {
    return 'Execution';
  }
  if (k.includes('reg') || k.includes('hive') || k.includes('key')) {
    return 'Registry';
  }
  return defaultDomain;
}

export function extractStructuredParameterGroups(
  ev: SecurityEvent | EventDetail,
): ParameterGroup[] {
  const groups: ParameterGroup[] = [];
  const defaultDomain = resolveEventDomain(ev.event_type);

  // 1. Definitive Entity & Telemetry Metadata
  const identityEntries: ParameterItem[] = [
    { key: 'user_name', value: ev.user_name || 'system' },
    { key: 'event_time', value: formatDateTime(ev.event_time) },
    { key: 'ingest_time', value: formatDateTime(ev.ingest_time) },
    { key: 'event_type', value: ev.event_type || 'telemetry' },
    { key: 'event_action', value: ev.event_action || 'observe' },
    { key: 'severity', value: String(ev.severity ?? 10) },
    { key: 'status', value: ev.status || 'unknown' },
    { key: 'host_context', value: ev.hostname || ev.endpoint_id || '—' },
  ];
  if (ev.correlation_id) {
    identityEntries.push({ key: 'correlation_id', value: ev.correlation_id });
  }
  groups.push({
    id: 'identity-context',
    title: 'Identity & Telemetry Context',
    domain: 'Identity',
    entries: identityEntries,
  });

  // 2. Segregated Domain Parameters from projected fields + features + payload
  const domainBuckets = new Map<string, ParameterItem[]>();
  const pushToBucket = (bucketName: string, item: ParameterItem) => {
    if (!item.value || item.value === '—') return;
    const list = domainBuckets.get(bucketName) ?? [];
    if (!list.some((existing) => existing.key === item.key && existing.value === item.value)) {
      list.push(item);
      domainBuckets.set(bucketName, list);
    }
  };

  if (ev.dest_ip) pushToBucket('Network', { key: 'dest_ip', value: ev.dest_ip });
  if (ev.usb_device_id) pushToBucket('Device', { key: 'usb_device_id', value: ev.usb_device_id });
  if (ev.process_name) pushToBucket('Execution', { key: 'process_name', value: ev.process_name });
  if (ev.process_guid) pushToBucket('Execution', { key: 'process_guid', value: ev.process_guid });
  if (ev.file_path) pushToBucket('Execution', { key: 'file_path', value: ev.file_path });
  if (ev.file_hash) pushToBucket('Execution', { key: 'file_hash', value: ev.file_hash });

  const detail = ev as Partial<EventDetail>;
  if (detail.features && typeof detail.features === 'object') {
    for (const item of flattenEntries(detail.features)) {
      pushToBucket(classifyDomainGroup(item.key, defaultDomain), item);
    }
  }
  if (detail.payload && typeof detail.payload === 'object') {
    for (const item of flattenEntries(detail.payload)) {
      pushToBucket(classifyDomainGroup(item.key, defaultDomain), item);
    }
  }

  const groupTitles: Record<string, string> = {
    Auth: 'Authentication Parameters',
    Device: 'Device & Hardware Parameters',
    Network: 'Network & Transport Parameters',
    Execution: 'Execution & Artifact Parameters',
    Registry: 'Registry & Persistence Parameters',
  };

  for (const [domainKey, entries] of domainBuckets.entries()) {
    groups.push({
      id: `domain-${domainKey.toLowerCase()}`,
      title: groupTitles[domainKey] || `${domainKey} Feature Parameters`,
      domain: domainKey,
      entries,
    });
  }

  // 3. Deterministic Risk Signals (if present)
  if (detail.risk && typeof detail.risk === 'object' && Object.keys(detail.risk).length > 0) {
    const riskEntries = flattenEntries(detail.risk).filter(
      (entry) => !/ml|model_v3|isolation_forest|xgboost|rvfl|forecast/i.test(entry.key),
    );
    if (riskEntries.length > 0) {
      groups.push({
        id: 'risk-signals',
        title: 'Deterministic Risk Signals',
        domain: 'Risk',
        entries: riskEntries,
      });
    }
  }

  return groups;
}
