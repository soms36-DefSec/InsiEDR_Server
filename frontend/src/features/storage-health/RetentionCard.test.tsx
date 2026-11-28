import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { RetentionCard } from './StorageHealthPage';
import { SystemHealthResponseSchema } from '../../types/soc';

const baseHealth = {
  ok: true,
  status: 'healthy',
  checked_at: 1,
  telemetry_backend: 'auto',
  log_ingestion_enabled: true,
  detection_pipeline_enabled: true,
  databases: { postgres: {}, clickhouse: {}, redis: {} },
  ingestion: { dlq: { files: 0, bytes: 0 } },
  resources: {},
  endpoints: {},
  watermark: { tenant_id: 't', watermark: 'w', ingest_seq: 1, committed_seq: 1, replicated_seq: 1 },
  query_scheduler: { global_budget: 1, global_active: 0, active_by_class: {}, limits_by_class: {} },
  alerts: [],
};

const retention = {
  rows: [
    { key: 'raw_payloads', data: 'Raw encrypted payloads', postgres_days: 14, clickhouse_days: 30,
      cold_days: 90, cold_status: 'not active (E5)', delete: 'after 90 days (target)' },
    { key: 'risk_events', data: 'Risk events, critical alerts', postgres_days: 180, clickhouse_days: 180,
      critical_days: 365, cold_days: 1095, cold_status: 'not active (E5)', delete: 'after 1095 days (target)' },
    { key: 'command_audit', data: 'Command audit log', postgres_days: 365, clickhouse_days: null,
      cold_days: 1095, cold_status: 'not active (E5)', delete: 'never automatic' },
  ],
  cold_tier: { active: false, note: 'MinIO cold tier (E5) is not deployed.' },
  maintenance: { enabled: true, interval_seconds: 3600, last_status: 'ok', last_dropped_partitions: 1, last_errors: [] },
  clickhouse_ttl: {
    risk_events: { expected: 'a', actual: 'a', matches: true },
    anomalies: { expected: 'a', actual: 'b', matches: false },
  },
};

describe('RetentionCard (audit E4)', () => {
  it('renders the policy table, the inactive cold tier and TTL drift', () => {
    const parsed = SystemHealthResponseSchema.parse({ ...baseHealth, retention });
    render(<RetentionCard retention={parsed.retention} quarantined={2} />);
    expect(screen.getByRole('table', { name: 'Retention policy' })).toBeInTheDocument();
    expect(screen.getByText('Raw encrypted payloads')).toBeInTheDocument();
    expect(screen.getByText('(365 d critical)')).toBeInTheDocument();
    expect(screen.getByText('never automatic')).toBeInTheDocument();
    expect(screen.getByText('MinIO cold tier (E5) is not deployed.')).toBeInTheDocument();
    expect(screen.getByText('differ: anomalies')).toBeInTheDocument();
    expect(screen.getByText('2')).toBeInTheDocument();
  });

  it('accepts servers without the retention block and shows nothing', () => {
    const parsed = SystemHealthResponseSchema.parse(baseHealth);
    expect(parsed.retention).toBeUndefined();
    expect(parsed.ingestion.quarantined_outbox).toBe(0);
    const { container } = render(<RetentionCard retention={parsed.retention} quarantined={0} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('shows an unavailable note when the server reports an error', () => {
    const parsed = SystemHealthResponseSchema.parse({ ...baseHealth, retention: { error: 'KeyError' } });
    render(<RetentionCard retention={parsed.retention} quarantined={0} />);
    expect(screen.getByText('Retention settings unavailable (KeyError).')).toBeInTheDocument();
  });
});
