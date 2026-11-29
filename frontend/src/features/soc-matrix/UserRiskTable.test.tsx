import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { UserRiskTable } from './UserRiskTable';
import type { EndpointSummary } from '../../types/soc';
import type { RiskEventRecord } from './socMatrix.utils';

describe('UserRiskTable', () => {
  const endpoints: EndpointSummary[] = [
    {
      endpoint_id: 'ep-active',
      agent_id: 'ep-active',
      hostname: 'WS-ACTIVE-01',
      user_name: 'alice',
      status: 'online',
      raw_status: 'active',
      os_version: 'Windows 11',
      last_seen_at: new Date().toISOString(),
      risk_score: 85,
      risk_level: 'HIGH',
      risk_summary: 'Suspicious USB activity',
    },
    {
      endpoint_id: 'ep-decayed',
      agent_id: 'ep-decayed',
      hostname: 'WS-OLD-02',
      user_name: 'bob',
      status: 'offline',
      raw_status: 'inactive',
      os_version: 'Windows 11',
      last_seen_at: new Date(Date.now() - 3600_000).toISOString(),
      risk_score: 0,
      risk_level: 'LOW',
      risk_summary: '',
    },
  ];

  const riskEvents: RiskEventRecord[] = [
    {
      agent_id: 'ep-active',
      hostname: 'WS-ACTIVE-01',
      username: 'alice',
      risk_score: 85,
      created_at: new Date(Date.now() - 60_000).toISOString(),
      correlated_signals_json: {
        cert_scenarios: [{ id: 'CERT-01', description: 'Removable media exfiltration' }],
      },
    },
    {
      agent_id: 'ep-decayed',
      hostname: 'WS-OLD-02',
      username: 'bob',
      risk_score: 92,
      created_at: new Date(Date.now() - 90 * 60_000).toISOString(),
      is_active: false,
    },
  ];

  it('renders Endpoint & User Risk Overview, applies 30-minute decay, supports filtering, and opens drill-down', () => {
    const onSelectEndpoint = vi.fn();

    render(
      <MemoryRouter>
        <UserRiskTable
          endpoints={endpoints}
          riskEvents={riskEvents}
          onSelectEndpoint={onSelectEndpoint}
        />
      </MemoryRouter>,
    );

    expect(screen.getByText('Endpoint & User Risk Overview')).toBeInTheDocument();
    expect(screen.getByText('WS-ACTIVE-01')).toBeInTheDocument();
    expect(screen.getByText('CERT-01')).toBeInTheDocument();
    expect(screen.getByText('WS-OLD-02')).toBeInTheDocument();
    expect(screen.getByText('Historical (92.00)')).toBeInTheDocument();

    const searchInput = screen.getByLabelText('Filter risk overview entities');
    fireEvent.change(searchInput, { target: { value: 'ACTIVE' } });
    expect(screen.queryByText('WS-OLD-02')).not.toBeInTheDocument();

    const activeRow = screen.getByText('WS-ACTIVE-01').closest('tr');
    expect(activeRow).not.toBeNull();
    fireEvent.keyDown(activeRow!, { key: 'Enter' });
    expect(onSelectEndpoint).toHaveBeenCalledWith('alice', 'WS-ACTIVE-01', 'ep-active');
  });
});
