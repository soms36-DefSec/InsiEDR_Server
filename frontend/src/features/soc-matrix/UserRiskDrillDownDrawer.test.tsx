import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { UserRiskDrillDownDrawer } from './UserRiskDrillDownDrawer';
import type { RiskEventRecord } from './socMatrix.utils';

describe('UserRiskDrillDownDrawer', () => {
  it('renders deterministic behavioral telemetry with zero AI/ML nomenclature', () => {
    const riskEvents: RiskEventRecord[] = [
      {
        agent_id: 'ep-1',
        hostname: 'WIN-CORP-01',
        username: 'alice',
        risk_score: 88,
        created_at: new Date().toISOString(),
        correlated_signals_json: {
          heuristics: {
            detections: [
              {
                scenario: 'Sensitive File Staging',
                severity: 'HIGH',
                score: 88,
                reasons: ['Bulk archive staging'],
              },
            ],
            domain_scores: { LOGON: 15, FILE: 88, DEVICE: 30, HTTP: 10 },
          },
        },
      },
    ];

    render(
      <MemoryRouter>
        <UserRiskDrillDownDrawer
          username="alice"
          hostname="WIN-CORP-01"
          agentId="ep-1"
          riskEvents={riskEvents}
          onClose={vi.fn()}
        />
      </MemoryRouter>,
    );

    expect(screen.getByText('Heuristic Risk Score')).toBeInTheDocument();
    expect(screen.getByText('Domain Risk Vector Telemetry')).toBeInTheDocument();
    expect(screen.getByText('Sensitive File Staging')).toBeInTheDocument();

    const bodyText = document.body.textContent || '';
    expect(bodyText).not.toMatch(/Model V3|Model VQ|Isolation Forest|XGBoost|RVFL|Machine Learning/i);
  });
});
