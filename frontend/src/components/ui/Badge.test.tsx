import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { Badge } from './Badge';

describe('Badge monochrome accessibility', () => {
  it('renders explicit labels and icons for risk severity tiers without relying solely on color', () => {
    const { container } = render(
      <div>
        <Badge level="CRITICAL" />
        <Badge level={65} />
        <Badge level="MEDIUM" />
        <Badge level={10} />
      </div>,
    );

    expect(screen.getByText('Critical')).toBeInTheDocument();
    expect(screen.getByText('High')).toBeInTheDocument();
    expect(screen.getByText('Medium')).toBeInTheDocument();
    expect(screen.getByText('Info')).toBeInTheDocument();
    expect(container.querySelectorAll('svg').length).toBe(4);
  });

  it('renders explicit labels and icons for connection and endpoint states', () => {
    const { container } = render(
      <div>
        <Badge variant="status" level="online" />
        <Badge variant="status" level="offline" />
        <Badge variant="status" level="disconnected" />
      </div>,
    );

    expect(screen.getByText('Online')).toBeInTheDocument();
    expect(screen.getByText('Offline')).toBeInTheDocument();
    expect(screen.getByText('Disconnected')).toBeInTheDocument();
    expect(container.querySelectorAll('svg').length).toBe(3);
  });
});
