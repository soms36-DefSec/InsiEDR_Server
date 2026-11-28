import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { ConfirmDialog } from './ConfirmDialog';

describe('ConfirmDialog', () => {
  it('renders nothing when closed', () => {
    render(
      <ConfirmDialog isOpen={false} title="Isolate host?" confirmLabel="Isolate" onConfirm={vi.fn()} onCancel={vi.fn()}>
        body
      </ConfirmDialog>,
    );
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
  });

  it('focuses Cancel first and only confirms on the confirm button', () => {
    const onConfirm = vi.fn();
    const onCancel = vi.fn();
    render(
      <ConfirmDialog isOpen title="Isolate host?" confirmLabel="Isolate" onConfirm={onConfirm} onCancel={onCancel}>
        Isolate WIN-01?
      </ConfirmDialog>,
    );
    expect(screen.getByRole('alertdialog', { name: 'Isolate host?' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(onConfirm).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Isolate' }));
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });
});
