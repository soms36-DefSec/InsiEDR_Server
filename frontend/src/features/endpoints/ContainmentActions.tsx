import React, { useCallback, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Ban, Lock, RotateCcw, ShieldOff, ShieldCheck } from 'lucide-react';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { ConfirmDialog } from '../../components/ui/ConfirmDialog';
import { Input } from '../../components/ui/Input';
import { queueContainmentAction, type ContainmentAction } from '../../services/api.client';

interface ActionSpec {
  label: string;
  verb: string;
  effect: string;
}

const ACTION_SPECS: Record<ContainmentAction, ActionSpec> = {
  isolate: {
    label: 'Isolate host',
    verb: 'Isolate',
    effect: 'The agent blocks all network traffic except to the InsiEDR server.',
  },
  unisolate: {
    label: 'Release isolation',
    verb: 'Release isolation on',
    effect: 'The agent removes the isolation firewall rules and restores normal connectivity.',
  },
  terminate: {
    label: 'Terminate process',
    verb: 'Terminate a process on',
    effect: 'The agent kills the process immediately. Unsaved work in it is lost.',
  },
  lock: {
    label: 'Lock workstation',
    verb: 'Lock the workstation',
    effect: 'The signed-in user is locked out of the session until they sign in again.',
  },
  rollback: {
    label: 'Roll back file',
    verb: 'Roll back a file on',
    effect: 'The agent restores the file from its shadow-copy snapshot, overwriting the current version.',
  },
};

interface PendingAction {
  action: ContainmentAction;
  params: Record<string, unknown>;
  detail?: string;
}

export interface ContainmentActionsProps {
  endpointId: string;
  hostname: string;
}

/** Containment and remediation for one endpoint. Every action asks for confirmation first (F6). */
export const ContainmentActions: React.FC<ContainmentActionsProps> = ({ endpointId, hostname }) => {
  const queryClient = useQueryClient();
  const [pending, setPending] = useState<PendingAction | null>(null);
  const [pid, setPid] = useState('');
  const [rollbackPath, setRollbackPath] = useState('');
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);

  const mutation = useMutation({
    mutationFn: (p: PendingAction) => queueContainmentAction(endpointId, p.action, p.params),
    onSuccess: (res, p) => {
      setResult({ ok: true, message: `${ACTION_SPECS[p.action].label} queued for ${hostname} (task ${res.task_id}).` });
      setPending(null);
      void queryClient.invalidateQueries({ queryKey: ['endpoints'] });
    },
    onError: (err, p) => {
      setResult({
        ok: false,
        message: `${ACTION_SPECS[p.action].label} failed: ${err instanceof Error ? err.message : 'unknown error'}`,
      });
      setPending(null);
    },
  });

  const cancel = useCallback(() => setPending(null), []);
  const pidNumber = Number(pid);
  const pidValid = Number.isInteger(pidNumber) && pidNumber > 0;

  const spec = pending ? ACTION_SPECS[pending.action] : null;

  return (
    <Card title={`Containment Actions · ${hostname}`} subtitle="Each action asks for confirmation and is written to the audit log">
      <div className="space-y-3 text-xs">
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            size="sm"
            variant="danger"
            icon={<ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => setPending({ action: 'isolate', params: {} })}
          >
            {ACTION_SPECS.isolate.label}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            icon={<ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => setPending({ action: 'unisolate', params: {} })}
          >
            {ACTION_SPECS.unisolate.label}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="danger"
            icon={<Lock className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => setPending({ action: 'lock', params: {} })}
          >
            {ACTION_SPECS.lock.label}
          </Button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Input
            type="text"
            inputMode="numeric"
            value={pid}
            onChange={(e) => setPid(e.target.value.trim())}
            placeholder="PID"
            aria-label="Process ID to terminate"
            className="h-8 w-28"
          />
          <Button
            type="button"
            size="sm"
            variant="danger"
            disabled={!pidValid}
            icon={<Ban className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => setPending({ action: 'terminate', params: { pid: pidNumber }, detail: `PID ${pidNumber}` })}
          >
            {ACTION_SPECS.terminate.label}
          </Button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Input
            type="text"
            value={rollbackPath}
            onChange={(e) => setRollbackPath(e.target.value)}
            placeholder={String.raw`C:\Users\alice\report.docx`}
            aria-label="File path to roll back"
            className="h-8 min-w-0 flex-1"
          />
          <Button
            type="button"
            size="sm"
            variant="danger"
            disabled={!rollbackPath.trim()}
            icon={<RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() =>
              setPending({ action: 'rollback', params: { path: rollbackPath.trim() }, detail: rollbackPath.trim() })
            }
          >
            {ACTION_SPECS.rollback.label}
          </Button>
        </div>

        {result && (
          <p role={result.ok ? 'status' : 'alert'} className="font-medium text-black">
            {result.message}
          </p>
        )}
      </div>

      <ConfirmDialog
        isOpen={Boolean(pending)}
        title={spec ? `${spec.label}?` : ''}
        confirmLabel={spec ? `${spec.label} on ${hostname}` : 'Confirm'}
        isBusy={mutation.isPending}
        onCancel={cancel}
        onConfirm={() => pending && mutation.mutate(pending)}
      >
        {spec && pending && (
          <>
            <p>
              {spec.verb} <strong className="font-mono text-black">{hostname}</strong>
              {pending.detail ? (
                <>
                  {' '}
                  (<span className="font-mono text-black">{pending.detail}</span>)
                </>
              ) : null}
              ?
            </p>
            <p>{spec.effect}</p>
            <p className="text-neutral-600">
              Endpoint ID <span className="font-mono">{endpointId}</span>. This action is recorded in the audit log
              with your IP address.
            </p>
          </>
        )}
      </ConfirmDialog>
    </Card>
  );
};
