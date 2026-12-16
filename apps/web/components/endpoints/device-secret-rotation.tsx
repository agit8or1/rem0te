'use client';

import { useMutation, useQueryClient } from '@tanstack/react-query';
import { KeyRound } from 'lucide-react';
import { endpointsApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/components/providers/confirm-provider';

/**
 * Device-secret rotation (0.201, §198). Times and flags only: the API never
 * returns a secret or a digest, and this card never asks for one. The agent
 * makes the new secret itself at its next heartbeat; until it has proved it
 * holds it, the current one keeps working.
 */
export interface SecretRotationState {
  supported: boolean;
  requestedAt: string | null;
  proposedAt: string | null;
  boundAt: string | null;
  rotatedAway: boolean;
  retiredSecretSeenAt: string | null;
}

const message = (e: unknown, fallback: string) =>
  (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? fallback;

export function DeviceSecretRotation({ endpointId, state, ago }: {
  endpointId: string;
  state: SecretRotationState;
  ago: (at: string | null | undefined) => string;
}) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const done = () => qc.invalidateQueries({ queryKey: ['endpoint-inventory', endpointId] });

  const request = useMutation({
    mutationFn: () => endpointsApi.rotateDeviceSecret(endpointId),
    onSuccess: () => {
      toast({ title: 'Rotation asked for', description: 'The device makes a new secret at its next heartbeat, up to about three minutes away.' });
      done();
    },
    onError: (e: unknown) => toast({ title: 'Not asked for', description: message(e, 'Could not ask for a rotation'), variant: 'destructive' }),
  });
  const cancel = useMutation({
    mutationFn: () => endpointsApi.cancelDeviceSecretRotation(endpointId),
    onSuccess: () => { toast({ title: 'Rotation withdrawn', description: 'The device keeps the secret it has.' }); done(); },
    onError: (e: unknown) => toast({ title: 'Not withdrawn', description: message(e, 'Could not withdraw the rotation'), variant: 'destructive' }),
  });

  const ask = async () => {
    const ok = await confirmAsk({
      title: 'Rotate this device’s secret?',
      description:
        'The agent makes a new device secret at its next heartbeat and the old one stops working once the new one is confirmed. ' +
        'Patch policies, automation schedules and restart windows approved for this device name its current secret, so they skip it until they are approved again.',
      confirmLabel: 'Rotate secret',
    });
    if (ok) request.mutate();
  };

  return (
    <div className="flex items-start gap-2 rounded-md border bg-muted/40 p-3 text-sm">
      <KeyRound className="h-4 w-4 shrink-0 text-muted-foreground mt-0.5" />
      <div className="space-y-1">
        <div className="font-medium">Device secret</div>
        {state.requestedAt ? (
          <p className="text-muted-foreground text-xs">
            Rotation asked for {ago(state.requestedAt)}.{' '}
            {state.proposedAt
              ? 'The device has made a new secret and is confirming it; its current secret works until then.'
              : 'Waiting for the device’s next heartbeat.'}
          </p>
        ) : (
          <p className="text-muted-foreground text-xs">
            {state.rotatedAway ? 'Rotated' : 'Bound'} {ago(state.boundAt)}.
            {state.supported ? '' : ' This device’s agent cannot rotate its secret yet: update the agent first.'}
          </p>
        )}
        {state.retiredSecretSeenAt && (
          <p className="text-xs font-medium text-status-critical">
            The secret this device rotated away was offered {ago(state.retiredSecretSeenAt)} and refused. Whoever offered it is not this device’s agent.
          </p>
        )}
        {state.requestedAt ? (
          <Button size="sm" variant="outline" className="mt-1" onClick={() => cancel.mutate()} disabled={cancel.isPending}>
            Withdraw the rotation
          </Button>
        ) : state.supported ? (
          <Button size="sm" variant="outline" className="mt-1" onClick={() => void ask()} disabled={request.isPending}>
            Rotate device secret
          </Button>
        ) : null}
      </div>
    </div>
  );
}
