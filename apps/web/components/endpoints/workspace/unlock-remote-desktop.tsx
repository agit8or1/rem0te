'use client';

/**
 * 0.192 "Unlock remote desktop" (the owner's request of 2026-12-12: "We need a
 * way to kill a 'locked' privacy session").
 *
 * RustDesk refuses every new connection while a session holds privacy mode
 * ("Someone turns on privacy mode, exit"). This asks, with useConfirm(), and
 * then requests the approved RustDesk restart with the signed
 * `ignoreRemoteSession: true` through the Actions tab's own route
 * (POST /endpoints/:id/actions). The server checks scope, capability, the
 * agent's version, containment and the approval signer again; the agent
 * checks the signed plan. Nothing here is automatic: it runs only when a
 * person confirms.
 */

import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Unlock } from 'lucide-react';
import { useConfirm } from '@/components/providers/confirm-provider';
import { Button } from '@/components/ui/button';
import { useToast } from '@/hooks/use-toast';
import { actionsApi } from '@/lib/api-client';

/** The request, exactly as the catalog's unlock form (UNLOCK_SERVICE, ignoreRemoteSession: true). */
export const UNLOCK_REQUEST = {
  actionId: 'windows.service.restart',
  version: 1,
  params: { service: 'RustDesk', ignoreRemoteSession: true },
  reason: 'Unlock remote desktop: end RustDesk sessions (privacy mode)',
  windowHours: 1,
} as const;

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

export function unlockDescription(name: string, direct: boolean): string {
  return `This restarts RustDesk on ${name}. Every RustDesk session on it ends: whoever is connected is disconnected, including you on another device. Privacy mode turns off with them, so a new connection is accepted. It runs at the device’s next check-in${direct ? '' : ', after two approvers authorize it on the approval page'}, and the request is recorded in the audit log.`;
}

export function useUnlockRemoteDesktop(endpointId: string, name: string, direct: boolean) {
  const confirmAsk = useConfirm();
  const qc = useQueryClient();
  const { toast } = useToast();
  const request = useMutation({
    mutationFn: () => actionsApi.request(endpointId, { ...UNLOCK_REQUEST, params: { ...UNLOCK_REQUEST.params } }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ['endpoint-actions', endpointId] });
      const j = r.data?.data as { direct?: boolean } | undefined;
      toast(j?.direct
        ? { title: 'Unlock requested', description: 'RustDesk restarts at the device’s next check-in. Connect again in a minute or two.' }
        : { title: 'Unlock requested', description: 'Nothing runs until the approvers authorize it on the approval page.' });
    },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'The request was refused.'), variant: 'destructive' }),
  });
  const ask = async () => {
    if (request.isPending) return;
    if (await confirmAsk({ title: `Unlock remote desktop on ${name}?`, description: unlockDescription(name, direct), confirmLabel: 'Unlock', destructive: true })) request.mutate();
  };
  return { ask, pending: request.isPending };
}

/** The button beside the remote health card. Drawn only when the Tools panel's own rule says the tool opens. */
export function UnlockRemoteDesktopButton({ onAsk, pending, reason }: { onAsk: () => void; pending: boolean; reason: string }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border bg-card px-3 py-2 text-sm" data-testid="unlock-remote-desktop">
      <Button type="button" variant="outline" size="sm" onClick={onAsk} disabled={pending} data-testid="unlock-remote-desktop-button">
        <Unlock className="mr-1.5 h-4 w-4" aria-hidden="true" />{pending ? 'Requesting…' : 'Unlock remote desktop'}
      </Button>
      <span className="text-xs text-muted-foreground">Locked out by privacy mode on another session? This ends every RustDesk session on the device. {reason}</span>
    </div>
  );
}
