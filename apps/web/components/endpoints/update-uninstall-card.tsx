'use client';

import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Loader2, Undo2 } from 'lucide-react';
import { endpointsApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { useAsks } from '@/lib/confirm-policy';
import { formatDate } from '@/lib/utils';

/** One request's progress and outcome, as GET /endpoints/:id/update-uninstall returns it. */
interface UninstallJob {
  jobId: string; jobStatus: string; status: string; outcome: string | null; reason: string | null;
  detail: string | null; explanation: string | null; at: string; reconciledAt: string | null;
}
/** GET /endpoints/:id/update-uninstall (0.252, §253). */
export interface UpdateUninstallOverview {
  offered: boolean; possible: boolean; reason: string | null; fix: string | null;
  approval: 'direct' | 'signed' | null;
  action?: { title: string; warnings: string[]; acknowledge: string; doesNotProve: string[] };
  unproven?: string;
  updates: { kb: string; title: string; installedAt: string | null; removable: boolean; why: string | null; latest: UninstallJob | null }[];
  jobs: (UninstallJob & { kb: string })[];
}

type Tone = 'neutral' | 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown';

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

/**
 * What a request did, in words. "Uninstalled" only for an outcome the device
 * verified (succeeded); a removal Windows finishes at the next restart is
 * "restart pending", and anything it could not read back is "outcome unknown".
 */
export function uninstallWords(j: UninstallJob): { tone: Tone; label: string; text: string } {
  const said = j.detail ?? j.explanation ?? j.reason ?? '';
  if (j.outcome === 'succeeded') return { tone: 'success', label: 'Uninstalled', text: said || 'The device no longer lists the update installed.' };
  if (j.outcome === 'restart_required') return { tone: 'warning', label: 'Restart pending', text: `${said || 'Windows removes it at the next restart.'} It stays in effect until the device restarts.` };
  if (j.status === 'UNKNOWN') return { tone: 'unknown', label: 'Outcome unknown', text: said || 'No result from the device.' };
  if (j.status === 'REFUSED_BY_ENDPOINT') return { tone: 'critical', label: 'Refused by the device', text: `${j.explanation ?? ''}${j.explanation && j.detail ? ' ' : ''}${j.detail ?? (j.explanation ? '' : 'The device refused; nothing was run.')}` };
  if (j.status === 'FAILED') return { tone: 'critical', label: 'Not uninstalled', text: said || 'The device reported a failure.' };
  if (j.status === 'NOT_EXECUTED') return { tone: 'neutral', label: 'Not run', text: said || 'The device did not run it.' };
  if (j.status === 'CANCELED') return { tone: 'neutral', label: 'Canceled', text: said || 'Canceled before it reached the device.' };
  if (j.jobStatus === 'AWAITING_APPROVAL') return { tone: 'pending', label: 'Awaiting approval', text: 'Two approvers sign it on the approval signer before it is handed to the device.' };
  return { tone: 'pending', label: 'Waiting for the device', text: 'Approved; handed to the device at its next check-in.' };
}

function JobLine({ j }: { j: UninstallJob }) {
  const w = uninstallWords(j);
  return (
    <div className="space-y-0.5" data-testid="update-uninstall-latest" data-status={j.status} data-outcome={j.outcome ?? ''}>
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge tone={w.tone} label={w.label} />
        <span className="text-muted-foreground">Requested {formatDate(j.at)}</span>
      </div>
      <p>{w.text}</p>
      {j.status === 'UNKNOWN' && !j.reconciledAt && <p className="text-muted-foreground">Check the device, then record what you found on the Actions tab (Reconcile).</p>}
    </div>
  );
}

/**
 * 0.252 (§253, pm.update-rollback): the installed updates from the device's
 * own Windows Update history, each with Uninstall where it is offered. The
 * request is an approved action (windows.update.uninstall@1): two approvers
 * sign it on the approval signer, never in direct mode, and a fresh
 * confirmation is asked when the confirm policy asks for update.uninstall.
 * The device decides whether Windows allows the update to be removed and
 * refuses it otherwise. Nothing here removes anything itself.
 *
 * Drawn only when the server offers it (a Windows device and a person
 * allowed higher-risk requests on it) or has a request to follow.
 */
export function UpdateUninstallCard({ endpointId }: { endpointId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const asks = useAsks('update.uninstall');
  const [reason, setReason] = React.useState('');
  const q = useQuery<UpdateUninstallOverview>({
    queryKey: ['endpoint-update-uninstall', endpointId],
    queryFn: () => endpointsApi.updateUninstall(endpointId).then((r) => r.data?.data),
    retry: false,
  });
  const request = useMutation({
    mutationFn: (kb: string) => endpointsApi.requestUpdateUninstall(endpointId, { kb, reason: reason.trim() }),
    onSuccess: () => {
      setReason('');
      qc.invalidateQueries({ queryKey: ['endpoint-update-uninstall', endpointId] });
      toast({ title: 'Uninstall requested', description: 'Two approvers sign it on the approval signer. The device runs it at its next check-in after that.' });
    },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'The request failed.'), variant: 'destructive' }),
  });
  const d = q.data;
  if (!d || (!d.offered && d.jobs.length === 0)) return null;
  const listed = new Set(d.updates.map((u) => u.kb));
  const others = d.jobs.filter((j) => !listed.has(j.kb));
  const busy = d.jobs.some((j) => ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED'].includes(j.jobStatus) && !['SUCCEEDED', 'FAILED', 'REFUSED_BY_ENDPOINT', 'NOT_EXECUTED', 'CANCELED'].includes(j.status));

  const ask = async (kb: string, title: string) => {
    const ok = await confirmAsk({
      title: `Uninstall ${kb} from this device?`,
      description: [title, ...(d.action?.warnings ?? []), `Two approvers sign it before it runs.${asks ? ' You will be asked to confirm it is you.' : ''}`].join(' '),
      confirmLabel: 'Ask for approval',
      destructive: true,
    });
    if (ok) request.mutate(kb);
  };

  return (
    <Card data-testid="update-uninstall">
      <CardHeader className="pb-3"><CardTitle className="text-sm">Installed updates (from Windows Update history)</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-xs">
        {d.offered && !d.possible && (
          <p className="text-muted-foreground" data-testid="update-uninstall-blocked">
            <span className="font-medium text-foreground">Uninstall:</span> {d.reason}{d.fix ? ` What to do: ${d.fix}` : ''}
          </p>
        )}
        {d.offered && d.possible && !busy && d.updates.some((u) => u.removable) && (
          <div className="space-y-1">
            <p className="text-muted-foreground">{d.action?.warnings?.[0]} Windows cannot remove every update: the device refuses the ones it cannot, and says why.</p>
            <Label htmlFor={`update-uninstall-reason-${endpointId}`}>Reason for an uninstall (the approvers see it)</Label>
            <Input id={`update-uninstall-reason-${endpointId}`} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} data-testid="update-uninstall-reason" />
          </div>
        )}
        {d.updates.length === 0 && d.offered && <p className="text-muted-foreground">Windows Update history lists no installed update with a KB number.</p>}
        {d.updates.map((u) => (
          <div key={u.kb} className="rounded-md border p-2 space-y-1" data-testid="update-uninstall-row" data-kb={u.kb}>
            <div className="flex flex-wrap items-center gap-2">
              <strong>{u.kb}</strong><span>{u.title}</span>
              {u.installedAt && <span className="text-muted-foreground">installed {formatDate(u.installedAt)}</span>}
            </div>
            {u.latest && <JobLine j={u.latest} />}
            {!u.removable && <p className="text-muted-foreground">{u.why}</p>}
            {u.removable && d.possible && !busy && (
              <Button size="sm" variant="outline" onClick={() => ask(u.kb, u.title)} disabled={request.isPending || reason.trim().length < 3} data-testid="update-uninstall-request" aria-label={`Uninstall ${u.kb}`}>
                {request.isPending ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <Undo2 className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />}
                Uninstall…
              </Button>
            )}
          </div>
        ))}
        {others.map((j) => (
          <div key={j.jobId} className="rounded-md border p-2 space-y-1" data-testid="update-uninstall-row" data-kb={j.kb}>
            <strong>{j.kb}</strong>
            <JobLine j={j} />
          </div>
        ))}
        {d.offered && d.unproven && <p className="text-muted-foreground">{d.unproven}</p>}
      </CardContent>
    </Card>
  );
}
