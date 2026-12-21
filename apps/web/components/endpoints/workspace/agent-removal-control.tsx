'use client';

import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Loader2, Trash2 } from 'lucide-react';
import { endpointsApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { useAsks } from '@/lib/confirm-policy';
import { formatDate } from '@/lib/utils';
import { ago } from './device-model';

/** GET /endpoints/:id/agent-removal (0.250, §251). */
export interface AgentRemovalOverview {
  offered: boolean;
  possible: boolean;
  reason: string | null;
  fix: string | null;
  approval: 'direct' | 'signed' | null;
  action?: { title: string; warnings: string[]; acknowledge: string; doesNotProve: string[] };
  unproven?: string;
  silenceMinutes?: number;
  latest: null | {
    jobId: string; jobStatus: string; status: string; reason: string | null; outcome: string | null; rustdesk: 'keep' | 'remove' | null;
    startedAt: string | null; plan: Record<string, string> | null; result: { observed?: Record<string, string>; detail?: string } | null; at: string; reconciledAt: string | null;
  };
}

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

/** What the latest removal is doing, in words. Never "removed" without the agent's last report. */
function latestWords(l: NonNullable<AgentRemovalOverview['latest']>): { tone: 'neutral' | 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown'; label: string; text: string } {
  const obs = l.result?.observed ?? {};
  if (l.status === 'SUCCEEDED') return { tone: 'success', label: 'Agent removed', text: `The agent's last report: it removed itself${obs.rustdesk ? `, RustDesk ${obs.rustdesk === 'removed' ? 'removed' : obs.rustdesk === 'kept' ? 'kept' : 'could not be removed'}` : ''}${obs.leftovers && obs.leftovers !== '0' ? `, ${obs.leftovers} item(s) left until Windows next starts` : ''}.` };
  if (l.status === 'FAILED') return { tone: 'critical', label: l.outcome === 'partial' ? 'Removed in part' : 'Removal failed', text: l.result?.detail ?? l.reason ?? 'The device reported a failure.' };
  if (l.status === 'UNKNOWN') return { tone: 'unknown', label: 'Outcome unknown', text: l.reason ?? 'No result from the device.' };
  if (l.status === 'REFUSED_BY_ENDPOINT') return { tone: 'critical', label: 'Refused by the device', text: l.result?.detail ?? l.reason ?? 'The device refused the plan; nothing was removed.' };
  if (l.status === 'NOT_EXECUTED') return { tone: 'neutral', label: 'Not removed', text: l.result?.detail ?? l.reason ?? 'The device did not run it; nothing was removed.' };
  if (l.status === 'CANCELED') return { tone: 'neutral', label: 'Canceled', text: l.reason ?? 'Canceled before it reached the device.' };
  if (l.startedAt) return { tone: 'info', label: 'Removal started', text: `The device said it was starting ${ago(l.startedAt)}; waiting for its last report.` };
  if (l.jobStatus === 'AWAITING_APPROVAL') return { tone: 'pending', label: 'Awaiting approval', text: 'Two approvers sign it on the approval signer before it is handed to the device.' };
  return { tone: 'pending', label: 'Waiting for the device', text: 'Approved; handed to the device at its next check-in.' };
}

/**
 * 0.250 (§251, dm.windows-agent-removal-console): Remove agent, on the
 * device page's Agent card. Drawn only when the server offers it (a Windows
 * device and a person allowed to remove agents from it) or has a removal to
 * follow; a reason is shown when it is offered but not possible now.
 *
 * The request is an approved action: two approvers sign it on the approval
 * signer, never in direct mode. Asking needs a fresh confirmation when the
 * confirm policy asks for agent.remove, which the api-client's
 * STEP_UP_REQUIRED interceptor answers. Nothing here removes anything itself.
 */
export function AgentRemovalControl({ endpointId }: { endpointId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const asks = useAsks('agent.remove');
  const [rustdesk, setRustdesk] = React.useState<'keep' | 'remove'>('keep');
  const [reason, setReason] = React.useState('');
  const q = useQuery<AgentRemovalOverview>({
    queryKey: ['endpoint-agent-removal', endpointId],
    queryFn: () => endpointsApi.agentRemoval(endpointId).then((r) => r.data?.data),
    retry: false,
  });
  const request = useMutation({
    mutationFn: () => endpointsApi.requestAgentRemoval(endpointId, { rustdesk, reason: reason.trim() }),
    onSuccess: () => {
      setReason('');
      qc.invalidateQueries({ queryKey: ['endpoint-agent-removal', endpointId] });
      toast({ title: 'Removal requested', description: 'Two approvers sign it on the approval signer. The device removes the agent at its next check-in after that.' });
    },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'The request failed.'), variant: 'destructive' }),
  });
  const d = q.data;
  if (!d || (!d.offered && !d.latest)) return null;
  const l = d.latest;
  const words = l ? latestWords(l) : null;
  const open = !!l && ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED', 'UNKNOWN'].includes(l.jobStatus);

  const ask = async () => {
    const ok = await confirmAsk({
      title: 'Remove the Rem0te agent from this device?',
      description: [
        ...(d.action?.warnings ?? []),
        rustdesk === 'remove' ? 'RustDesk is removed too.' : 'RustDesk is kept.',
        `Two approvers sign it before it runs.${asks ? ' You will be asked to confirm it is you.' : ''}`,
      ].join(' '),
      confirmLabel: 'Ask for approval',
      destructive: true,
    });
    if (ok) request.mutate();
  };

  return (
    <div className="border-t pt-3 space-y-2 text-xs" data-testid="agent-removal">
      {l && words && (
        <div className="space-y-1" data-testid="agent-removal-latest" data-status={l.status}>
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge tone={words.tone} label={words.label} data-testid="agent-removal-status" />
            <span className="text-muted-foreground">Requested <time dateTime={l.at} title={formatDate(l.at)}>{ago(l.at)}</time> · RustDesk {l.rustdesk === 'remove' ? 'removed too' : 'kept'}</span>
          </div>
          <p className="text-foreground" data-testid="agent-removal-text">{words.text}</p>
          {l.status === 'UNKNOWN' && !l.reconciledAt && (
            <p className="text-muted-foreground">Check the device, then record what you found on the Actions tab (Reconcile).</p>
          )}
        </div>
      )}
      {d.offered && !open && (
        d.possible ? (
          <div className="space-y-2">
            <p className="font-medium text-foreground">Remove the agent</p>
            <p className="text-muted-foreground">{d.action?.warnings?.[0]}</p>
            <fieldset className="space-y-1">
              <legend className="text-muted-foreground">RustDesk</legend>
              <label className="flex items-center gap-2"><input type="radio" name={`rd-${endpointId}`} value="keep" checked={rustdesk === 'keep'} onChange={() => setRustdesk('keep')} data-testid="agent-removal-keep" /> Keep RustDesk</label>
              <label className="flex items-center gap-2"><input type="radio" name={`rd-${endpointId}`} value="remove" checked={rustdesk === 'remove'} onChange={() => setRustdesk('remove')} data-testid="agent-removal-remove-rustdesk" /> Remove RustDesk too</label>
            </fieldset>
            <div className="space-y-1">
              <Label htmlFor={`agent-removal-reason-${endpointId}`}>Reason (the approvers see it)</Label>
              <Input id={`agent-removal-reason-${endpointId}`} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} data-testid="agent-removal-reason" />
            </div>
            <Button size="sm" variant="destructive" onClick={ask} disabled={request.isPending || reason.trim().length < 3} data-testid="agent-removal-request">
              {request.isPending ? <Loader2 className="mr-1.5 h-4 w-4 animate-spin" aria-hidden="true" /> : <Trash2 className="mr-1.5 h-4 w-4" aria-hidden="true" />}
              Remove agent…
            </Button>
            {d.unproven && <p className="text-muted-foreground">{d.unproven}</p>}
          </div>
        ) : (
          <p className="text-muted-foreground" data-testid="agent-removal-blocked">
            <span className="font-medium text-foreground">Remove agent:</span> {d.reason}{d.fix ? ` What to do: ${d.fix}` : ''}
          </p>
        )
      )}
    </div>
  );
}
