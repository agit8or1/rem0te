'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useMutation } from '@tanstack/react-query';
import { Archive, Loader2 } from 'lucide-react';
import { endpointsApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { StatusBadge } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { CAP, usePermissions } from '@/lib/auth';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { ago } from './device-model';

/** What GET /endpoints/:id says about a removal at the computer (agent-removal.ts). */
export interface AgentRemovalView { at: string; operator: string | null; rustdesk: string | null; /** 0.250: the approved action it ran for, if the console asked. */ jobId?: string | null }

/**
 * 0.244 (§240, dm.agent-removed-on-device-page): the agent was removed at the
 * computer. An administrator there ran `rem0te-agent.exe uninstall` (0.240)
 * and the agent's last report was recorded in the audit log; before this the
 * page only showed the computer going offline, which read as a network fault.
 *
 * Drawn only when the server says so (`agentRemoval`, read from that audit
 * row since the current enrolment): a re-enrolment clears it. Archiving is the
 * existing route (PATCH /endpoints/:id/archive, computers:remove), asked with
 * useConfirm in the same words as More → Archive device, and (0.303) with the
 * retired reason Agent removed (agent_removed). Nothing here changes
 * the computer; the record stays until someone archives it.
 */
export function AgentRemovedNotice({ endpointId, ep }: { endpointId: string; ep: Record<string, unknown> }) {
  const removal = (ep.agentRemoval as AgentRemovalView | null | undefined) ?? null;
  const { can } = usePermissions();
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const router = useRouter();
  const archive = useMutation({
    // 0.303 (§240, the owner's decision of 2026-12-27): recorded as retired because the agent was removed.
    mutationFn: () => endpointsApi.archive(endpointId, 'agent_removed'),
    onSuccess: () => {
      toast({ title: 'Device archived', description: 'Restore it from its page if that was a mistake.' });
      router.push('/endpoints');
    },
    onError: (e) => toast({
      title: 'Not archived',
      description: (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? 'Failed to archive',
      variant: 'destructive',
    }),
  });
  if (!removal) return null;

  const archived = ep.status === 'ARCHIVED';
  const name = (ep.name as string) ?? 'This device';
  const canArchive = can(CAP.COMPUTERS_REMOVE) && !archived;
  const canReinstall = can(CAP.COMPUTERS_ADD) && !archived;
  const reinstallHref = `/endpoints/enroll?endpointId=${encodeURIComponent(endpointId)}${
    typeof ep.customerId === 'string' ? `&businessId=${encodeURIComponent(ep.customerId)}` : ''}`;
  const rustdesk = removal.rustdesk === 'removed' ? 'RustDesk was removed too.' : removal.rustdesk === 'kept' ? 'RustDesk was kept.' : null;

  const ask = async () => {
    const ok = await confirmAsk({
      title: 'Archive this device?',
      description: `${name} leaves the device list and nobody can connect to it until it is restored. Its history is kept. Nothing is changed on the device itself.`,
      confirmLabel: 'Archive device',
      destructive: true,
    });
    if (ok) archive.mutate();
  };

  return (
    <div role="note" data-testid="agent-removed-notice" className="space-y-2 rounded-md border border-status-warning-base/40 bg-status-warning-soft p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge tone="warning" label="Agent removed" data-testid="agent-removed-badge" />
        <span className="font-medium text-foreground">
          The Rem0te agent was removed at this device <time dateTime={removal.at} title={formatDate(removal.at)}>{ago(removal.at)}</time>.
        </span>
      </div>
      <p className="text-foreground" data-testid="agent-removed-detail">
        {removal.jobId ? (
          <>The approved action <code className="rounded bg-background/60 px-1">{removal.jobId.slice(0, 12)}</code>, signed by two approvers, removed it on {formatDate(removal.at)} (the device&apos;s last report). {rustdesk}</>
        ) : (
          <>
            {removal.operator ? <>An administrator at the device ({removal.operator}, as the device reported it)</> : 'An administrator at the device'} ran
            {' '}<code className="rounded bg-background/60 px-1">rem0te-agent.exe uninstall</code> on {formatDate(removal.at)}. {rustdesk}
          </>
        )}
        {' '}The device no longer checks in or takes queued work. Its record and history stay here until it is archived{archived ? ', which it is' : ''}.
      </p>
      {(canArchive || canReinstall) && (
        <div className="flex flex-wrap items-center gap-2">
          {canArchive && (
            <Button size="sm" variant="outline" onClick={ask} disabled={archive.isPending} data-testid="agent-removed-archive">
              {archive.isPending ? <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" /> : <Archive className="mr-2 h-4 w-4" aria-hidden="true" />}
              Archive device…
            </Button>
          )}
          {canReinstall && (
            <Button size="sm" variant="ghost" asChild>
              <Link href={reinstallHref} data-testid="agent-removed-reinstall">Reinstall the agent</Link>
            </Button>
          )}
        </div>
      )}
    </div>
  );
}
