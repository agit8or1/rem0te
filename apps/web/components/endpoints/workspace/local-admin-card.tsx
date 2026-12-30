'use client';

import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Copy, Eye, EyeOff, KeyRound, Loader2, RotateCw } from 'lucide-react';
import { endpointsApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { useAsks } from '@/lib/confirm-policy';
import { formatDate } from '@/lib/utils';

interface LocalAdminJob {
  jobId: string; jobStatus: string; status: string; outcome: string | null; reason: string | null; detail: string | null;
  explanation: string | null; check: string | null; created: boolean; at: string; reconciledAt: string | null; requestReason: string;
}
/** GET /endpoints/:id/local-admin (0.268, §271). */
export interface LocalAdminOverview {
  offered: boolean; possible: boolean; reason: string | null; fix: string | null; managed: boolean;
  approval: 'direct' | 'signed' | null;
  action?: { title: string; warnings: string[]; acknowledge: string; doesNotProve: string[] };
  unproven?: string;
  policy: null | { enabled: boolean; accountName: string; createIfMissing: boolean; rotationDays: number; rotateAfterReveal: boolean; revealRotationHours: number };
  laps: null | { state: 'windows_laps' | 'legacy_laps' | 'not_configured' | 'disabled' | 'unknown'; words: string; readAt: string | null };
  escrow: null | {
    account: string;
    current: null | { escrowedAt: string; confirmedAt: string | null; revealCount: number; lastRevealedAt: string | null };
    unconfirmed: null | { escrowedAt: string; jobId: string };
  };
  canReveal: boolean;
  schedule?: { nextRotationAt: string | null; revealRotationDueAt: string | null; due: string | null; lastAttempt: null | { at: string; code: string | null; message: string | null } };
  jobs: LocalAdminJob[];
}
interface Revealed {
  account: string;
  current: null | { password: string; escrowedAt: string; confirmedAt: string | null };
  unconfirmed: null | { password: string; escrowedAt: string; jobId: string };
  hideAfterSeconds: number;
  rotationDueAt: string | null;
}

const LAPS_TONE: Record<string, { tone: Tone; label: string }> = {
  windows_laps: { tone: 'info', label: 'Windows LAPS manages it' },
  legacy_laps: { tone: 'info', label: 'Legacy LAPS manages it' },
  not_configured: { tone: 'neutral', label: 'No Windows LAPS' },
  disabled: { tone: 'neutral', label: 'Windows LAPS off' },
  unknown: { tone: 'unknown', label: 'LAPS unknown' },
};

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

/** What a rotation did, in words. "Rotated" only when the device's logon check accepted the new password. */
export function rotationWords(j: LocalAdminJob): { tone: Tone; label: string; text: string } {
  const said = j.detail ?? j.explanation ?? j.reason ?? '';
  if (j.outcome === 'succeeded') return { tone: 'success', label: 'Rotated', text: said || 'Set and accepted by a logon check; the new password is escrowed.' };
  if (j.status === 'UNKNOWN') return { tone: 'unknown', label: 'Outcome unknown', text: `${j.explanation ?? ''} ${said}`.trim() || 'No result from the device.' };
  if (j.status === 'REFUSED_BY_ENDPOINT') return { tone: 'critical', label: 'Refused by the device', text: `${j.explanation ?? ''}${j.explanation && j.detail ? ' ' : ''}${j.detail ?? (j.explanation ? '' : 'Nothing was changed.')}` };
  if (j.status === 'FAILED') return { tone: 'critical', label: 'Not rotated', text: `${j.explanation ?? ''}${j.explanation && j.detail ? ' ' : ''}${j.detail ?? ''}` || 'The device reported a failure.' };
  if (j.status === 'NOT_EXECUTED') return { tone: 'neutral', label: 'Not run', text: said || 'The device did not run it.' };
  if (j.status === 'CANCELED') return { tone: 'neutral', label: 'Canceled', text: said || 'Canceled before it reached the device.' };
  if (j.jobStatus === 'AWAITING_APPROVAL') return { tone: 'pending', label: 'Awaiting approval', text: 'Two approvers sign it on the approval signer before it is handed to the device.' };
  if (j.jobStatus === 'REJECTED') return { tone: 'neutral', label: 'Rejected', text: 'An approver rejected it; nothing was changed.' };
  return { tone: 'pending', label: 'Waiting for the device', text: 'Approved; handed to the device at its next check-in.' };
}

const OPEN = ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED'];
const DONE = ['SUCCEEDED', 'FAILED', 'REFUSED_BY_ENDPOINT', 'NOT_EXECUTED', 'CANCELED'];

/** One revealed password: hidden until shown, a copy button, gone after the server's time. */
function SecretLine({ label, value, testId }: { label: string; value: string; testId: string }) {
  const { toast } = useToast();
  const [shown, setShown] = React.useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(value); toast({ title: 'Password copied', description: 'Paste it where it is needed; it is hidden again shortly.' }); } catch { toast({ title: 'Not copied', description: 'The browser refused the clipboard.', variant: 'destructive' }); }
  };
  return (
    <div className="space-y-1" data-testid={testId}>
      <span className="font-medium">{label}</span>
      <div className="flex flex-wrap items-center gap-2">
        <code className="rounded-md border bg-muted px-2 py-1 font-mono text-sm" aria-label={shown ? `${label}: shown` : `${label}: hidden`} data-testid={`${testId}-value`}>
          {shown ? value : '•'.repeat(Math.min(value.length, 24))}
        </code>
        <Button size="sm" variant="outline" onClick={() => setShown((s) => !s)} data-testid={`${testId}-toggle`}>
          {shown ? <EyeOff className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" /> : <Eye className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />}
          {shown ? 'Hide' : 'Show'}
        </Button>
        <Button size="sm" variant="outline" onClick={copy} data-testid={`${testId}-copy`}>
          <Copy className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />Copy
        </Button>
      </div>
    </div>
  );
}

/**
 * 0.268 (§271, sec.local-admin-passwords): the device's managed local
 * administrator password. Whether Windows LAPS manages it (Rem0te then does
 * not), the customer's policy, whether a password is escrowed and when it
 * is next rotated, a rotation now (an approved action two approvers sign,
 * never direct), and, only for someone who holds Reveal local administrator
 * passwords, the reveal: a reason, audited, shown once with a copy button
 * and hidden again after the server's time, with the rotation the policy
 * schedules after it.
 *
 * Drawn only when the server offers it (a Windows device, with the policy on
 * or something escrowed or requested); nothing that cannot work is drawn.
 */
export function LocalAdminCard({ endpointId }: { endpointId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const asksManage = useAsks('localadmin.manage');
  const asksReveal = useAsks('localadmin.reveal');
  const [reason, setReason] = React.useState('');
  const [revealWhy, setRevealWhy] = React.useState('');
  const [revealed, setRevealed] = React.useState<Revealed | null>(null);
  const [left, setLeft] = React.useState(0);
  const q = useQuery<LocalAdminOverview>({
    queryKey: ['endpoint-local-admin', endpointId],
    queryFn: () => endpointsApi.localAdmin(endpointId).then((r) => r.data?.data),
    retry: false,
  });
  // The revealed password lives only in this component's state, and only until its time is up.
  React.useEffect(() => {
    if (!revealed) return;
    const tick = setInterval(() => setLeft((n) => Math.max(0, n - 1)), 1000);
    const hide = setTimeout(() => setRevealed(null), revealed.hideAfterSeconds * 1000);
    return () => { clearInterval(tick); clearTimeout(hide); };
  }, [revealed]);
  const rotate = useMutation({
    mutationFn: () => endpointsApi.rotateLocalAdmin(endpointId, { reason: reason.trim() }),
    onSuccess: () => {
      setReason('');
      qc.invalidateQueries({ queryKey: ['endpoint-local-admin', endpointId] });
      toast({ title: 'Rotation requested', description: 'Two approvers sign it on the approval signer. The device rotates at its next check-in after that.' });
    },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'The request failed.'), variant: 'destructive' }),
  });
  const reveal = useMutation({
    mutationFn: () => endpointsApi.revealLocalAdmin(endpointId, { reason: revealWhy.trim() }).then((r) => r.data?.data as Revealed),
    onSuccess: (r) => {
      setRevealWhy('');
      setLeft(r.hideAfterSeconds);
      setRevealed(r);
      qc.invalidateQueries({ queryKey: ['endpoint-local-admin', endpointId] });
    },
    onError: (e) => toast({ title: 'Not revealed', description: apiMessage(e, 'The request failed.'), variant: 'destructive' }),
  });
  const d = q.data;
  if (!d || (!d.offered && !d.escrow && d.jobs.length === 0)) return null;
  const busy = d.jobs.some((j) => OPEN.includes(j.jobStatus) && !DONE.includes(j.status));
  const canAsk = d.offered && d.possible && !busy;
  const lt = d.laps ? LAPS_TONE[d.laps.state] ?? LAPS_TONE.unknown : null;

  const askRotate = async () => {
    const ok = await confirmAsk({
      title: 'Rotate the local administrator password?',
      description: [`The device sets a new password on ${d.policy?.accountName ?? 'the managed account'} and escrows it here.`, ...(d.action?.warnings ?? []), `Two approvers sign it before it runs.${asksManage ? ' You will be asked to confirm it is you.' : ''}`].join(' '),
      confirmLabel: 'Ask for approval',
    });
    if (ok) rotate.mutate();
  };
  const askReveal = async () => {
    const ok = await confirmAsk({
      title: 'Reveal the local administrator password?',
      description: [
        `The password of ${d.escrow?.account ?? 'the managed account'} is shown to you once, with your reason recorded in the audit log.`,
        d.policy?.enabled && d.policy.rotateAfterReveal ? `A rotation is requested ${d.policy.revealRotationHours} hour${d.policy.revealRotationHours === 1 ? '' : 's'} from now (customer policy), and runs once two approvers sign it.` : 'The customer\'s policy does not rotate it after a reveal.',
        asksReveal ? 'You will be asked to confirm it is you.' : '',
      ].filter(Boolean).join(' '),
      confirmLabel: 'Reveal',
    });
    if (ok) reveal.mutate();
  };

  return (
    <Card data-testid="local-admin">
      <CardHeader className="pb-3"><CardTitle className="flex items-center gap-2 text-sm"><KeyRound className="h-4 w-4" aria-hidden="true" />Local administrator password</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-xs">
        {d.laps && lt && (
          <div className="space-y-1" data-testid="local-admin-laps" data-state={d.laps.state}>
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge tone={lt.tone} label={lt.label} />
              {d.laps.readAt && <span className="text-muted-foreground">read {formatDate(d.laps.readAt)}</span>}
            </div>
            <p>{d.laps.words}</p>
          </div>
        )}
        {d.policy && (
          <p data-testid="local-admin-policy" data-enabled={d.policy.enabled ? 'true' : 'false'}>
            {d.policy.enabled
              ? <>Managed account <span className="font-mono">{d.policy.accountName}</span>{d.policy.createIfMissing ? ' (created where missing)' : ''}; rotated every {d.policy.rotationDays} days{d.policy.rotateAfterReveal ? ` and ${d.policy.revealRotationHours} hour${d.policy.revealRotationHours === 1 ? '' : 's'} after each reveal` : ''}, each rotation signed by two approvers.</>
              : <>Local administrator password management is off for this customer. What is already escrowed stays until it is rotated.</>}
          </p>
        )}
        <div className="space-y-1" data-testid="local-admin-escrow" data-state={d.escrow?.current ? 'current' : d.escrow?.unconfirmed ? 'unconfirmed' : 'none'}>
          {!d.escrow && <p className="text-muted-foreground">Rem0te holds no password for this device yet. The first rotation is asked for here.</p>}
          {d.escrow?.current && (
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge tone="success" label="Escrowed" />
              <span>{d.escrow.account}: set and confirmed {formatDate(d.escrow.current.confirmedAt ?? d.escrow.current.escrowedAt)}; revealed {d.escrow.current.revealCount} time{d.escrow.current.revealCount === 1 ? '' : 's'}{d.escrow.current.lastRevealedAt ? `, last ${formatDate(d.escrow.current.lastRevealedAt)}` : ''}.</span>
            </div>
          )}
          {d.escrow?.unconfirmed && (
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge tone="unknown" label="Unconfirmed" />
              <span>A newer password from {formatDate(d.escrow.unconfirmed.escrowedAt)} may be the account&apos;s: the device could not confirm it. Both are kept until one is confirmed.</span>
            </div>
          )}
        </div>
        {d.schedule && (d.schedule.nextRotationAt || d.schedule.revealRotationDueAt || d.schedule.lastAttempt) && (
          <ul className="space-y-0.5" data-testid="local-admin-schedule" aria-label="Rotation schedule">
            {d.schedule.nextRotationAt && <li>Next scheduled rotation: {formatDate(d.schedule.nextRotationAt)}.</li>}
            {d.schedule.revealRotationDueAt && <li>Rotation after the last reveal: requested from {formatDate(d.schedule.revealRotationDueAt)}.</li>}
            {d.schedule.lastAttempt && d.schedule.lastAttempt.code !== 'requested' && <li>Last scheduled request not made ({d.schedule.lastAttempt.code}): {d.schedule.lastAttempt.message}</li>}
          </ul>
        )}
        {revealed && (
          <div className="space-y-2 rounded-md border p-2" data-testid="local-admin-revealed" role="status">
            <p className="font-medium">{revealed.account} — hidden again in {left} s.</p>
            {revealed.current && <SecretLine label="Current password" value={revealed.current.password} testId="local-admin-current" />}
            {revealed.unconfirmed && <SecretLine label="Unconfirmed newer password (try it if the current one fails)" value={revealed.unconfirmed.password} testId="local-admin-unconfirmed" />}
            {revealed.rotationDueAt && <p className="text-muted-foreground">A rotation is requested from {formatDate(revealed.rotationDueAt)}.</p>}
            <Button size="sm" variant="outline" onClick={() => setRevealed(null)} data-testid="local-admin-hide">Hide now</Button>
          </div>
        )}
        {d.canReveal && !revealed && (
          <div className="space-y-2 rounded-md border p-2" data-testid="local-admin-reveal-form">
            <div className="space-y-1">
              <Label htmlFor={`local-admin-reveal-reason-${endpointId}`}>Reason for revealing it (recorded in the audit log)</Label>
              <Input id={`local-admin-reveal-reason-${endpointId}`} value={revealWhy} onChange={(e) => setRevealWhy(e.target.value)} maxLength={500} data-testid="local-admin-reveal-reason" />
            </div>
            <Button size="sm" variant="outline" disabled={reveal.isPending || revealWhy.trim().length < 3} onClick={askReveal} data-testid="local-admin-reveal">
              {reveal.isPending ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <Eye className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />}
              Reveal password…
            </Button>
          </div>
        )}
        {d.offered && !d.possible && (
          <p className="text-muted-foreground" data-testid="local-admin-blocked">
            <span className="font-medium text-foreground">Rotate:</span> {d.reason}{d.fix ? ` What to do: ${d.fix}` : ''}
          </p>
        )}
        {canAsk && (
          <div className="space-y-2 rounded-md border p-2" data-testid="local-admin-rotate-form">
            <div className="space-y-1">
              <Label htmlFor={`local-admin-reason-${endpointId}`}>Reason for rotating it (the approvers see it)</Label>
              <Input id={`local-admin-reason-${endpointId}`} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} data-testid="local-admin-rotate-reason" />
            </div>
            <Button size="sm" variant="outline" disabled={rotate.isPending || reason.trim().length < 3} onClick={askRotate} data-testid="local-admin-rotate">
              {rotate.isPending ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <RotateCw className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />}
              Rotate now…
            </Button>
          </div>
        )}
        {d.jobs.slice(0, 5).map((j) => {
          const w = rotationWords(j);
          return (
            <div key={j.jobId} className="space-y-0.5 rounded-md border p-2" data-testid="local-admin-job" data-status={j.status} data-outcome={j.outcome ?? ''}>
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge tone={w.tone} label={w.label} />
                <span className="text-muted-foreground">{formatDate(j.at)}</span>
              </div>
              <p>{w.text}</p>
              {j.status === 'UNKNOWN' && !j.reconciledAt && <p className="text-muted-foreground">Check the device, then record what you found on the Actions tab (Reconcile).</p>}
            </div>
          );
        })}
        {d.offered && d.unproven && <p className="text-muted-foreground">{d.unproven}</p>}
      </CardContent>
    </Card>
  );
}
