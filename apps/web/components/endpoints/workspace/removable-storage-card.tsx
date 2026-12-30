'use client';

import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { HardDrive, Loader2, Undo2 } from 'lucide-react';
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

type Mode = 'block' | 'read_only' | 'allow';
type DcState = 'denied' | 'not_denied' | 'not_set' | 'unknown';

interface StorageJob {
  jobId: string; jobStatus: string; status: string; outcome: string | null; reason: string | null;
  detail: string | null; explanation: string | null; mode: string | null; classes: string[]; at: string; reconciledAt: string | null;
}
/** GET /endpoints/:id/removable-storage (0.267, §270). */
export interface RemovableStorageOverview {
  offered: boolean; possible: boolean; reason: string | null; fix: string | null;
  approval: 'direct' | 'signed' | null;
  action?: { title: string; warnings: string[]; acknowledge: string; doesNotProve: string[] };
  unproven?: string;
  classes?: { id: string; label: string }[];
  report: null | {
    collected: boolean; checkedAt: string; stale: boolean;
    mode: Mode | 'custom' | 'unknown'; words: string; mdmSets: boolean;
    classes: { id: string; label: string; read: DcState; write: DcState }[];
    managedBy: 'rem0te' | 'changed' | 'other' | 'none' | 'not_read_since' | 'unknown'; managedWords: string;
  };
  policy: null | { state: 'set' | 'conflict'; mode: Mode | null; policy: { id: string; name: string } | null; compliance: string; reason: string };
  restore: null | { jobId: string; at: string; mode: string; classes: string[] };
  jobs: StorageJob[];
}

export const MODE_LABEL: Record<string, string> = { block: 'Block', read_only: 'Read-only', allow: 'Allow', restore: 'Restore', custom: 'Custom', unknown: 'Unknown' };
const MODE_TONE: Record<string, Tone> = { block: 'info', read_only: 'info', allow: 'neutral', custom: 'warning', unknown: 'unknown' };
const STATE_WORDS: Record<DcState, string> = { denied: 'Denied', not_denied: 'Not denied (set to 0)', not_set: 'Not set', unknown: 'Unknown' };
const COMPLIANCE: Record<string, { tone: Tone; label: string }> = {
  compliant: { tone: 'success', label: 'Compliant' }, not_compliant: { tone: 'critical', label: 'Not compliant' }, unknown: { tone: 'unknown', label: 'Unknown, not compliant' },
  conflict: { tone: 'warning', label: 'Policy conflict' }, excepted: { tone: 'warning', label: 'Excepted' }, external_ignored: { tone: 'neutral', label: 'Left to another manager' },
  not_applicable: { tone: 'neutral', label: 'Not applicable' },
};

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

/** What a request did, in words. "Applied" only when the device read every value back as written. */
export function storageWords(j: StorageJob): { tone: Tone; label: string; text: string } {
  const said = j.detail ?? j.explanation ?? j.reason ?? '';
  if (j.outcome === 'succeeded') return { tone: 'success', label: 'Applied', text: said || 'The device read every value back as written.' };
  if (j.status === 'UNKNOWN') return { tone: 'unknown', label: 'Outcome unknown', text: said || 'No result from the device.' };
  if (j.status === 'REFUSED_BY_ENDPOINT') return { tone: 'critical', label: 'Refused by the device', text: `${j.explanation ?? ''}${j.explanation && j.detail ? ' ' : ''}${j.detail ?? (j.explanation ? '' : 'The device refused; nothing was written.')}` };
  if (j.status === 'FAILED') return { tone: 'critical', label: 'Not applied', text: `${j.explanation ?? ''}${j.explanation && j.detail ? ' ' : ''}${j.detail ?? ''}` || 'The device reported a failure.' };
  if (j.status === 'NOT_EXECUTED') return { tone: 'neutral', label: 'Not run', text: said || 'The device did not run it.' };
  if (j.status === 'CANCELED') return { tone: 'neutral', label: 'Canceled', text: said || 'Canceled before it reached the device.' };
  if (j.jobStatus === 'AWAITING_APPROVAL') return { tone: 'pending', label: 'Awaiting approval', text: 'Two approvers sign it on the approval signer before it is handed to the device.' };
  return { tone: 'pending', label: 'Waiting for the device', text: 'Approved; handed to the device at its next check-in.' };
}

const OPEN = ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED'];
const DONE = ['SUCCEEDED', 'FAILED', 'REFUSED_BY_ENDPOINT', 'NOT_EXECUTED', 'CANCELED'];

/**
 * 0.267 (§270, sec.removable-storage): removable storage on one Windows
 * device. What the newest security check read (the mode, each class, who
 * set it), what a security policy requires here and whether the device
 * complies, and the request: block, read-only or allow for the chosen
 * classes, or restore what Rem0te's last change found. Each request is an
 * approved action (windows.storage.removable@1): two approvers sign it on the
 * approval signer, never in direct mode, and a fresh confirmation is asked
 * when the confirm policy asks for storage.removable. The device refuses
 * where an MDM or Group Policy sets it, or a value was set by anything but
 * Rem0te. Nothing here writes anything itself, and no policy applies itself.
 *
 * Drawn only when the server offers it (a Windows device and a person
 * allowed higher-risk requests on it) or has a request to follow.
 */
export function RemovableStorageCard({ endpointId }: { endpointId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const asks = useAsks('storage.removable');
  const [reason, setReason] = React.useState('');
  const [mode, setMode] = React.useState<Mode>('block');
  const [classes, setClasses] = React.useState<Set<string>>(new Set(['removable_disks']));
  const q = useQuery<RemovableStorageOverview>({
    queryKey: ['endpoint-removable-storage', endpointId],
    queryFn: () => endpointsApi.removableStorage(endpointId).then((r) => r.data?.data),
    retry: false,
  });
  const done = (title: string) => () => {
    setReason('');
    qc.invalidateQueries({ queryKey: ['endpoint-removable-storage', endpointId] });
    toast({ title, description: 'Two approvers sign it on the approval signer. The device applies it at its next check-in after that.' });
  };
  const fail = (e: unknown) => toast({ title: 'Not requested', description: apiMessage(e, 'The request failed.'), variant: 'destructive' });
  const request = useMutation({
    mutationFn: (b: { mode: Mode; classes: string[] }) => endpointsApi.requestRemovableStorage(endpointId, { ...b, reason: reason.trim() }),
    onSuccess: done('Change requested'), onError: fail,
  });
  const restore = useMutation({
    mutationFn: (jobId: string) => endpointsApi.restoreRemovableStorage(endpointId, { jobId, reason: reason.trim() }),
    onSuccess: done('Restore requested'), onError: fail,
  });
  const d = q.data;
  if (!d || (!d.offered && d.jobs.length === 0)) return null;
  const busy = d.jobs.some((j) => OPEN.includes(j.jobStatus) && !DONE.includes(j.status));
  const pending = request.isPending || restore.isPending;
  const order = (d.classes ?? []).map((c) => c.id).filter((id) => classes.has(id));
  const canAsk = d.offered && d.possible && !busy;

  const ask = async (m: Mode, cls: string[], why: string) => {
    const names = (d.classes ?? []).filter((c) => cls.includes(c.id)).map((c) => c.label).join(', ');
    const ok = await confirmAsk({
      title: `${MODE_LABEL[m]} removable storage on this device?`,
      description: [why, `Classes: ${names}.`, ...(d.action?.warnings ?? []), `Two approvers sign it before it runs.${asks ? ' You will be asked to confirm it is you.' : ''}`].join(' '),
      confirmLabel: 'Ask for approval',
      destructive: m === 'block',
    });
    if (ok) request.mutate({ mode: m, classes: cls });
  };
  const askRestore = async () => {
    if (!d.restore) return;
    const ok = await confirmAsk({
      title: 'Restore removable storage as it was?',
      description: [`This puts back the values the device read before Rem0te's change of ${formatDate(d.restore.at)} (${MODE_LABEL[d.restore.mode] ?? d.restore.mode}), for ${d.restore.classes.join(', ')}.`, ...(d.action?.warnings ?? []).slice(1), `Two approvers sign it before it runs.${asks ? ' You will be asked to confirm it is you.' : ''}`].join(' '),
      confirmLabel: 'Ask for approval',
    });
    if (ok) restore.mutate(d.restore.jobId);
  };

  const r = d.report;
  return (
    <Card data-testid="removable-storage">
      <CardHeader className="pb-3"><CardTitle className="flex items-center gap-2 text-sm"><HardDrive className="h-4 w-4" aria-hidden="true" />Removable storage</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-xs">
        {!r && <p className="text-muted-foreground" data-testid="removable-storage-unread">Not read yet: no security check has run on this device, so its removable-storage policy is unknown (never assumed allowed).</p>}
        {r && (
          <div className="space-y-1" data-testid="removable-storage-state" data-mode={r.mode} data-managed={r.managedBy}>
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge tone={MODE_TONE[r.mode] ?? 'unknown'} label={`Now: ${MODE_LABEL[r.mode] ?? r.mode}`} />
              <span className="text-muted-foreground">read {formatDate(r.checkedAt)}{r.stale ? ' (stale: older than four days)' : ''}</span>
            </div>
            <p>{r.words}</p>
            <p className="text-muted-foreground">{r.managedWords}</p>
            <ul className="space-y-0.5" aria-label="Removable-storage classes as read">
              {r.classes.map((c) => <li key={c.id}>{c.label}: read {STATE_WORDS[c.read]}, write {STATE_WORDS[c.write]}</li>)}
            </ul>
          </div>
        )}
        {d.policy && (
          <div className="flex flex-wrap items-center gap-2" data-testid="removable-storage-policy" data-compliance={d.policy.compliance}>
            <span className="font-medium">Security policy:</span>
            {d.policy.state === 'set' && d.policy.mode && <span>{d.policy.policy?.name} requires {MODE_LABEL[d.policy.mode]}.</span>}
            <StatusBadge tone={COMPLIANCE[d.policy.compliance]?.tone ?? 'unknown'} label={COMPLIANCE[d.policy.compliance]?.label ?? d.policy.compliance} />
            <span className="text-muted-foreground">{d.policy.reason} A policy is never applied on its own.</span>
            {canAsk && d.policy.state === 'set' && d.policy.mode && d.policy.compliance !== 'compliant' && (
              <Button size="sm" variant="outline" disabled={pending || reason.trim().length < 3} data-testid="removable-storage-apply-policy"
                onClick={() => ask(d.policy!.mode!, ['removable_disks'], `${d.policy!.policy?.name ?? 'A security policy'} requires ${MODE_LABEL[d.policy!.mode!]} here.`)}>
                Ask for {MODE_LABEL[d.policy.mode]} (the policy&apos;s setting)…
              </Button>
            )}
          </div>
        )}
        {d.offered && !d.possible && (
          <p className="text-muted-foreground" data-testid="removable-storage-blocked">
            <span className="font-medium text-foreground">Change:</span> {d.reason}{d.fix ? ` What to do: ${d.fix}` : ''}
          </p>
        )}
        {canAsk && (
          <div className="space-y-2 rounded-md border p-2" data-testid="removable-storage-form">
            <fieldset className="space-y-1">
              <legend className="font-medium">Mode</legend>
              {(['block', 'read_only', 'allow'] as Mode[]).map((m) => (
                <label key={m} className="flex min-h-6 items-center gap-2">
                  <input type="radio" name={`removable-storage-mode-${endpointId}`} value={m} checked={mode === m} onChange={() => setMode(m)} data-testid={`removable-storage-mode-${m}`} />
                  {MODE_LABEL[m]}{m === 'block' ? ': no reading or writing' : m === 'read_only' ? ': reading only, no writing' : ': no denial set by Rem0te'}
                </label>
              ))}
            </fieldset>
            <fieldset className="space-y-1">
              <legend className="font-medium">Classes</legend>
              {(d.classes ?? []).map((c) => (
                <label key={c.id} className="flex min-h-6 items-center gap-2">
                  <input type="checkbox" checked={classes.has(c.id)} data-testid={`removable-storage-class-${c.id}`}
                    onChange={(e) => setClasses((s) => { const n = new Set(s); if (e.target.checked) n.add(c.id); else n.delete(c.id); return n; })} />
                  {c.label}
                </label>
              ))}
            </fieldset>
            <div className="space-y-1">
              <Label htmlFor={`removable-storage-reason-${endpointId}`}>Reason (the approvers see it)</Label>
              <Input id={`removable-storage-reason-${endpointId}`} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} data-testid="removable-storage-reason" />
            </div>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" disabled={pending || reason.trim().length < 3 || order.length === 0} data-testid="removable-storage-request"
                onClick={() => ask(mode, order, `Set removable storage to ${MODE_LABEL[mode]}.`)}>
                {request.isPending && <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                Ask for {MODE_LABEL[mode]}…
              </Button>
              {d.restore && (
                <Button size="sm" variant="outline" disabled={pending || reason.trim().length < 3} onClick={askRestore} data-testid="removable-storage-restore">
                  {restore.isPending ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <Undo2 className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />}
                  Restore as before {formatDate(d.restore.at)}…
                </Button>
              )}
            </div>
          </div>
        )}
        {d.jobs.slice(0, 5).map((j) => {
          const w = storageWords(j);
          return (
            <div key={j.jobId} className="space-y-0.5 rounded-md border p-2" data-testid="removable-storage-job" data-status={j.status} data-outcome={j.outcome ?? ''}>
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge tone={w.tone} label={w.label} />
                <span>{MODE_LABEL[j.mode ?? ''] ?? j.mode} · {j.classes.join(', ')}</span>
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
