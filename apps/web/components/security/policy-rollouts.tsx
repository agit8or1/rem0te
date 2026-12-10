'use client';

/**
 * Security policy rollouts (0.170, sec.policy-rollout, §160;
 * docs/security-policies.md "Rolling out a change"). Audit mode only.
 *
 * A change to a policy (a new revision, going back to an earlier one, or a
 * new assignment, optionally through a pilot group first) is previewed
 * before anything is saved: which devices would become not compliant,
 * compliant or unknown. Proposing it stores that prediction. A change wider
 * than one device waits for a second person; afterwards it can be widened
 * from its pilot, verified against what devices report next, and rolled
 * back. The server decides everything; this only draws it and asks.
 */
import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { securityPolicyRolloutsApi, type SecurityPolicyChange } from '@/lib/api-client';
import { useAsks, confirmSentence } from '@/lib/confirm-policy';
import { StatusBadge } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { Refused, Table } from '@/components/reports/report-kit';
import { shortDate } from '@/lib/security-exceptions';
import {
  ENFORCEMENT_NOTE, STATE_TONE, VERDICT_TONE, changeLine, verificationLine,
  type DiffView, type PreviewView, type RolloutDetail, type RolloutSummary,
} from '@/lib/policy-rollouts';

const REASON_MIN = 3, REASON_MAX = 500;

function apiMessage(e: unknown, fallback: string) {
  const d = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  if (typeof d === 'string') return d;
  if (d && typeof d === 'object' && typeof (d as { message?: unknown }).message === 'string') return (d as { message: string }).message;
  return fallback;
}

export function EnforcementNote() {
  return <p className="rounded-md border border-dashed px-3 py-2 text-xs text-muted-foreground" data-testid="policy-enforcement-note">{ENFORCEMENT_NOTE}</p>;
}

/** The predicted effect of a change: counts in words, then the devices that would change. */
export function DiffTable({ d, title, testId }: { d: DiffView; title: string; testId: string }) {
  const any = d.changes.some((c) => c.count > 0);
  return (
    <div className="space-y-2" data-testid={testId}>
      <p className="text-sm font-medium">{title} <span className="text-xs font-normal text-muted-foreground">({d.devices} device{d.devices === 1 ? '' : 's'} in your view)</span></p>
      <ul className="flex flex-wrap gap-2 text-xs">
        {d.changes.map((c) => (
          <li key={c.change} data-change={c.change} data-count={c.count} className="rounded-md border px-2 py-1">{c.words}: <span className="font-semibold tabular-nums">{c.count}</span></li>
        ))}
        <li data-change="unchanged" data-count={d.counts.unchanged ?? 0} className="rounded-md border px-2 py-1">No change: <span className="font-semibold tabular-nums">{d.counts.unchanged ?? 0}</span></li>
      </ul>
      {any && (
        <Table head={['Device', 'Now', 'After the change', 'Change']} empty="No device would change."
          rows={d.changed.map((r) => [
            <span key="n" className="font-medium" data-testid={`${testId}-device`} data-change={r.change}>{r.name}</span>,
            r.beforeWords, r.afterWords,
            <StatusBadge key="c" tone={r.change === 'to_compliant' ? 'success' : r.change === 'to_unknown' || r.change === 'other' ? 'unknown' : 'warning'} label={r.words} />,
          ])} />
      )}
      {d.more && <p className="text-xs text-muted-foreground">More devices change than are listed here; the counts above are complete.</p>}
    </div>
  );
}

/**
 * Preview a change, then propose it with a reason. Nothing is saved by the
 * preview. `ready` is false while the change is incomplete.
 */
export function RolloutComposer({ policyId, change, ready, label, onProposed }: {
  policyId: string; change: SecurityPolicyChange; ready: boolean; label: string; onProposed: () => void;
}) {
  const asks = useAsks('security.policy');
  const { toast } = useToast();
  const [reason, setReason] = React.useState('');
  const [shown, setShown] = React.useState<{ key: string; view: PreviewView } | null>(null);
  const key = JSON.stringify(change);
  const preview = useMutation({
    mutationFn: () => securityPolicyRolloutsApi.preview(policyId, change).then((r) => r.data?.data as PreviewView),
    onSuccess: (view) => setShown({ key, view }),
  });
  const propose = useMutation({
    mutationFn: () => securityPolicyRolloutsApi.propose(policyId, change, reason.trim()).then((r) => r.data?.data as { state: string; needsApproval: boolean }),
    onSuccess: (r) => {
      toast({ title: r.state === 'applied' ? 'Rollout applied' : 'Rollout proposed', description: r.state === 'applied' ? 'It reaches at most one device, so it was applied at once. Recorded in the audit log.' : 'A second person approves it before it is applied. Recorded in the audit log.' });
      setShown(null); setReason(''); onProposed();
    },
  });
  const current = shown && shown.key === key ? shown.view : null;
  const reasonOk = reason.trim().length >= REASON_MIN && reason.trim().length <= REASON_MAX;
  return (
    <div className="w-full space-y-3 rounded-md border p-3" data-testid="policy-rollout-composer">
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" variant="outline" disabled={!ready || preview.isPending} onClick={() => preview.mutate()} data-testid="policy-rollout-preview">
          {preview.isPending ? 'Previewing…' : `Preview the effect of ${label}`}
        </Button>
        <span className="text-xs text-muted-foreground">A preview reads today&apos;s evidence and saves nothing.</span>
      </div>
      {preview.isError && <p className="text-sm text-destructive" role="alert">{apiMessage(preview.error, 'The preview was refused.')}</p>}
      {shown && !current && <p className="text-xs text-muted-foreground" role="status">The change was edited after the preview. Preview it again before proposing.</p>}
      {current && (
        <div className="space-y-3" data-testid="policy-rollout-preview-result" data-approval={current.approval.needed ? 'needed' : 'not_needed'}>
          {current.scheduledNote && <p className="text-xs text-muted-foreground">{current.scheduledNote}</p>}
          {current.pilot && <DiffTable d={current.pilot} title="During the pilot" testId="policy-rollout-pilot-diff" />}
          <DiffTable d={current.full} title={current.pilot ? 'Once widened to everyone' : 'After the change'} testId="policy-rollout-diff" />
          <p className="text-sm" data-testid="policy-rollout-approval">{current.approval.words}</p>
          <EnforcementNote />
          <div className="space-y-1">
            <Label htmlFor={`rollout-reason-${policyId}`} className="text-xs">Why (3–{REASON_MAX} characters; kept with the rollout, not in the audit log)</Label>
            <Textarea id={`rollout-reason-${policyId}`} maxLength={REASON_MAX} value={reason} onChange={(e) => setReason(e.target.value)} data-testid="policy-rollout-reason" />
          </div>
          {propose.isError && <p className="text-sm text-destructive" role="alert" data-testid="policy-rollout-error">{apiMessage(propose.error, 'The rollout was refused.')}</p>}
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" size="sm" disabled={!reasonOk || propose.isPending} onClick={() => propose.mutate()} data-testid="policy-rollout-propose">
              {propose.isPending ? 'Proposing…' : current.approval.needed ? 'Propose for approval' : 'Apply'}
            </Button>
            <span className="text-xs text-muted-foreground">{confirmSentence(asks)}</span>
          </div>
        </div>
      )}
    </div>
  );
}

function RolloutPanel({ id, scopeText, onChanged }: { id: string; scopeText: (k: string) => string; onChanged: () => void }) {
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const asks = useAsks('security.policy');
  const q = useQuery({ queryKey: ['security-policy-rollout', id], queryFn: () => securityPolicyRolloutsApi.get(id).then((r) => r.data?.data as RolloutDetail), retry: false });
  const done = (title: string) => { toast({ title, description: 'Recorded in the audit log. Nothing changed on any device.' }); qc.invalidateQueries({ queryKey: ['security-policy-rollout', id] }); onChanged(); };
  const act = useMutation({
    mutationFn: (what: 'approve' | 'decline' | 'widen' | 'rollback') => (what === 'widen' ? securityPolicyRolloutsApi.widen(id) : securityPolicyRolloutsApi[what](id)).then(() => what),
    onSuccess: (what) => done({ approve: 'Approved and applied', decline: 'Declined', widen: 'Widened to everyone', rollback: 'Rolled back' }[what]),
    onError: (e) => toast({ title: 'Refused', description: apiMessage(e, 'Try again.'), variant: 'destructive' }),
  });
  if (q.error) return <Refused error={q.error} />;
  const r = q.data;
  if (!r) return <p className="text-sm text-muted-foreground">Loading…</p>;
  const ask = async (what: 'approve' | 'decline' | 'widen' | 'rollback') => {
    const text = {
      approve: { title: 'Approve this rollout?', description: `It is applied now: ${changeLine(r, scopeText)}. Devices are judged against it from now on. ${ENFORCEMENT_NOTE}`, confirmLabel: 'Approve and apply' },
      decline: { title: r.proposedByMe ? 'Withdraw this rollout?' : 'Decline this rollout?', description: 'Nothing is applied. The proposal stays in the history.', confirmLabel: r.proposedByMe ? 'Withdraw' : 'Decline' },
      widen: { title: 'Widen from the pilot to everyone?', description: 'The pilot assignment ends and the full assignment starts now. Nothing changes on any device.', confirmLabel: 'Widen' },
      rollback: { title: 'Roll back this rollout?', description: r.kind === 'assignment' ? 'Its assignments end now and the devices are judged again without them.' : 'A revision is rolled back by a new revision with the earlier settings, which you propose and preview like any other.', confirmLabel: 'Roll back' },
    }[what];
    if (await confirmAsk({ ...text, destructive: what === 'decline' || what === 'rollback' })) act.mutate(what);
  };
  return (
    <div className="space-y-3 rounded-md border p-3" data-testid="policy-rollout-panel" data-id={r.id} data-state={r.state}>
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge tone={r.expired ? 'unknown' : STATE_TONE[r.state]} label={r.stateWords} />
        <span className="text-sm font-medium">{changeLine(r, scopeText)}</span>
      </div>
      <p className="text-xs text-muted-foreground">
        Proposed {shortDate(r.proposedAt)}{r.proposedBy ? ` by ${r.proposedBy}` : ''}, against revision {r.baseRevision}.
        {r.state === 'pending_approval' && ` Waits for a second person until ${shortDate(r.expiresAt)}.`}
        {r.decidedAt && ` ${r.state === 'cancelled' ? 'Withdrawn' : r.state === 'rejected' ? 'Declined' : 'Approved'} ${shortDate(r.decidedAt)}${r.decidedBy ? ` by ${r.decidedBy}` : ''}.`}
        {r.appliedAt && !r.decidedAt && ` Applied ${shortDate(r.appliedAt)} without a second person (it reached at most one device).`}
        {r.widenedAt && ` Widened ${shortDate(r.widenedAt)}${r.widenedBy ? ` by ${r.widenedBy}` : ''}.`}
        {r.rolledBackAt && ` Rolled back ${shortDate(r.rolledBackAt)}${r.rolledBackBy ? ` by ${r.rolledBackBy}` : ''}.`}
      </p>
      <EnforcementNote />
      {r.prediction.pilot && <DiffTable d={r.prediction.pilot} title="Predicted during the pilot" testId="policy-rollout-stored-pilot" />}
      {r.prediction.full && <DiffTable d={r.prediction.full} title="Predicted when proposed" testId="policy-rollout-stored" />}
      {r.prediction.hidden > 0 && <p className="text-xs text-muted-foreground">{r.prediction.hidden} device{r.prediction.hidden === 1 ? ' is' : 's are'} not in your view and not listed.</p>}
      {r.verification && (
        <div className="space-y-2" data-testid="policy-rollout-verification" data-verified={r.verification.summary.verified ? 'true' : 'false'}>
          <p className="text-sm font-medium">Predicted against observed</p>
          <p className="text-sm">{verificationLine(r.verification)} <span className="text-xs text-muted-foreground">Since {shortDate(r.verification.since)}; read {shortDate(r.verification.checkedAt)}. A device counts as assessed again only when one of the policy&apos;s checks reported after the change.</span></p>
          <Table head={['Device', 'Before', 'Predicted', 'Observed now', 'Verdict']} empty="No device was predicted to change."
            rows={r.verification.devices.map((d) => [
              <span key="n" className="font-medium" data-verdict={d.verdict}>{d.name}</span>, d.beforeWords, d.predictedWords, d.observedWords,
              <StatusBadge key="v" tone={VERDICT_TONE[d.verdict]} label={d.verdictWords} />,
            ])} />
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {r.canApprove && <Button size="sm" disabled={act.isPending} onClick={() => ask('approve')} data-testid="policy-rollout-approve">Approve and apply</Button>}
        {r.state === 'pending_approval' && r.proposedByMe && <span className="text-xs text-muted-foreground">You proposed it: someone else approves it.</span>}
        {r.canDecline && <Button size="sm" variant="outline" disabled={act.isPending} onClick={() => ask('decline')} data-testid="policy-rollout-decline">{r.proposedByMe ? 'Withdraw' : 'Decline'}</Button>}
        {r.canWiden && <Button size="sm" variant="outline" disabled={act.isPending} onClick={() => ask('widen')} data-testid="policy-rollout-widen">Widen to everyone</Button>}
        {r.canRollback && r.kind === 'assignment' && <Button size="sm" variant="outline" disabled={act.isPending} onClick={() => ask('rollback')} data-testid="policy-rollout-rollback">Roll back</Button>}
        {(r.canApprove || r.canWiden) && <span className="text-xs text-muted-foreground">{confirmSentence(asks)}</span>}
      </div>
      {r.canRollback && r.kind === 'revision' && (
        <div className="space-y-1">
          <p className="text-xs text-muted-foreground">Rolling back a revision is a new revision with the earlier settings: preview it, give a reason and propose it like any other.</p>
          <RolloutComposer policyId={r.policyId} change={{ kind: 'revision', rollbackOf: r.id }} ready label="rolling this back" onProposed={() => done('Roll back proposed')} />
        </div>
      )}
    </div>
  );
}

/** A policy's rollouts, newest first, each opening its panel. */
export function RolloutsList({ policyId, scopeText, onChanged }: { policyId: string; scopeText: (k: string) => string; onChanged: () => void }) {
  const qc = useQueryClient();
  const [openId, setOpenId] = React.useState<string | null>(null);
  const q = useQuery({ queryKey: ['security-policy-rollouts', policyId], queryFn: () => securityPolicyRolloutsApi.list(policyId).then((r) => r.data?.data as { rollouts: RolloutSummary[] }), retry: false });
  const changed = () => { qc.invalidateQueries({ queryKey: ['security-policy-rollouts', policyId] }); onChanged(); };
  if (q.error) return <Refused error={q.error} />;
  const rows = q.data?.rollouts ?? [];
  return (
    <div className="space-y-2" data-testid="policy-rollouts">
      {rows.length === 0 ? <p className="text-sm text-muted-foreground">No rollouts yet. Preview a revision or an assignment below, then propose it.</p> : (
        <ul className="space-y-1">
          {rows.map((r) => (
            <li key={r.id} className="space-y-2">
              <button type="button" className="flex w-full flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-left text-sm hover:bg-muted" aria-expanded={openId === r.id}
                onClick={() => setOpenId(openId === r.id ? null : r.id)} data-testid="policy-rollout-row" data-state={r.state} data-id={r.id}>
                <StatusBadge tone={r.expired ? 'unknown' : STATE_TONE[r.state]} label={r.stateWords} />
                <span>{changeLine(r, scopeText)}</span>
                <span className="text-xs text-muted-foreground">{shortDate(r.proposedAt)}{r.proposedBy ? `, ${r.proposedBy}` : ''}</span>
              </button>
              {openId === r.id && <RolloutPanel id={r.id} scopeText={scopeText} onChanged={changed} />}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
