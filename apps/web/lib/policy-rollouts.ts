/**
 * Security policy rollouts, in words (0.170, sec.policy-rollout, §160;
 * docs/security-policies.md "Rolling out a change"). Pure: no import, no
 * fetch, no clock. The server decides everything (the prediction, whether a
 * second person must approve, the verification verdicts); this file only
 * types its answers and names them.
 *
 * Audit mode only. A rollout changes what devices are judged against; it
 * never changes anything on a device.
 */
export type Coverage = 'conflict' | 'not_compliant' | 'unknown' | 'excepted' | 'compliant' | 'no_requirement' | null;
export type RolloutState = 'pending_approval' | 'applied' | 'rejected' | 'cancelled' | 'rolled_back';
export type Verdict = 'awaiting_assessment' | 'as_predicted' | 'differs' | 'not_visible';

export interface DiffView {
  devices: number; more: boolean;
  counts: Record<string, number>;
  changes: { change: string; words: string; count: number }[];
  changed: { id: string; name: string; beforeWords: string; afterWords: string; change: string; words: string }[];
}
export interface PreviewView {
  policyId: string; mode: 'audit'; at: string;
  approval: { needed: boolean; why: string; words: string };
  scheduledNote: string | null;
  full: DiffView; pilot: DiffView | null;
}
export interface RolloutSummary {
  id: string; policyId: string; kind: 'revision' | 'assignment'; state: RolloutState; stateWords: string; expired: boolean;
  stage: 'pilot' | 'full' | null; needsApproval: boolean; pilotGroupId: string | null; rollbackOfId: string | null;
  change: { kind: string; scopeKind?: string; exclude?: boolean; toRevision?: number | null; rollbackOf?: string | null; settings?: number; startsAt?: string | null; endsAt?: string | null };
  baseRevision: number; revisionNumber: number | null;
  proposedAt: string; proposedBy: string | null; proposedByMe: boolean; expiresAt: string;
  decidedAt: string | null; decidedBy: string | null; appliedAt: string | null; widenedAt: string | null; rolledBackAt: string | null; rolledBackBy: string | null;
  predicted: Record<string, number> | null; devices: number;
}
export interface VerificationView {
  since: string; checkedAt: string;
  summary: Record<Verdict, number> & { verified: boolean };
  devices: { id: string; name: string; verdict: Verdict; verdictWords: string; beforeWords: string; predictedWords: string; observedWords: string }[];
  more: boolean;
}
export interface RolloutDetail extends RolloutSummary {
  policy: { id: string; name: string; canConfigure: boolean; currentRevision: number };
  widenedBy: string | null;
  canApprove: boolean; canDecline: boolean; canWiden: boolean; canRollback: boolean;
  prediction: { full: DiffView | null; pilot: DiffView | null; hidden: number };
  verification: VerificationView | null;
  enforcement: string;
}

/** Said wherever a rollout is proposed, approved or shown. */
export const ENFORCEMENT_NOTE = 'Enforcement is not available. Rolling out a policy changes only what devices are judged against; when enforcement is built it goes through the signed approval path.';

export const STATE_TONE: Readonly<Record<RolloutState, 'warning' | 'success' | 'neutral' | 'info'>> = {
  pending_approval: 'warning', applied: 'success', rejected: 'neutral', cancelled: 'neutral', rolled_back: 'info',
};
export const VERDICT_TONE: Readonly<Record<Verdict, 'success' | 'warning' | 'unknown' | 'neutral'>> = {
  as_predicted: 'success', differs: 'warning', awaiting_assessment: 'unknown', not_visible: 'neutral',
};

/** What a rollout changes, in one line. */
export function changeLine(r: Pick<RolloutSummary, 'kind' | 'change' | 'stage' | 'pilotGroupId' | 'revisionNumber' | 'baseRevision'>, scopeText: (k: string) => string): string {
  if (r.kind === 'revision') {
    if (r.change.rollbackOf) return `Roll back a revision: back to the settings of revision ${r.change.toRevision ?? r.baseRevision}`;
    if (r.change.toRevision) return `Go back to the settings of revision ${r.change.toRevision}`;
    return `A new revision${r.revisionNumber ? ` (revision ${r.revisionNumber})` : ''} with ${r.change.settings ?? 0} control${r.change.settings === 1 ? '' : 's'}`;
  }
  const what = `${r.change.exclude ? 'An exclusion' : 'An assignment'} to ${scopeText(r.change.scopeKind ?? '').toLowerCase()}`;
  return r.pilotGroupId ? `${what}, through a pilot group first${r.stage ? ` (now: ${r.stage === 'pilot' ? 'pilot' : 'everyone'})` : ''}` : what;
}

/** The verification's headline, never "verified" before every device in view was assessed again. */
export function verificationLine(v: Pick<VerificationView, 'summary'>): string {
  const s = v.summary;
  if (s.verified) return 'Verified: every device in your view was assessed again and is as predicted.';
  const parts = [
    s.differs ? `${s.differs} differ${s.differs === 1 ? 's' : ''} from the prediction` : '',
    s.awaiting_assessment ? `${s.awaiting_assessment} not assessed since the change` : '',
    s.as_predicted ? `${s.as_predicted} as predicted` : '',
  ].filter(Boolean);
  return parts.length ? `Not verified yet: ${parts.join(', ')}.` : 'Not verified: no device in your view.';
}
