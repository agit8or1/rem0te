/**
 * Security policy rollouts in audit mode (0.170, sec.policy-rollout, §160;
 * docs/security-policies.md "Rolling out a change").
 *
 * A rollout is a recorded change to one security policy: a new revision, or
 * a new assignment, optionally to a pilot device group first. Before it is
 * saved its effect on compliance is previewed (which devices would change
 * from compliant to not compliant, or the reverse, and which would become
 * unknown); a change wider than one device waits for a second person's
 * approval; after it is applied, each device's observed compliance is set
 * against the prediction once the device has been assessed again; and an
 * assignment rollout is rolled back by ending what it added, a revision
 * rollout by a new revision with the previous document.
 *
 * **Audit only.** A rollout changes what devices are *judged against*,
 * exactly as the policy's own revise and assign do. Nothing is sent to a
 * device, and approval and rollout are audit trails, never enforcement:
 * enforcement is `sec.enforcement` (owner decision D3) and, when it is
 * built, goes through the signed approval path, not through this.
 *
 * Pure: it imports only ./policies (itself pure) and reads no clock (`now`
 * is passed in, every time is epoch milliseconds). The unit test
 * (scripts/unit-security-policy-rollout.mjs) runs exactly what the API runs,
 * and §160 checks the imports.
 */
import { DEVICE_COMPLIANCE, cleanReason, type AssignmentScope, type DeviceCompliance } from './policies';

// ── Closed lists (0151 CHECKs the same, in order) ───────────────────────────

/** What a rollout changes: the policy's document, or where it applies. */
export const ROLLOUT_KINDS = ['revision', 'assignment'] as const;
export type RolloutKind = (typeof ROLLOUT_KINDS)[number];
/**
 *   pending_approval  waiting for a second person (a change wider than one device);
 *   applied           written: the revision or assignment exists;
 *   rejected          another person declined it; nothing was written;
 *   cancelled         its proposer withdrew it; nothing was written;
 *   rolled_back       applied, then undone (assignments ended, or a later
 *                     rollout put the previous revision back).
 */
export const ROLLOUT_STATES = ['pending_approval', 'applied', 'rejected', 'cancelled', 'rolled_back'] as const;
export type RolloutState = (typeof ROLLOUT_STATES)[number];
/** A staged assignment is at its pilot group first, then at its full target. Null for a revision or an unstaged assignment. */
export const ROLLOUT_STAGES = ['pilot', 'full'] as const;
export type RolloutStage = (typeof ROLLOUT_STAGES)[number];

/** A proposal waits this long for its approval, then can only be declined. */
export const ROLLOUT_PENDING_DAYS = 7;
export const ROLLOUT_PENDING_MS = ROLLOUT_PENDING_DAYS * 86_400_000;
/** The most devices one preview or rollout judges. Above it the change is refused, never cut: name a narrower scope. */
export const ROLLOUT_MAX_DEVICES = 5000;
/** Changed devices listed in one answer, worst first; every one is counted. */
export const DIFF_LIST_MAX = 200;

// ── The diff ────────────────────────────────────────────────────────────────

/** A device's overall compliance across every policy that covers it, or null when none does. */
export type Coverage = DeviceCompliance | null;

/**
 * How one device's compliance moves under a change, named by where it ends
 * up, worst first:
 *   to_not_compliant   it would be not compliant (from anything else);
 *   to_conflict        two assignments at the same level would disagree;
 *   to_unknown         it would be unknown (no current evidence);
 *   to_compliant       it would be compliant (from anything else);
 *   no_longer_covered  no policy would cover it any more;
 *   other              excepted, or nothing required of it;
 *   unchanged          the same state as now.
 */
export const DIFF_CHANGES = ['to_not_compliant', 'to_conflict', 'to_unknown', 'to_compliant', 'no_longer_covered', 'other', 'unchanged'] as const;
export type DiffChange = (typeof DIFF_CHANGES)[number];

export const CHANGE_WORDS: Readonly<Record<DiffChange, string>> = {
  to_not_compliant: 'Would become not compliant',
  to_conflict: 'Would be in conflict',
  to_unknown: 'Would become unknown',
  to_compliant: 'Would become compliant',
  no_longer_covered: 'Would no longer be covered',
  other: 'Would change otherwise (excepted, or nothing required)',
  unchanged: 'No change',
};
export const COVERAGE_WORDS: Readonly<Record<DeviceCompliance | 'none', string>> = {
  conflict: 'Conflict', not_compliant: 'Not compliant', unknown: 'Unknown', excepted: 'Excepted', compliant: 'Compliant', no_requirement: 'Nothing required', none: 'Not covered',
};
export const coverageWords = (c: Coverage): string => COVERAGE_WORDS[c ?? 'none'];

export function changeOf(before: Coverage, after: Coverage): DiffChange {
  if (before === after) return 'unchanged';
  if (after === null) return 'no_longer_covered';
  if (after === 'not_compliant') return 'to_not_compliant';
  if (after === 'conflict') return 'to_conflict';
  if (after === 'unknown') return 'to_unknown';
  if (after === 'compliant') return 'to_compliant';
  return 'other';
}

export interface DiffRow { id: string; before: Coverage; after: Coverage }
export interface Diff {
  devices: number;
  counts: Record<DiffChange, number>;
  /** The devices that would change, worst first, then by id; at most DIFF_LIST_MAX (every one is counted). */
  changed: (DiffRow & { change: DiffChange })[];
  /** True when more changed than are listed. */
  more: boolean;
}

export function diffOf(rows: readonly DiffRow[]): Diff {
  const counts = Object.fromEntries(DIFF_CHANGES.map((c) => [c, 0])) as Record<DiffChange, number>;
  const changed: (DiffRow & { change: DiffChange })[] = [];
  for (const r of rows) {
    const change = changeOf(r.before, r.after);
    counts[change]++;
    if (change !== 'unchanged') changed.push({ ...r, change });
  }
  changed.sort((a, b) => DIFF_CHANGES.indexOf(a.change) - DIFF_CHANGES.indexOf(b.change) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { devices: rows.length, counts, changed: changed.slice(0, DIFF_LIST_MAX), more: changed.length > DIFF_LIST_MAX };
}

// ── Stored prediction ───────────────────────────────────────────────────────

/** A coverage as one small number for storage: its index in DEVICE_COMPLIANCE, or -1 for not covered. */
const code = (c: Coverage): number => (c === null ? -1 : DEVICE_COMPLIANCE.indexOf(c));
const uncode = (n: unknown): Coverage | undefined => (n === -1 ? null : typeof n === 'number' && Number.isInteger(n) && n >= 0 && n < DEVICE_COMPLIANCE.length ? DEVICE_COMPLIANCE[n] : undefined);

/** One stage's prediction as stored: when, and every judged device as [id, before, after]. */
export interface StoredPrediction { v: 1; at: number; rows: [string, number, number][] }
export function encodePrediction(rows: readonly DiffRow[], at: number): StoredPrediction {
  return { v: 1, at, rows: rows.map((r) => [r.id, code(r.before), code(r.after)]) };
}
/** A stored prediction back, or null when it is not one (a row that does not decode is dropped whole: nothing is repaired). */
export function decodePrediction(raw: unknown): { at: number; rows: DiffRow[] } | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const p = raw as Record<string, unknown>;
  if (p.v !== 1 || typeof p.at !== 'number' || !Array.isArray(p.rows)) return null;
  const rows: DiffRow[] = [];
  for (const r of p.rows) {
    if (!Array.isArray(r) || r.length !== 3 || typeof r[0] !== 'string') return null;
    const before = uncode(r[1]), after = uncode(r[2]);
    if (before === undefined || after === undefined) return null;
    rows.push({ id: r[0], before, after });
  }
  return { at: p.at, rows };
}

// ── Who must approve ────────────────────────────────────────────────────────

export type ApprovalWhy = 'one_device' | 'assignment_wider' | 'pilot' | 'revision_wider';
export const APPROVAL_WORDS: Readonly<Record<ApprovalWhy, string>> = {
  one_device: 'It reaches at most one device: applied when proposed, without a second person.',
  assignment_wider: 'It is assigned wider than one device: a second person approves it before it is applied.',
  pilot: 'It is staged through a pilot group: a second person approves it before the pilot starts.',
  revision_wider: 'The policy is assigned wider than one device: a second person approves the revision before it is applied.',
};

/**
 * Whether a second person must approve. An assignment needs one unless it is
 * to one device (an endpoint scope, included or excluded) and not staged. A
 * revision needs one unless every open assignment of the policy is to one
 * device and there is at most one: a revision changes what every device the
 * policy reaches is judged against. Decided from the scopes, never from a
 * device count, because a group, site or customer can grow after approval.
 */
export function approvalNeeded(x: { kind: RolloutKind; scopeKind?: AssignmentScope | string | null; pilot?: boolean; openAssignments?: readonly { scopeKind: string }[] }): { needed: boolean; why: ApprovalWhy } {
  if (x.kind === 'assignment') {
    if (x.pilot) return { needed: true, why: 'pilot' };
    return x.scopeKind === 'endpoint' ? { needed: false, why: 'one_device' } : { needed: true, why: 'assignment_wider' };
  }
  const open = x.openAssignments ?? [];
  return open.length <= 1 && open.every((a) => a.scopeKind === 'endpoint') ? { needed: false, why: 'one_device' } : { needed: true, why: 'revision_wider' };
}

/** Why a pending proposal can no longer be approved, or null when it can. */
export type ApproveProblem = 'not_pending' | 'expired' | 'same_person' | 'stale_revision';
export const APPROVE_PROBLEM_TEXT: Readonly<Record<ApproveProblem, string>> = {
  not_pending: 'This rollout is not waiting for approval.',
  expired: `This proposal waited more than ${ROLLOUT_PENDING_DAYS} days. Decline it and propose the change again, with a fresh preview.`,
  same_person: 'A second person approves a rollout: you proposed this one.',
  stale_revision: 'The policy has a newer revision than the one this preview was made against. Decline it and propose the change again.',
};
export function approveProblem(r: { state: string; expiresAt: number; proposedById: string; baseRevision: number }, x: { actorId: string; currentRevision: number; now: number }): ApproveProblem | null {
  if (r.state !== 'pending_approval') return 'not_pending';
  if (x.now > r.expiresAt) return 'expired';
  if (r.proposedById === x.actorId) return 'same_person';
  if (r.baseRevision !== x.currentRevision) return 'stale_revision';
  return null;
}

// ── Verification ────────────────────────────────────────────────────────────

/**
 * Predicted against observed, per device, after the change was applied:
 *   awaiting_assessment  the device has not been assessed since (its
 *                        newest finding for the policy's controls is older
 *                        than the change), so nothing is claimed yet;
 *   as_predicted         assessed since, and its compliance is what the
 *                        preview said it would be;
 *   differs              assessed since, and it is not (evidence changed,
 *                        an exception, or something else moved);
 *   not_visible          no longer in this reader's view (moved, retired,
 *                        or out of their reach).
 * Unknown is never "as predicted" unless unknown was predicted.
 */
export const VERIFY_VERDICTS = ['awaiting_assessment', 'as_predicted', 'differs', 'not_visible'] as const;
export type VerifyVerdict = (typeof VERIFY_VERDICTS)[number];
export const VERDICT_WORDS: Readonly<Record<VerifyVerdict, string>> = {
  awaiting_assessment: 'Not assessed since the change',
  as_predicted: 'As predicted',
  differs: 'Differs from the prediction',
  not_visible: 'Not in your view',
};

export function verdictOf(predicted: Coverage, observed: Coverage | 'not_visible', assessedSince: boolean): VerifyVerdict {
  if (observed === 'not_visible') return 'not_visible';
  if (!assessedSince) return 'awaiting_assessment';
  return observed === predicted ? 'as_predicted' : 'differs';
}

export interface VerifyRow { id: string; before: Coverage; predicted: Coverage; observed: Coverage | 'not_visible'; verdict: VerifyVerdict }
export function verifySummary(rows: readonly VerifyRow[]): Record<VerifyVerdict, number> & { verified: boolean } {
  const out = Object.fromEntries(VERIFY_VERDICTS.map((v) => [v, 0])) as Record<VerifyVerdict, number>;
  for (const r of rows) out[r.verdict]++;
  // Verified only when every device in view was assessed again and every one is as predicted.
  const inView = rows.length - out.not_visible;
  return { ...out, verified: inView > 0 && out.as_predicted === inView };
}

// ── The proposal's reason ───────────────────────────────────────────────────

/** The proposal's reason, 3–500 characters (policies.ts cleanReason), or null. Never put in an audit row. */
export const rolloutReason = (v: unknown): string | null => cleanReason(v);

/** The words of each state, for the console. */
export const STATE_WORDS: Readonly<Record<RolloutState, string>> = {
  pending_approval: 'Waiting for approval', applied: 'Applied', rejected: 'Declined', cancelled: 'Withdrawn', rolled_back: 'Rolled back',
};
