/**
 * Bounded retry of actions that are safe to repeat (0.116, roadmap 2.2, §110).
 *
 * Pure: no clock but the one passed in, no I/O. Loaded by the approval
 * signer (it is on build-approval-signer.mjs's ALLOWED list) and by the
 * portal, so both decide from the same text.
 *
 * The shape of it:
 *
 *   - A person asks for it on the request (never by default), only for a
 *     catalog action whose `repeat.safe` is true (§89), never a script run,
 *     and only from the portal.
 *   - The approvers see the allowance on the signer's own page, and their
 *     passkey signs it: the WebAuthn challenge covers retryApprovalDigest,
 *     not the plan digest alone.
 *   - The signer then signs at most RETRY_MAX retry plans per computer,
 *     each the SAME action, parameters, reason, requester, origin, policy
 *     and display, naming only computers of the original plan with the same
 *     identity, ending within RETRY_WITHIN_HOURS of the original window's
 *     close, and carrying the original approvals (retryPlanProblem).
 *   - The portal decides WHEN, and only after a passing failure
 *     (transientReason): never delivered before the window closed, the
 *     window closed before it arrived, a RustDesk session was open (or
 *     could not be read), or a software download failed. Anything else,
 *     and every uncertain outcome, is never retried.
 *
 * The signer cannot know a failure was passing: the portal says so. That is
 * the bound a compromised portal works within: an idempotent, approved
 * action, on approved computers, at most twice more each, within a day.
 * The agent is unchanged: a retry is an ordinary signed plan with a new job
 * id, and its journal still never runs one job twice.
 */
import { createHash } from 'node:crypto';
import { canonicalJson } from '../integration/crypto';
import { SCRIPT_RUN_ACTION } from './script-run';
import type { CatalogAction, Plan } from './catalog';

/** Retries per computer, at most. The request may ask for 1 or 2. */
export const RETRY_MAX = 2;
/** Every retry window ends within this many hours of the original window's close. */
export const RETRY_WITHIN_HOURS = 24;
/** A failure that happened on the computer waits this long before its retry (a session to close, a network to return). */
export const RETRY_DELAY_MS = 15 * 60_000;
/** A retry window shorter than this is not worth asking for: the horizon is spent. */
export const RETRY_MIN_WINDOW_MS = 30 * 60_000;
export const RETRY_APPROVAL_PREFIX = 'rem0te-retry-v1\n';

export interface RetryAllowance { max: number; withinHours: number }

/** Why this action can never be retried, or null. */
export function retryRefusal(a: Pick<CatalogAction, 'id' | 'repeat'>): string | null {
  if (a.id === SCRIPT_RUN_ACTION) return 'A script run is never retried: the catalog cannot know whether a script does the same thing twice.';
  if (!a.repeat?.safe) return 'This action is not safe to repeat, so it is never retried.';
  return null;
}

/** The allowance a request may carry: exactly { max: 1 | 2, withinHours: 24 }. */
export function parseAllowance(raw: unknown): RetryAllowance | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (Object.keys(r).sort().join(',') !== 'max,withinHours') return null;
  if (!Number.isInteger(r.max) || (r.max as number) < 1 || (r.max as number) > RETRY_MAX) return null;
  if (r.withinHours !== RETRY_WITHIN_HOURS) return null;
  return { max: r.max as number, withinHours: RETRY_WITHIN_HOURS };
}

/** What the approvers' passkeys sign for a plan that allows retries: the plan digest and the allowance. */
export function retryApprovalDigest(digest: string, a: RetryAllowance): string {
  return createHash('sha256').update(`${RETRY_APPROVAL_PREFIX}${digest}\n${a.max}\n${a.withinHours}`).digest('hex');
}

// ── What counts as passing ──────────────────────────────────────────────────

/** NOT_EXECUTED reasons the agent reports that pass by themselves. */
export const TRANSIENT_NOT_EXECUTED = ['expired', 'remote_session_open', 'session_state_unknown'] as const;
/** FAILED reasons that pass by themselves. */
export const TRANSIENT_FAILED = ['download_failed'] as const;
/** The portal's own: nobody reached the computer before the window closed. */
export const UNDELIVERED = 'window_closed';

/** The passing reason a target ended with, or null when it must never be retried. */
export function transientReason(t: { status: string; statusReason: string | null; outcome?: string | null }): string | null {
  if (t.status === 'CANCELED' && t.statusReason === UNDELIVERED) return UNDELIVERED;
  if (t.status === 'NOT_EXECUTED' && (TRANSIENT_NOT_EXECUTED as readonly string[]).includes(t.statusReason ?? '')) return t.statusReason;
  if (t.status === 'FAILED' && (TRANSIENT_FAILED as readonly string[]).includes(t.statusReason ?? '')) return t.statusReason;
  return null;
}

/** Whether the computer has to wait out RETRY_DELAY_MS (it answered), or only come back (it was never reached). */
const waitsOut = (reason: string) => reason !== UNDELIVERED;

export type RetryDecision =
  | { due: true; window: { notBefore: Date; notAfter: Date } }
  | { due: false; final: true; why: string }
  | { due: false; final: false; why: string };

/**
 * Whether one target is due its retry now.
 *   endedAt     when it ended (its result, or the window closing);
 *   lastSeenAt  the computer's last heartbeat; a retry waits for it to report;
 *   reporting   the computer's heartbeat is inside the staleness window;
 *   used        retries already made for this computer under this root.
 */
export function retryDue(x: {
  reason: string; allowance: RetryAllowance; used: number; rootNotAfter: Date; windowMs: number;
  endedAt: Date; lastSeenAt: Date | null; reporting: boolean; now: Date; delayMs?: number;
}): RetryDecision {
  if (x.used >= x.allowance.max) return { due: false, final: true, why: `retried ${x.used} time${x.used === 1 ? '' : 's'}, the most allowed` };
  const horizon = x.rootNotAfter.getTime() + x.allowance.withinHours * 3_600_000;
  if (horizon - x.now.getTime() < RETRY_MIN_WINDOW_MS) return { due: false, final: true, why: `more than ${x.allowance.withinHours} hours after the original window closed` };
  if (waitsOut(x.reason) && x.now.getTime() < x.endedAt.getTime() + (x.delayMs ?? RETRY_DELAY_MS)) return { due: false, final: false, why: 'waiting before retrying' };
  if (!x.reporting || !x.lastSeenAt) return { due: false, final: false, why: 'waiting for the device to report' };
  if (!waitsOut(x.reason) && x.lastSeenAt.getTime() <= x.endedAt.getTime()) return { due: false, final: false, why: 'waiting for the device to report after the window closed' };
  const notBefore = x.now;
  const notAfter = new Date(Math.min(x.now.getTime() + x.windowMs, horizon));
  return { due: true, window: { notBefore, notAfter } };
}

// ── What the signer checks of a retry plan ──────────────────────────────────

const same = (a: unknown, b: unknown) => canonicalJson(a ?? null) === canonicalJson(b ?? null);

/**
 * Why `retry` is not a retry of `parent` the signer may sign, or null.
 * `used` counts retries already signed per computer. Admission (the plan's
 * own rules, the pause, the business policy) is the caller's, first.
 */
export function retryPlanProblem(parent: Plan, a: RetryAllowance, retry: Plan, used: (endpointId: string) => number, now: Date): { code: string; message: string } | null {
  if (retry.jobId === parent.jobId) return { code: 'retry_mismatch', message: 'a retry has its own job id' };
  if (retry.script || parent.script) return { code: 'retry_not_allowed', message: 'a script run is never retried' };
  if (!same(retry.action, parent.action)) return { code: 'retry_mismatch', message: 'a retry is the same action' };
  if (!same(retry.params, parent.params)) return { code: 'retry_mismatch', message: 'a retry has the same parameters' };
  if (retry.reason !== parent.reason) return { code: 'retry_mismatch', message: 'a retry has the same reason' };
  if (!same(retry.requestedBy, parent.requestedBy) || !same(retry.origin, parent.origin)) return { code: 'retry_mismatch', message: 'a retry has the same requester and origin' };
  if (!same(retry.policy, parent.policy)) return { code: 'retry_mismatch', message: 'a retry has the same risk and approval policy' };
  if (!same(retry.display, parent.display)) return { code: 'retry_mismatch', message: 'a retry shows the approvers the same thing' };
  for (const t of retry.targets) {
    const p = parent.targets.find((x) => x.endpointId === t.endpointId);
    if (!p) return { code: 'retry_target_not_in_plan', message: `${t.hostname} was not named in the approved plan` };
    if (!same(t, p)) return { code: 'retry_target_changed', message: `${t.hostname}'s identity is not the one approved` };
    if (used(t.endpointId) >= a.max) return { code: 'retry_limit', message: `${t.hostname} was already retried ${a.max} time${a.max === 1 ? '' : 's'}` };
  }
  const nb = Date.parse(retry.window.notBefore), na = Date.parse(retry.window.notAfter);
  const pnb = Date.parse(parent.window.notBefore), pna = Date.parse(parent.window.notAfter);
  if (!(na > nb) || nb < pnb || nb > now.getTime() + 5 * 60_000) return { code: 'retry_window', message: 'a retry window opens now, after the original one opened' };
  if (na - nb > pna - pnb) return { code: 'retry_window', message: 'a retry window is no longer than the approved one' };
  if (na > pna + a.withinHours * 3_600_000) return { code: 'retry_window', message: `a retry window ends within ${a.withinHours} hours of the approved one` };
  return null;
}
