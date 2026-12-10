/**
 * Signed policy expiry (0.188, R05, §178; docs/approved-actions.md,
 * docs/staged-patching.md).
 *
 * **This reverses part of §76 (0.63, "Policies shouldnt expire") at the
 * owner's request (decision of 2026-12-10)**, as §41, §62, §67, §75 and §76
 * themselves were. A new signed policy — a patch policy, a company-wide
 * policy's revisions, an automation schedule, a restart window — expires
 * after `DEFAULT_POLICY_DAYS` (90) unless a caller asks for fewer, inside the
 * existing 90-day cap (`MAX_POLICY_DAYS`, which the approval signer enforces
 * and this module does not widen). "Never expires" is an explicit exception:
 *
 *   - the request says `neverExpires: true`, never by default and never
 *     together with `expiresInDays` (`expiry_conflict`);
 *   - it asks "confirm it is you" under its own catalog key,
 *     `policy.neverexpire`, which defaults to `ask` (§62);
 *   - it is audited before the policy leaves for the signer
 *     (`POLICY_NEVER_EXPIRE_GRANTED`, logOrFail) and shown on the policy;
 *   - it carries a review due every `REVIEW_EVERY_DAYS` (90). Recording a
 *     review is audited (`POLICY_REVIEWED`) and moves the date on; replacing
 *     the policy is a new policy or revision, approved as before.
 *
 * Reminders go 14, 3 and 1 days before an expiry or a review is due
 * (`REMINDER_DAYS`), after the security exception reminders' rules (§125):
 * the smallest threshold crossed only, none the period never lived past, at
 * most once per threshold per due date.
 *
 * The signed documents are unchanged: a document still carries exactly one of
 * `expiresAt` or `expiry: "never"` (patch-policy.ts `expiryProblem`), so the
 * approval signer and the agent are unchanged. Everything here is the
 * portal's.
 *
 * Pure: no imports, no clock (every time is epoch milliseconds, passed in).
 * scripts/unit-policy-expiry.mjs runs exactly this.
 */

export const DAY_MS = 86_400_000;
/** What a new signed policy lives for when the request names nothing (the 90-day cap, the owner's default). */
export const DEFAULT_POLICY_DAYS = 90;
/** How often a never-expiring policy is reviewed. */
export const REVIEW_EVERY_DAYS = 90;
/** When an upgrade flags an existing never-expiring policy, its first review falls due this many days later (0160). */
export const UPGRADE_REVIEW_DAYS = 30;
/** Reminder thresholds, in days before the due moment (0160's CHECK names the same list). */
export const REMINDER_DAYS = [14, 3, 1] as const;
export type ReminderDays = (typeof REMINDER_DAYS)[number];
/** The farthest ahead a reminder can be due: the sweep reads policies due within this. */
export const REMIND_WITHIN_MS = REMINDER_DAYS[0] * DAY_MS;

/** The kinds of signed policy, in order (0160's CHECK). */
export const POLICY_KINDS = ['patch_policy', 'patch_series', 'automation_policy'] as const;
export type PolicyKind = (typeof POLICY_KINDS)[number];
/** Why a reminder goes (0160's CHECK). */
export const REMINDER_REASONS = ['expiry', 'review'] as const;
export type ReminderReason = (typeof REMINDER_REASONS)[number];

/** The step-up catalog key for choosing "never expires", and for recording a review of one (confirm-catalog.ts). */
export const NEVER_EXPIRE_KEY = 'policy.neverexpire' as const;

/** What a request said about expiry. */
export interface ExpiryRequest { expiresInDays?: number; neverExpires?: true }
export type ExpiryChoice =
  | { ok: true; never: false; days: number; defaulted: boolean }
  | { ok: true; never: true }
  | { ok: false; code: 'EXPIRY_CONFLICT' | 'BAD_EXPIRY'; message: string };

/**
 * The one reading of a request's expiry. Nothing said: the 90-day default.
 * `neverExpires: true` alone: the exception. Both: refused, never resolved.
 */
export function expiryChoice(r: ExpiryRequest, maxDays: number = DEFAULT_POLICY_DAYS, minDays = 1): ExpiryChoice {
  const days = r.expiresInDays, never = r.neverExpires;
  if (never !== undefined && never !== true) return { ok: false, code: 'BAD_EXPIRY', message: '"neverExpires" is true or absent.' };
  if (never === true && days !== undefined) return { ok: false, code: 'EXPIRY_CONFLICT', message: 'Choose an expiry or "never expires", not both.' };
  if (never === true) return { ok: true, never: true };
  if (days === undefined) return { ok: true, never: false, days: Math.min(DEFAULT_POLICY_DAYS, maxDays), defaulted: true };
  if (!Number.isInteger(days) || days < minDays || days > maxDays) return { ok: false, code: 'BAD_EXPIRY', message: `An expiry is ${minDays} to ${maxDays} days.` };
  return { ok: true, never: false, days, defaulted: false };
}

/** When a never-expiring policy's next review is due, from the moment it was granted or last reviewed. */
export const reviewDueFrom = (at: number) => at + REVIEW_EVERY_DAYS * DAY_MS;

/** Whole days left, rounded up: 1 means "within the next 24 hours". */
export const daysLeft = (dueAt: number, now: number) => Math.ceil((dueAt - now) / DAY_MS);

/**
 * The reminder due now for one period (an expiry or a review), or null.
 * `since` is when the period started (created, granted or last reviewed);
 * `claimed` the thresholds already claimed for this due date. The rules are
 * §125's: the smallest threshold crossed, none the period never lived past,
 * never one already claimed or a larger one after a smaller.
 */
export function dueReminder(p: { dueAt: number; since: number }, claimed: readonly number[], now: number): ReminderDays | null {
  if (!(p.dueAt > now)) return null;
  const left = daysLeft(p.dueAt, now);
  const lived = (p.dueAt - p.since) / DAY_MS;
  const due = [...REMINDER_DAYS].filter((t) => left <= t && lived > t).sort((a, b) => a - b)[0];
  if (due === undefined) return null;
  if (claimed.some((c) => c <= due)) return null;
  return due;
}

/** Review state, for the console and the API. Overdue is still in force: a review is a prompt, never an expiry. */
export type ReviewState = 'not_applicable' | 'needs_review' | 'review_due_soon' | 'reviewed';
export function reviewState(p: { never: boolean; reviewDueAt: number | null; reviewedAt: number | null; legacy: boolean }, now: number): ReviewState {
  if (!p.never || p.reviewDueAt === null) return 'not_applicable';
  if (p.reviewDueAt <= now || (p.legacy && p.reviewedAt === null)) return 'needs_review';
  if (p.reviewDueAt - now <= REMIND_WITHIN_MS) return 'review_due_soon';
  return 'reviewed';
}

const KIND_WORDS: Readonly<Record<PolicyKind, string>> = { patch_policy: 'patch policy', patch_series: 'company-wide patch policy', automation_policy: 'automation schedule or restart window' };
export const policyKindWords = (k: PolicyKind) => KIND_WORDS[k];

/** The reminder's subject and text: the kind, id, name, customer id and the date. Never a reason. */
export function reminderMail(i: { kind: PolicyKind; policyId: string; name: string; customerId: string; reason: ReminderReason; dueAt: number; days: ReminderDays }): { subject: string; text: string } {
  const when = new Date(i.dueAt).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  const inWords = i.days === 1 ? 'within a day' : `in ${i.days} days or less`;
  const noun = KIND_WORDS[i.kind];
  // eslint-disable-next-line no-control-regex -- control characters are exactly what this strips
  const name = i.name.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 120);
  return i.reason === 'expiry'
    ? {
      subject: `Rem0te: a signed ${noun} expires ${inWords}`,
      text: [
        `The signed ${noun} "${name}" expires ${inWords}, at ${when}.`,
        '',
        `Policy: ${i.policyId}`,
        `Customer: ${i.customerId}`,
        '',
        'When it expires the approval signer signs nothing more under it, and nothing it covers runs.',
        'To keep it, create a new policy or revision before then; it is approved as before (two approvers in signed mode, at admission in direct mode).',
      ].join('\n'),
    }
    : {
      subject: `Rem0te: a never-expiring ${noun} is due for review ${inWords}`,
      text: [
        `The ${noun} "${name}" never expires, as an exception, and its review is due ${inWords}, at ${when}.`,
        '',
        `Policy: ${i.policyId}`,
        `Customer: ${i.customerId}`,
        '',
        'A review is a prompt, not an expiry: the policy keeps standing. Record that it was reviewed, or replace it with one that expires, from Policies needing review.',
      ].join('\n'),
    };
}

/** The never-expire exception as the pages show it, from a policy's own row (0160's columns). Null for a policy that expires. */
export interface NeverExpireRow {
  expiresAt?: Date | null;
  neverExpireById: string | null; neverExpireAt: Date | null; neverExpireLegacy: boolean;
  reviewDueAt: Date | null; reviewedAt: Date | null; reviewedById: string | null;
}
export function neverExpireView(r: NeverExpireRow, now: number) {
  if (r.expiresAt || (!r.neverExpireAt && !r.neverExpireLegacy && !r.reviewDueAt)) return null;
  return {
    grantedById: r.neverExpireById, grantedAt: r.neverExpireAt, keptFromBeforeUpgrade: r.neverExpireLegacy,
    reviewDueAt: r.reviewDueAt, reviewedAt: r.reviewedAt, reviewedById: r.reviewedById,
    review: reviewState({ never: true, reviewDueAt: r.reviewDueAt?.getTime() ?? null, reviewedAt: r.reviewedAt?.getTime() ?? null, legacy: r.neverExpireLegacy }, now),
  };
}
