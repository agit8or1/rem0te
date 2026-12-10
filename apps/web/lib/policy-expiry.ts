/**
 * Signed policy expiry in the console (0.188, R05, §178).
 *
 * The API decides (apps/api/src/policy-expiry/policy-expiry.ts); this is what
 * the forms send and the pages say. A new signed policy expires after 90 days
 * unless the form asks for fewer; "never expires" is an exception the person
 * ticks on purpose (never ticked by default), which asks them to confirm it
 * is them (policy.neverexpire) and is reviewed every 90 days.
 *
 * Pure: no import, no clock, no fetch.
 */

export const DEFAULT_POLICY_DAYS = 90;
export const REVIEW_EVERY_DAYS = 90;

export interface ExpiryDraft { never: boolean; days: number }
/** What every form starts from: 90 days, never not ticked. */
export const defaultExpiryDraft = (): ExpiryDraft => ({ never: false, days: DEFAULT_POLICY_DAYS });

/** The fields a request carries: exactly one of the two, never both. */
export function expiryBody(d: ExpiryDraft): { neverExpires: true } | { expiresInDays: number } {
  return d.never ? { neverExpires: true } : { expiresInDays: d.days };
}

/** Whether the draft can be sent: a whole number of days inside the range, or never. */
export function expiryReady(d: ExpiryDraft, minDays = 1, maxDays = DEFAULT_POLICY_DAYS): boolean {
  return d.never || (Number.isInteger(d.days) && d.days >= minDays && d.days <= maxDays);
}

export type ReviewState = 'not_applicable' | 'needs_review' | 'review_due_soon' | 'reviewed';
export const REVIEW_STATE_WORDS: Record<ReviewState, string> = {
  not_applicable: 'Expires',
  needs_review: 'Needs review',
  review_due_soon: 'Review due soon',
  reviewed: 'Review up to date',
};
export const REVIEW_KIND_WORDS: Record<string, string> = {
  patch_policy: 'Patch policy',
  patch_series: 'Company-wide patch policy',
  automation_policy: 'Automation schedule or restart window',
};
