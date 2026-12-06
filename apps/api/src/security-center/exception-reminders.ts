/**
 * Security exception expiry reminders (0.133, sec.exception-reminders, §125;
 * docs/security-exceptions.md).
 *
 * Pure: it imports nothing and reads no clock (every time is epoch
 * milliseconds, passed in). SecurityExceptionRemindersService asks it which
 * reminder is due for an open exception and what the mail says; the unit test
 * (scripts/unit-security-alerts.mjs) runs exactly what the API runs.
 *
 * The thresholds are 14, 3 and 1 days before the exception expires (0122
 * CHECKs the same list). The rules, after the MDM push-certificate reminders
 * (setup-model.ts dueReminder, §92):
 *   - one reminder per threshold crossed, the smallest one only: an
 *     exception the sweep first sees two days before it expires gets the
 *     3-day reminder, not 14 and 3;
 *   - never the same threshold twice, and never a larger one after a smaller
 *     one was sent (the claims are rows, one per threshold, 0122's unique
 *     index);
 *   - a threshold the exception never lived past is skipped: an exception
 *     granted for two days gets the 1-day reminder only, not a 3-day
 *     reminder the moment it is granted;
 *   - an expired exception gets none: the score sweep ends it, and that end
 *     is audited (SECURITY_EXCEPTION_ENDED, cause `expired`).
 *
 * The mail carries ids, the control and the expiry, never the reason: the
 * reason is free text a person typed for the record, and it stays on the
 * exception (§117).
 */

export const REMINDER_DAYS = [14, 3, 1] as const;
export type ReminderDays = (typeof REMINDER_DAYS)[number];
export const DAY_MS = 86_400_000;

/** Whole days left, rounded up: 1 means "within the next 24 hours". */
export const daysLeft = (expiresAt: number, now: number) => Math.ceil((expiresAt - now) / DAY_MS);

/** The farthest ahead a reminder can be due: the sweep reads exceptions expiring within this. */
export const REMIND_WITHIN_MS = REMINDER_DAYS[0] * DAY_MS;

/**
 * The reminder due now, or null. `claimed` are the thresholds already
 * claimed for this exception.
 */
export function dueReminder(e: { expiresAt: number; createdAt: number; endedAt: number | null }, claimed: readonly number[], now: number): ReminderDays | null {
  if (e.endedAt !== null || !(e.expiresAt > now)) return null;
  const left = daysLeft(e.expiresAt, now);
  const lived = (e.expiresAt - e.createdAt) / DAY_MS;
  const due = [...REMINDER_DAYS].filter((t) => left <= t && lived > t).sort((a, b) => a - b)[0];
  if (due === undefined) return null;
  if (claimed.some((c) => c <= due)) return null;
  return due;
}

export interface ReminderMailInput {
  exceptionId: string;
  controlId: string;
  /** The control's catalog title (controls.ts), or the id when the catalog no longer has it. */
  controlTitle: string;
  scopeKind: string;
  endpointId: string | null;
  groupId: string | null;
  customerId: string;
  expiresAt: number;
  days: ReminderDays;
}

const SCOPE_WORDS: Readonly<Record<string, string>> = { endpoint: 'one computer', group: 'a device group', customer: 'the whole customer' };

/** The reminder's subject and text: ids, the control and the expiry only. */
export function reminderMail(i: ReminderMailInput): { subject: string; text: string } {
  const when = new Date(i.expiresAt).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  const inWords = i.days === 1 ? 'within a day' : `in ${i.days} days or less`;
  const target = i.scopeKind === 'endpoint' && i.endpointId ? `computer ${i.endpointId}` : i.scopeKind === 'group' && i.groupId ? `device group ${i.groupId}` : `customer ${i.customerId}`;
  return {
    subject: `Rem0te: a security exception expires ${inWords}`,
    text: [
      `A security exception expires ${inWords}, at ${when}.`,
      '',
      `Control: ${i.controlTitle} (${i.controlId})`,
      `Scope: ${SCOPE_WORDS[i.scopeKind] ?? i.scopeKind} — ${target}`,
      `Exception: ${i.exceptionId}`,
      '',
      'When it expires, the failing control counts against the security score again and shows as failing on the Security & Compliance Center.',
      'To keep accepting the risk, grant a new exception before then; to stop, fix the control. Review it under Security & Compliance → Exceptions.',
      '',
      'This reminder carries ids, the control and the expiry only. The reason recorded for the exception is not included.',
    ].join('\n'),
  };
}
