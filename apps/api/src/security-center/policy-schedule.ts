/**
 * Scheduled start and expiry of security policy assignments (0.142,
 * sec.policy-schedule, §134; docs/security-policies.md).
 *
 * Pure: it imports nothing, reads no clock (`now` is passed in, every time is
 * epoch milliseconds) and touches no database. The unit test
 * (scripts/unit-security-policy-lifecycle.mjs) runs exactly what the API
 * runs, and §134 checks that this file stays import-free.
 *
 * An assignment may say when it starts (`startsAt`, null: when it was added)
 * and when it ends (`endsAt`, null: until someone removes it). Audit mode is
 * unchanged: a scheduled assignment decides which devices a policy *judges*
 * from when to when, and nothing is ever sent to a device.
 *
 * The rules:
 *   - **Decided on every read.** `inForce` says whether an assignment counts
 *     now, from its dates alone. The schedule sweep records the start and
 *     ends an expired assignment, but a reader never waits for it: an
 *     assignment whose end has passed counts for nothing even before the
 *     sweep has ended it, and one whose start has come counts even before the
 *     sweep has recorded it. So the sweep being off or behind never makes a
 *     policy judge a device it should not, or stop judging one it should.
 *   - **Bounded.** A start at most SCHEDULE_AHEAD_MAX_DAYS ahead, an end at
 *     least SCHEDULE_SPAN_MIN_MS and at most SCHEDULE_SPAN_MAX_DAYS after the
 *     start (0131's CHECKs say the same). A start in the past (beyond a
 *     five-minute grace) is refused, never moved; within the grace it is
 *     "now".
 *   - **History kept.** An expired assignment is ended (`endReason`
 *     'expired', at its `endsAt`, by nobody), never deleted, exactly as a
 *     removed one is.
 */

/** A start at most this many days ahead of when the assignment is made. */
export const SCHEDULE_AHEAD_MAX_DAYS = 365;
/** An end at least an hour after the start. */
export const SCHEDULE_SPAN_MIN_MS = 3_600_000;
/** An end at most a year after the start. */
export const SCHEDULE_SPAN_MAX_DAYS = 365;
/** A start this close to now (or this little in the past) is "now". */
export const SCHEDULE_PAST_GRACE_MS = 5 * 60_000;
const DAY_MS = 86_400_000;

/** How an assignment ended (0131's CHECK, in order). */
export const END_REASONS = ['removed', 'expired'] as const;
export type EndReason = (typeof END_REASONS)[number];

/** Where an assignment is in its life, as read now. */
export const ASSIGNMENT_PHASES = ['scheduled', 'active', 'expired', 'removed'] as const;
export type AssignmentPhase = (typeof ASSIGNMENT_PHASES)[number];

export interface ScheduledFacts {
  startsAt: number | null;
  endsAt: number | null;
  endedAt: number | null;
  endReason: string | null;
}

/**
 * The phase now. An ended assignment is what its reason says (an unknown
 * reason reads as removed: it counts for nothing either way). An open one
 * whose end has passed is expired even before the sweep has ended it.
 */
export function assignmentPhase(a: ScheduledFacts, now: number): AssignmentPhase {
  if (a.endedAt !== null) return a.endReason === 'expired' ? 'expired' : 'removed';
  if (a.endsAt !== null && !(now < a.endsAt)) return 'expired';
  if (a.startsAt !== null && !(a.startsAt <= now)) return 'scheduled';
  return 'active';
}

/** Whether the assignment counts now: open, its start come (or none), its end not yet come (or none). A date that is not a number never counts. */
export function inForce(a: ScheduledFacts, now: number): boolean {
  if (a.endedAt !== null) return false;
  if (a.startsAt !== null && !Number.isFinite(a.startsAt)) return false;
  if (a.endsAt !== null && !Number.isFinite(a.endsAt)) return false;
  return assignmentPhase(a, now) === 'active';
}

/** The assignments in force now, in their order. */
export function assignmentsInForce<T extends ScheduledFacts>(list: readonly T[], now: number): T[] {
  return list.filter((a) => inForce(a, now));
}

export type ScheduleProblem = 'start_in_past' | 'start_too_far' | 'end_in_past' | 'span_too_short' | 'span_too_long' | 'not_a_date';
export const SCHEDULE_PROBLEM_TEXT: Readonly<Record<ScheduleProblem, string>> = {
  start_in_past: 'The start has already passed. Leave it empty to start now.',
  start_too_far: `A start can be at most ${SCHEDULE_AHEAD_MAX_DAYS} days ahead.`,
  end_in_past: 'The end has already passed.',
  span_too_short: 'The end must be at least an hour after the start.',
  span_too_long: `The end can be at most ${SCHEDULE_SPAN_MAX_DAYS} days after the start.`,
  not_a_date: 'That is not a date and time.',
};

/**
 * Check a requested schedule. Returns the start and end to store (a start
 * within the grace of now is stored as null: it takes effect when added), or
 * the problem. Nothing is moved or clamped: a start in the past is refused.
 */
export function checkSchedule(req: { startsAt: number | null; endsAt: number | null }, now: number):
  { ok: true; startsAt: number | null; endsAt: number | null } | { ok: false; problem: ScheduleProblem } {
  for (const t of [req.startsAt, req.endsAt]) if (t !== null && !Number.isFinite(t)) return { ok: false, problem: 'not_a_date' };
  let startsAt = req.startsAt;
  if (startsAt !== null) {
    if (startsAt < now - SCHEDULE_PAST_GRACE_MS) return { ok: false, problem: 'start_in_past' };
    if (startsAt > now + SCHEDULE_AHEAD_MAX_DAYS * DAY_MS) return { ok: false, problem: 'start_too_far' };
    if (startsAt <= now + SCHEDULE_PAST_GRACE_MS) startsAt = null;
  }
  const from = startsAt ?? now;
  const endsAt = req.endsAt;
  if (endsAt !== null) {
    if (endsAt <= now) return { ok: false, problem: 'end_in_past' };
    if (endsAt < from + SCHEDULE_SPAN_MIN_MS) return { ok: false, problem: 'span_too_short' };
    // The database measures from the row's own createdAt, a moment after `now`; a minute's margin keeps them agreeing.
    if (endsAt > from + SCHEDULE_SPAN_MAX_DAYS * DAY_MS - 60_000) return { ok: false, problem: 'span_too_long' };
  }
  return { ok: true, startsAt, endsAt };
}

/**
 * What the schedule sweep does with one open assignment now: record its
 * start (a scheduled one whose start has come, not yet recorded), expire it
 * (its end has come), or nothing. A start is recorded before an expiry, so
 * an assignment that started and ended while the sweep was off still shows
 * both in its history.
 */
export function scheduleDue(a: ScheduledFacts & { startedAt: number | null }, now: number): 'start' | 'expire' | null {
  if (a.endedAt !== null) return null;
  if (a.startsAt !== null && a.startedAt === null && a.startsAt <= now) return 'start';
  if (a.endsAt !== null && a.endsAt <= now) return 'expire';
  return null;
}

/** Words for a phase, for the console and the effective view. */
export const PHASE_WORDS: Readonly<Record<AssignmentPhase, string>> = {
  scheduled: 'Scheduled: not in force yet',
  active: 'In force',
  expired: 'Expired',
  removed: 'Removed',
};
