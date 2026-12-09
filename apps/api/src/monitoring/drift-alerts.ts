/**
 * Security policy drift alerts (0.133, sec.policy-drift-alerts, §125;
 * docs/security-policies.md, docs/monitoring.md).
 *
 * Pure: it imports nothing, reads no clock (`now` is passed in, every time is
 * epoch milliseconds) and touches no database. The monitoring sweep hands it
 * the newest SecurityPolicyDrift row of one computer and one policy (0.128,
 * §121: written only by the score sweep, one row per change) and when the
 * score sweep last visited that computer, and it decides: raise, clear, hold
 * or wait. The unit test (scripts/unit-security-alerts.mjs) runs exactly what
 * the API runs, and §125 checks that this file stays import-free.
 *
 * The monitor kind is SECURITY_POLICY_DRIFT. It is opt-in: no code or
 * migration creates one and it is never in RECOMMENDED, so nothing fires
 * until someone with monitoring:configure adds the monitor. One alert per
 * computer and policy (driftKeyOf).
 *
 * What each drift state means for an alert:
 *
 *   not_compliant   breach, once the computer has been in it for `hours`
 *                   (default 24): a current, unexcepted failure of something
 *                   the policy requires.
 *   conflict        breach likewise when `conflicts` is on (the default),
 *                   else hold: two assignments disagree, so the device cannot
 *                   be judged until someone fixes them.
 *   unknown         hold. Unknown is never compliant, so an open alert is not
 *                   cleared; and it is never a drift Rem0te can be sure of, so
 *                   no alert is raised. An open alert's title says the state
 *                   is now unknown, so it never claims more than is known.
 *   compliant       clear: the device is compliant again.
 *   excepted        clear: the failure is covered by an exception someone
 *                   granted (accepted risk, which is not a pass; the note
 *                   says so).
 *   no_requirement  clear: the policy no longer requires anything here.
 *   not_covered     clear: the policy no longer reaches this computer.
 *
 * And before any of that, freshness: a drift row records a change when the
 * score sweep saw it, so the newest row is only current while the sweep
 * keeps visiting the computer. When its last visit (the newest daily score
 * row's computedAt) is missing or older than DRIFT_VISIT_FRESH_MS, the
 * verdict is hold — stale history is never read as compliant, and never as
 * a fresh drift.
 */

/** The drift states, 0119's CHECK and policies.ts DRIFT_STATES, in order (the unit test compares them). */
export const DRIFT_ALERT_STATES = ['conflict', 'not_compliant', 'unknown', 'excepted', 'compliant', 'no_requirement', 'not_covered'] as const;
export type DriftAlertState = (typeof DRIFT_ALERT_STATES)[number];

/** States that clear an open alert, each with what the alert's resolve note says. */
export const DRIFT_CLEAR_NOTE: Readonly<Record<'compliant' | 'excepted' | 'no_requirement' | 'not_covered', string>> = {
  compliant: 'Cleared: the computer is compliant with the security policy again.',
  excepted: 'Cleared: the failure is now covered by a security exception (accepted risk, not a pass).',
  no_requirement: 'Cleared: the security policy no longer requires anything on this computer.',
  not_covered: 'Cleared: the security policy no longer applies to this computer.',
};

/**
 * How long a score-sweep visit keeps the drift history current. The sweep
 * revisits every computer every six hours (scores.ts SCORE_REFRESH_HOURS);
 * a day and a half without a visit means the sweep is off or behind, and
 * nothing is decided from what it last saw.
 */
export const DRIFT_VISIT_FRESH_MS = 36 * 3_600_000;
/** The grace period's bounds, in hours (engine.ts PARAMS uses them). */
export const DRIFT_HOURS = { min: 0, max: 168, def: 24 } as const;
/** A policy id as it reaches a dedup key. */
export const POLICY_ID = /^[A-Za-z0-9_-]{8,64}$/;

/** One alert per computer and policy. Rule keys have no ':' (RULE_KEY), so `<rule>:<computer>:` is the prefix, as for drives and backup assets. */
export const driftKeyOf = (ruleKey: string, endpointId: string, policyId: string) => `${ruleKey}:${endpointId}:${policyId}`;

export interface DriftAlertInput {
  /** The computer's name, for the title. */
  name: string;
  policyId: string;
  /** The newest drift row's toState, as stored. */
  state: string;
  /** When that row was written: when the computer entered the state. */
  since: number;
  revision: number;
  /** When the score sweep last visited the computer (newest daily score row's computedAt), or null. */
  visitedAt: number | null;
  now: number;
  /** The monitor's grace period in hours. */
  hours: number;
  /** Whether a conflict raises. */
  conflicts: boolean;
}

export type DriftAlertVerdict =
  | { verdict: 'breach'; title: string; detail: Record<string, unknown> }
  | { verdict: 'ok'; note: string }
  /** Leave things as they are. `openTitle` and `openDetail` rewrite an alert that is already open, so it says what is known now. */
  | { verdict: 'hold'; reason: 'stale' | 'unknown' | 'conflict_off'; openTitle: string; openDetail: Record<string, unknown> }
  | { verdict: 'pending'; dueAt: number };

const isState = (v: string): v is DriftAlertState => (DRIFT_ALERT_STATES as readonly string[]).includes(v);
const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);

/** What the alert says about the policy: its id only. Its name and settings are behind security:view (the Center), and an alert reader may not hold it. */
export const POLICY_NAMED_BY = 'The policy is named by its id only. Its name, settings and failing controls are on the Security & Compliance Center, for people with security:view.';

export function driftAlertVerdict(i: DriftAlertInput): DriftAlertVerdict {
  const base = { policyId: i.policyId, revision: i.revision, policy: POLICY_NAMED_BY };
  // Freshness first: nothing is decided from history the score sweep has not confirmed recently.
  if (i.visitedAt === null || !Number.isFinite(i.visitedAt) || i.now - i.visitedAt > DRIFT_VISIT_FRESH_MS) {
    const seen = i.visitedAt === null || !Number.isFinite(i.visitedAt) ? 'never' : day(i.visitedAt);
    return {
      verdict: 'hold', reason: 'stale',
      openTitle: `${i.name}: security policy compliance not re-checked (last checked ${seen})`,
      openDetail: { ...base, state: 'stale', lastState: isState(i.state) ? i.state : 'unknown', lastCheckedAt: seen, note: 'The score sweep has not visited this computer recently, so its compliance is not known now. The alert stays open; it clears only once the computer is seen compliant.' },
    };
  }
  if (!isState(i.state) || i.state === 'unknown') {
    return {
      verdict: 'hold', reason: 'unknown',
      openTitle: `${i.name}: security policy compliance unknown`,
      openDetail: { ...base, state: 'unknown', since: new Date(i.since).toISOString(), note: 'Evidence is missing, stale or unsupported, so compliance is unknown. Unknown is never compliant: the alert stays open until the computer is seen compliant.' },
    };
  }
  if (i.state === 'conflict' && !i.conflicts) {
    return {
      verdict: 'hold', reason: 'conflict_off',
      openTitle: `${i.name}: security policy settings in conflict`,
      openDetail: { ...base, state: 'conflict', since: new Date(i.since).toISOString(), note: 'Two assignments disagree, so the computer cannot be judged. This monitor does not alert on conflicts, and the alert stays open until the computer is seen compliant.' },
    };
  }
  if (i.state === 'not_compliant' || i.state === 'conflict') {
    const dueAt = i.since + i.hours * 3_600_000;
    if (i.now < dueAt) return { verdict: 'pending', dueAt };
    return {
      verdict: 'breach',
      title: i.state === 'conflict' ? `${i.name}: security policy settings in conflict` : `${i.name}: not compliant with a security policy`,
      detail: {
        ...base, state: i.state, since: new Date(i.since).toISOString(), checkedAt: new Date(i.visitedAt).toISOString(), graceHours: i.hours,
        note: i.state === 'conflict'
          ? 'Two assignments of this policy disagree on a setting, so the computer cannot be judged until one is changed.'
          : 'A setting the policy requires fails on this computer, from current evidence, with no exception holding.',
      },
    };
  }
  return { verdict: 'ok', note: DRIFT_CLEAR_NOTE[i.state] };
}

// ── Grouping a mass drift (0.142, sec.policy-drift-grouping, §134) ──────────
//
// A policy revision or a bad baseline can put a whole customer out of
// compliance at once, and with one alert per computer a monitor with a short
// grace period and a notification policy would send one notification per
// computer. Grouping folds them, as a site outage folds offline computers:
//
//   - **Opt-in.** A monitor groups only when its `group` parameter is set
//     (2 to DRIFT_GROUP.max computers); absent or 0 it behaves exactly as in
//     0.133.
//   - **Never hiding a computer.** Each computer keeps its own alert, raised,
//     cleared and shown exactly as before, on its own record. Grouping only
//     decides who is *told*: the group alert is the one notification while it
//     is open, and its computers' alerts wait under it (their parentId).
//   - **A window.** While grouping is on, a computer's new drift alert waits
//     `groupMinutes` (default 60) before anyone is told, so computers that
//     drift within that window become one notification. If no group forms,
//     each is told on its own when its wait ends.
//   - **When.** Per monitor, customer and policy: raised when at least `group`
//     computers are in breach at once; cleared when fewer than half of that
//     (and never fewer than two) remain in breach or unknown. Clearing releases the computers
//     still in breach, which are then told about on their own.
//   - **Unknown and stale only hold.** A computer whose compliance is unknown
//     or not re-checked counts neither for nor against a group, exactly as
//     its own alert neither raises nor clears.

/** The group parameter's bounds (engine.ts PARAMS uses them); 0 or absent is off. */
export const DRIFT_GROUP = { min: 2, max: 1000 } as const;
/** How long a computer's new drift alert waits before anyone is told, while grouping is on (minutes). */
export const DRIFT_GROUP_MINUTES = { min: 0, max: 1440, def: 60 } as const;
/** The group alert's kind: not a monitor kind (no rule names it), as SITE_OUTAGE is not. */
export const DRIFT_GROUP_KIND = 'SECURITY_POLICY_DRIFT_GROUP';

/** One group per monitor, customer and policy. Rule keys and ids have no ':'. */
export const driftGroupKeyOf = (ruleKey: string, customerId: string, policyId: string) => `${ruleKey}:policy-group:${customerId}:${policyId}`;

/** The grouping a monitor's parameters ask for: off, or the threshold and the wait. */
export function driftGrouping(params: { group?: number; groupMinutes?: number }): { on: false } | { on: true; threshold: number; holdMs: number } {
  const g = params.group;
  if (typeof g !== 'number' || !Number.isInteger(g) || g < DRIFT_GROUP.min || g > DRIFT_GROUP.max) return { on: false };
  const m = typeof params.groupMinutes === 'number' && Number.isInteger(params.groupMinutes) && params.groupMinutes >= DRIFT_GROUP_MINUTES.min && params.groupMinutes <= DRIFT_GROUP_MINUTES.max
    ? params.groupMinutes : DRIFT_GROUP_MINUTES.def;
  return { on: true, threshold: g, holdMs: m * 60_000 };
}

/** Below this many computers an open group clears: half its threshold, and never fewer than two. */
export const driftGroupClearBelow = (threshold: number) => Math.max(2, Math.ceil(threshold / 2));

/**
 * Whether a group is raised, kept, cleared or not there. `breaching` counts
 * computers whose own verdict this pass is a breach; `holding` counts those
 * whose alert is open but whose compliance is now unknown or not re-checked.
 * A group is raised only on breaches (unknown never raises), and an open one
 * clears only when too few computers are breaching *or holding* (unknown
 * never clears). `threshold` is null when the monitor no longer groups (or is
 * gone), which clears an open group.
 */
export function driftGroupDecision(i: { breaching: number; holding: number; threshold: number | null; open: boolean }): 'raise' | 'hold' | 'clear' | 'none' {
  if (i.threshold === null) return i.open ? 'clear' : 'none';
  if (!i.open) return i.breaching >= i.threshold ? 'raise' : 'none';
  return i.breaching + i.holding < driftGroupClearBelow(i.threshold) ? 'clear' : 'hold';
}

/** The group alert's title and detail: the policy by id only, a count, never a computer's or the policy's name. */
export function driftGroupAlert(i: { policyId: string; breaching: number; threshold: number }): { title: string; detail: Record<string, unknown> } {
  return {
    title: `${i.breaching} computers not compliant with one security policy`,
    detail: {
      policyId: i.policyId, computers: i.breaching, threshold: i.threshold, policy: POLICY_NAMED_BY,
      note: 'Grouped: these computers drifted from the same security policy together. Each still has its own alert, listed with this one; only the notification is shared.',
    },
  };
}
