/**
 * Credential rotation alerts (0.211, sec.rotation-overdue-notify, §206;
 * docs/connecting.md "Rotate after use", docs/monitoring.md).
 *
 * Pure: it imports nothing, reads no clock (`now` is passed in, every time is
 * epoch milliseconds) and touches no database. The monitoring sweep hands it
 * one computer's rotation facts, the same columns the console reads
 * (rotation-evidence.ts, 0.162 §153; the rotate-after-use job, 0.205 §199),
 * and it decides: raise, hold or clear. The unit test
 * (scripts/unit-rotation-alerts.mjs) runs exactly what the API runs.
 *
 * The monitor kind is CREDENTIAL_ROTATION. It is opt-in: no code or migration
 * creates one and it is never in RECOMMENDED. One alert per computer
 * (dedupKeyOf), for one of two causes:
 *
 *   overdue   a rotation is staged (by rotate after use, by access being
 *             revoked, §201, or by a person) and the device has not
 *             acknowledged it for longer than `hours` (at least
 *             ROTATION_ALERT_HOURS.min, the console's own overdue window).
 *   failed    rotate after use gave up on the release in force: the staging
 *             failed ROTATE_AFTER_USE_MAX_ATTEMPTS times, and the device has
 *             not acknowledged a rotation since the password was handed out.
 *             Off with `failed: false`.
 *
 * A rotation is done only when the device acknowledges it. So an open alert
 * is never cleared by a rotation being staged again: while one is pending it
 * holds (the title says a rotation is staged and not acknowledged). It clears
 * when the device acknowledges, or when nothing is pending or given up any
 * more, and the resolve note says which, never claiming an acknowledgement it
 * did not see.
 *
 * Nothing secret is in an alert: no password, ciphertext, digest, device
 * secret or RustDesk ID, and not the staging error either (an exception's
 * text is not under this module's control). Only the computer's name, the
 * cause, times and the attempt count.
 */

/** The overdue threshold's bounds in hours. The floor is the console's ROTATION_OVERDUE_HOURS (the unit test compares them). */
export const ROTATION_ALERT_HOURS = { min: 24, max: 720, def: 24 } as const;

export const ROTATION_ALERT_CAUSES = ['overdue', 'failed'] as const;
export type RotationAlertCause = (typeof ROTATION_ALERT_CAUSES)[number];

export interface RotationAlertInput {
  /** The computer's name, for the title. */
  name: string;
  /** RustdeskNode.pendingPasswordAt: a rotation staged and not acknowledged. */
  pendingAt: number | null;
  /** RustdeskNode.rotationDeliveredAt: the heartbeat handed it to the device. */
  deliveredAt: number | null;
  /** RustdeskNode.rotationAckAt: the device's last acknowledgement. */
  ackAt: number | null;
  /** RustdeskNode.passwordDisclosedAt: the permanent password last handed out. */
  disclosedAt: number | null;
  /** The rotate-after-use job, if any. */
  job: { state: string; disclosedAt: number; attempts: number; lastAttemptAt: number | null } | null;
  /** Whether this computer's alert is open now. */
  open: boolean;
  now: number;
  /** The monitor's overdue threshold in hours. */
  hours: number;
  /** Whether a given-up automatic rotation raises. */
  failed: boolean;
}

export type RotationAlertVerdict =
  | { verdict: 'breach'; cause: RotationAlertCause; title: string; detail: Record<string, unknown> }
  /** An open alert stays open and says what is known now. Nothing is raised. */
  | { verdict: 'hold'; openTitle: string; openDetail: Record<string, unknown> }
  | { verdict: 'ok'; note: string };

/** Resolve notes. Only `acknowledged` says the rotation happened. */
export const ROTATION_CLEAR_NOTE = {
  acknowledged: 'Cleared: the device acknowledged a new password. The old one no longer works (the agent applied it; RustDesk itself is not read back).',
  nothing_pending: 'Cleared: no rotation is overdue or given up on this computer any more (withdrawn, or the password was handed out again and rotate after use will try again). No acknowledgement from the device was recorded.',
} as const;

const HOUR = 3_600_000;
const iso = (t: number | null) => (t === null || !Number.isFinite(t) ? null : new Date(t).toISOString());
const day = (t: number) => new Date(t).toISOString().slice(0, 10);
const STILL_WORKS = 'Until the device acknowledges a new password, the one that was handed out keeps working.';

export function rotationAlertVerdict(i: RotationAlertInput): RotationAlertVerdict {
  const hours = Math.max(ROTATION_ALERT_HOURS.min, Math.min(ROTATION_ALERT_HOURS.max, Math.floor(i.hours)));
  const pending = i.pendingAt !== null && Number.isFinite(i.pendingAt);
  const delivered = pending && i.deliveredAt !== null && i.deliveredAt >= i.pendingAt!;
  const overdue = pending && i.now - i.pendingAt! > hours * HOUR;
  const ackSinceRelease = i.ackAt !== null && i.disclosedAt !== null && i.ackAt >= i.disclosedAt;
  const givenUp = i.failed && !!i.job && i.job.state === 'failed' && i.disclosedAt !== null
    && i.job.disclosedAt === i.disclosedAt && !ackSinceRelease;
  const pendingDetail = pending
    ? { stagedAt: iso(i.pendingAt), state: delivered ? 'delivered' : 'staged', deliveredAt: delivered ? iso(i.deliveredAt) : null }
    : { stagedAt: null, state: 'none', deliveredAt: null };
  const base = { lastAcknowledgedAt: iso(i.ackAt), overdueAfterHours: hours };

  if (overdue) {
    return {
      verdict: 'breach', cause: 'overdue',
      title: `${i.name}: password rotation not acknowledged (staged ${day(i.pendingAt!)})`,
      detail: { cause: 'overdue', ...pendingDetail, ...base, note: `A new RustDesk password was staged more than ${hours} hours ago and the device has not acknowledged it (${delivered ? 'handed to the device' : 'not yet handed to the device'}). ${STILL_WORKS}` },
    };
  }
  if (givenUp) {
    return {
      verdict: 'breach', cause: 'failed',
      title: pending
        ? `${i.name}: automatic password rotation failed; a new rotation is staged, not yet acknowledged`
        : `${i.name}: automatic password rotation failed`,
      detail: {
        cause: 'failed', ...pendingDetail, ...base, disclosedAt: iso(i.disclosedAt), attempts: i.job!.attempts, lastAttemptAt: iso(i.job!.lastAttemptAt),
        note: `The permanent password was handed out and rotate after use tried ${i.job!.attempts} times to stage a new one, then stopped. ${STILL_WORKS} The reason is on the computer's audit history.`,
      },
    };
  }
  if (i.open && pending) {
    return {
      verdict: 'hold',
      openTitle: `${i.name}: a new password rotation is staged, not yet acknowledged`,
      openDetail: { cause: 'pending', ...pendingDetail, ...base, note: `A rotation is staged again and is not yet overdue. ${STILL_WORKS} The alert clears when the device acknowledges.` },
    };
  }
  const acknowledged = !pending && i.ackAt !== null && (i.disclosedAt === null || i.ackAt >= i.disclosedAt);
  return { verdict: 'ok', note: acknowledged ? ROTATION_CLEAR_NOTE.acknowledged : ROTATION_CLEAR_NOTE.nothing_pending };
}
