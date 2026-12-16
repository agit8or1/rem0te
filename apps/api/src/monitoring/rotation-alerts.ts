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
 *   refused   (0.218, §213) the device confirmed the rotation staged now and
 *             the server refused the confirmation: its digest did not match
 *             the staged password, or the server could not read the staged
 *             password (ENDPOINT_CREDENTIAL_ROTATION_FAILED, §201). Raised on
 *             the next inventory pass, not after `hours`. Off with
 *             `refused: false`.
 *   not_staged (0.218, §213) access was revoked from someone the permanent
 *             password had been shown to, and the rotation that had to follow
 *             could not be staged (§201): the staging failed, a remote
 *             containment pause held it, the device has no device secret, or
 *             it runs the read-only standard agent (§194). Off with
 *             `notStaged: false`. A Linux or macOS computer, a Managed
 *             Secure Access one, an archived or unassigned one is not raised
 *             (REVOCATION_ALERT_REASONS): the server can never stage a
 *             rotation there nor hear one acknowledged, so the alert could
 *             never end honestly; the offboarding case lists them.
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

export const ROTATION_ALERT_CAUSES = ['overdue', 'failed', 'refused', 'not_staged'] as const;
export type RotationAlertCause = (typeof ROTATION_ALERT_CAUSES)[number];

/** Why the server refused a device's confirmation (EnrollmentService.confirmRotation). */
export const ROTATION_REFUSAL_REASONS = ['digest_mismatch', 'decrypt_failed'] as const;
export type RotationRefusalReason = (typeof ROTATION_REFUSAL_REASONS)[number];

/**
 * The revocation rotations that could not be staged and do raise (0.218,
 * §213), with the words for each. Every one can end in an acknowledgement:
 * the staging is retried, the pause lifted, the installer re-run, or the
 * computer moved to the signed agent, and then a rotation staged and
 * acknowledged. The other reasons a revocation rotation is not staged
 * (archived, unassigned, msa_managed, read_only_agent) are not here.
 */
export const REVOCATION_ALERT_REASONS = {
  staging_failed: { label: 'staging failed', text: 'staging it failed (the reason is on the offboarding case and the audit history)' },
  remote_pause: { label: 'held by a containment pause', text: 'a remote containment pause for this customer held it' },
  no_device_secret: { label: 'no device secret', text: 'the device has no device secret, so a new password cannot be handed to it safely; re-run its installer, then rotate it' },
  standard_agent_read_only: { label: 'standard agent, read-only', text: 'the device runs the read-only standard agent, which is handed no rotation; migrate it to the signed agent, then rotate it' },
} as const;
export type RevocationAlertReason = keyof typeof REVOCATION_ALERT_REASONS;

/**
 * One rotation row of an offboarding case (offboarding.service.ts
 * CaseRotation) as a reason this monitor raises for, or null. A row with an
 * error was a failed staging; its error text is never read past this.
 */
export function revocationAlertReason(row: { stagedAt?: unknown; error?: unknown; notStaged?: unknown }): RevocationAlertReason | null {
  if (row.stagedAt) return null;
  if (typeof row.error === 'string' && row.error.length > 0) return 'staging_failed';
  if (typeof row.notStaged === 'string' && Object.prototype.hasOwnProperty.call(REVOCATION_ALERT_REASONS, row.notStaged)) {
    return row.notStaged as RevocationAlertReason;
  }
  return null;
}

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
  /** The newest refused confirmation from the device (ENDPOINT_CREDENTIAL_ROTATION_FAILED), if any. */
  refusal?: { at: number; reason: RotationRefusalReason } | null;
  /** The newest revocation (an offboarding case's start) whose rotation of this computer could not be staged, if any. */
  revocation?: { at: number; reason: RevocationAlertReason } | null;
  /** Whether this computer's alert is open now. */
  open: boolean;
  now: number;
  /** The monitor's overdue threshold in hours. */
  hours: number;
  /** Whether a given-up automatic rotation raises. */
  failed: boolean;
  /** Whether a refused confirmation raises (0.218). */
  refused?: boolean;
  /** Whether a revocation rotation that could not be staged raises (0.218). */
  notStaged?: boolean;
}

export type RotationAlertVerdict =
  | { verdict: 'breach'; cause: RotationAlertCause; title: string; detail: Record<string, unknown> }
  /** An open alert stays open and says what is known now. Nothing is raised. */
  | { verdict: 'hold'; openTitle: string; openDetail: Record<string, unknown> }
  | { verdict: 'ok'; note: string };

/** Resolve notes. Only `acknowledged` says the rotation happened. */
export const ROTATION_CLEAR_NOTE = {
  acknowledged: 'Cleared: the device acknowledged a new password. The old one no longer works (the agent applied it; RustDesk itself is not read back).',
  nothing_pending: 'Cleared: no rotation is overdue, refused, given up or left unstaged after a revocation on this computer any more (withdrawn, the password was handed out again and rotate after use will try again, or that cause was turned off on the monitor). No acknowledgement from the device was recorded.',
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
  // 0.218 (§213): a refusal counts only for the rotation staged now.
  const refusal = pending && i.refusal && Number.isFinite(i.refusal.at) && i.refusal.at >= i.pendingAt! ? i.refusal : null;
  // Only an acknowledgement at or after the revocation ends it; a rotation
  // staged since is pending (overdue in its turn), not done.
  const rev = i.revocation && Number.isFinite(i.revocation.at) ? i.revocation : null;
  const unstaged = !!i.notStaged && !!rev && !(i.ackAt !== null && i.ackAt >= rev.at) && !(pending && i.pendingAt! >= rev.at) ? rev : null;
  const pendingDetail = pending
    ? { stagedAt: iso(i.pendingAt), state: delivered ? 'delivered' : 'staged', deliveredAt: delivered ? iso(i.deliveredAt) : null, refusedAt: refusal ? iso(refusal.at) : null }
    : { stagedAt: null, state: 'none', deliveredAt: null, refusedAt: null };
  const base = { lastAcknowledgedAt: iso(i.ackAt), overdueAfterHours: hours };

  if (overdue) {
    return {
      verdict: 'breach', cause: 'overdue',
      title: `${i.name}: password rotation not acknowledged (staged ${day(i.pendingAt!)})`,
      detail: { cause: 'overdue', ...pendingDetail, ...base, note: `A new RustDesk password was staged more than ${hours} hours ago and the device has not acknowledged it (${delivered ? 'handed to the device' : 'not yet handed to the device'}). ${STILL_WORKS}` },
    };
  }
  if (i.refused && refusal) {
    return {
      verdict: 'breach', cause: 'refused',
      title: `${i.name}: password rotation refused at the device's confirmation`,
      detail: {
        cause: 'refused', reason: refusal.reason, ...pendingDetail, ...base,
        note: `The device confirmed the staged rotation and the server refused it: ${refusal.reason === 'digest_mismatch' ? 'the confirmation did not match the staged password' : 'the server could not read the staged password'}. The rotation stays staged and is offered again. ${STILL_WORKS}`,
      },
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
  if (unstaged) {
    const r = REVOCATION_ALERT_REASONS[unstaged.reason];
    return {
      verdict: 'breach', cause: 'not_staged',
      title: `${i.name}: password not rotated after access was revoked (${r.label})`,
      detail: {
        cause: 'not_staged', reason: unstaged.reason, revokedAt: iso(unstaged.at), ...pendingDetail, ...base,
        note: `Access was revoked from someone this device's permanent password had been shown to, and the rotation that had to follow was not staged: ${r.text}. ${STILL_WORKS} The offboarding case lists it.`,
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
