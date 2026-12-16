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
 *   unrotatable (0.222, §217) the same revocation on a Linux or macOS
 *             computer, or a Managed Secure Access one: the server can never
 *             stage a rotation there, so the alert says plainly that someone
 *             must change the password on the device. Its end condition is
 *             one the server can record: a person with computers:edit on the
 *             computer attests, with a step-up (credential.attest), that the
 *             password was changed on the device; the attestation is audited
 *             (ENDPOINT_PASSWORD_CHANGE_ATTESTED) and written on the case's
 *             rotation row, and the row stops counting. The clear says
 *             "attested by <person>", never that the server changed or
 *             verified anything. Also ended by the device acknowledging a
 *             rotation at or after the revocation (a Managed computer rolled
 *             back to Legacy is rotated), and, for Managed Secure Access,
 *             by the agent's report that it replaced the permanent password
 *             after it was shown (msaPasswordKnowledge). Governed by the
 *             same `notStaged` toggle: it is a revocation rotation not staged.
 *             Archived and unassigned computers still raise nothing.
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

export const ROTATION_ALERT_CAUSES = ['overdue', 'failed', 'refused', 'not_staged', 'unrotatable'] as const;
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

/**
 * 0.222 (§217): the revocation rotations the server can never stage, and
 * that raise as `unrotatable`. Not in REVOCATION_ALERT_REASONS: no
 * acknowledgement from the device can be expected there, so the end is a
 * person's attestation (or, for Managed Secure Access, the agent's report).
 */
export const UNROTATABLE_ALERT_REASONS = {
  read_only_agent: {
    label: 'Linux or macOS',
    text: 'It is a Linux or macOS device: its agent only reports, so the server cannot change the RustDesk password there and cannot read it back.',
  },
  msa_managed: {
    label: 'Managed Secure Access',
    text: 'It is in Managed Secure Access: its permanent RustDesk password is the agent\'s, and the server cannot stage a new one there.',
  },
} as const;
export type UnrotatableAlertReason = keyof typeof UNROTATABLE_ALERT_REASONS;

/**
 * One rotation row of an offboarding case as an unrotatable reason this
 * monitor raises for, or null: a row someone has attested (attestedAt) no
 * longer counts.
 */
export function unrotatableAlertReason(row: { stagedAt?: unknown; notStaged?: unknown; attestedAt?: unknown }): UnrotatableAlertReason | null {
  if (row.stagedAt || row.attestedAt) return null;
  if (typeof row.notStaged === 'string' && Object.prototype.hasOwnProperty.call(UNROTATABLE_ALERT_REASONS, row.notStaged)) {
    return row.notStaged as UnrotatableAlertReason;
  }
  return null;
}

/**
 * 0.222 (§217): what the server knows about whether a Managed Secure Access
 * computer's disclosed permanent password still opens it. Only the agent's
 * own report counts (MsaManagedComputer.legacySecuredAt: it set a random
 * permanent password nobody is told); RustDesk itself is never read back.
 *
 *   replaced_reported  the agent reported replacing it at or after `shownBy`
 *                      (the disclosure, or the revocation when the case did
 *                      not record the disclosure: it came before);
 *   left_managed       no Managed row any more (rolled back to Legacy): the
 *                      rollback stages a new password, done only when the
 *                      device acknowledges it;
 *   still_opens        anything else: as far as the server knows, it still
 *                      opens the device.
 */
export type MsaPasswordKnowledge = 'replaced_reported' | 'left_managed' | 'still_opens';
export function msaPasswordKnowledge(m: { state: string; securedAt: number | null } | null, shownBy: number): { knowledge: MsaPasswordKnowledge; text: string } {
  const NOT_READ = 'The server cannot read the RustDesk password back, so it does not know whether someone changed it on the device.';
  if (!m) {
    return { knowledge: 'left_managed', text: `The device is no longer in Managed Secure Access (rolled back to Legacy). Rolling back stages a new permanent password; until the device acknowledges one, the server has no record that the disclosed password stopped working. ${NOT_READ}` };
  }
  if (m.securedAt !== null && Number.isFinite(m.securedAt) && m.securedAt >= shownBy) {
    return { knowledge: 'replaced_reported', text: `The Managed Secure Access agent reported at ${new Date(m.securedAt).toISOString()} that it replaced the permanent password with one nobody is told, after it was shown to this person. As far as the server knows, the disclosed password no longer opens the device; RustDesk itself is not read back.` };
  }
  const why = m.state === 'pending'
    ? 'The device is in Managed (pending): the agent replaces the permanent password only after the device is confirmed verified, and it has not reported doing so.'
    : m.state === 'rollback_pending'
      ? 'The device is rolling back to Legacy: the new permanent password the rollback stages has not been acknowledged.'
      : `The agent has not reported replacing the permanent password since it was shown to this person${m.securedAt !== null ? ` (its report of replacing it, at ${new Date(m.securedAt).toISOString()}, came before)` : ''}.`;
  return { knowledge: 'still_opens', text: `${why} As far as the server knows, the disclosed password still opens the device. ${NOT_READ}` };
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
  /**
   * 0.222 (§217): the newest revocation (its case's start) whose rotation of
   * this computer the server can never stage and that nobody has attested;
   * `disclosedAt` when the case recorded it; `msa` the Managed row's state
   * and the agent's report of replacing the password (null: no row).
   */
  unrotatable?: { at: number; reason: UnrotatableAlertReason; disclosedAt?: number | null; msa?: { state: string; securedAt: number | null } | null } | null;
  /** 0.222 (§217): the newest attestation that the password was changed on the device, read for an open unrotatable alert only. */
  attestation?: { at: number; by: string } | null;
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
  /** 0.222 (§217): the agent's own report, never the server's reading of RustDesk. */
  msa_replaced: 'Cleared: the Managed Secure Access agent reported replacing the permanent password with one nobody is told after it was shown to this person. RustDesk itself is not read back.',
  nothing_pending: 'Cleared: no rotation is overdue, refused, given up or left unstaged after a revocation on this computer any more (withdrawn, the password was handed out again and rotate after use will try again, or that cause was turned off on the monitor). No acknowledgement from the device was recorded.',
} as const;

const HOUR = 3_600_000;
const iso = (t: number | null) => (t === null || !Number.isFinite(t) ? null : new Date(t).toISOString());
const day = (t: number) => new Date(t).toISOString().slice(0, 10);
const STILL_WORKS = 'Until the device acknowledges a new password, the one that was handed out keeps working.';

/**
 * 0.222 (§217): the resolve note for an attestation. It names the person and
 * the time, and says the server neither changed nor verified the password.
 */
export function attestedClearNote(a: { at: number; by: string }): string {
  const by = String(a.by).replace(/[\r\n]+/g, ' ').slice(0, 120) || 'a person';
  return `Cleared: attested by ${by} at ${new Date(a.at).toISOString()} that the password was changed on the device. The server did not change it and cannot verify it; it records the attestation.`;
}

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
  // 0.222 (§217): ends with an acknowledgement at or after the revocation, a
  // staging since holds (staged is not done), and for Managed Secure Access
  // the agent's report of replacing the password after it was shown. An
  // attested row never reaches here (unrotatableAlertReason).
  const unrot = i.unrotatable && Number.isFinite(i.unrotatable.at) ? i.unrotatable : null;
  const msaK = unrot && unrot.reason === 'msa_managed'
    ? msaPasswordKnowledge(unrot.msa ?? null, unrot.disclosedAt != null && Number.isFinite(unrot.disclosedAt) ? unrot.disclosedAt : unrot.at)
    : null;
  const unrotatable = !!i.notStaged && !!unrot && !(i.ackAt !== null && i.ackAt >= unrot.at) && !(pending && i.pendingAt! >= unrot.at)
    && msaK?.knowledge !== 'replaced_reported' ? unrot : null;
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
  if (unrotatable) {
    const r = UNROTATABLE_ALERT_REASONS[unrotatable.reason];
    return {
      verdict: 'breach', cause: 'unrotatable',
      title: `${i.name}: password must be changed on the device after access was revoked (${r.label})`,
      detail: {
        cause: 'unrotatable', reason: unrotatable.reason, revokedAt: iso(unrotatable.at),
        disclosedAt: unrotatable.disclosedAt != null ? iso(unrotatable.disclosedAt) : null, ...pendingDetail, ...base,
        ...(msaK ? { managedSecureAccess: { state: unrotatable.msa?.state ?? null, replacedReportedAt: iso(unrotatable.msa?.securedAt ?? null), stillOpens: msaK.knowledge, statement: msaK.text } } : {}),
        endsWhen: 'attested',
        note: `Access was revoked from someone this device's permanent RustDesk password had been shown to. ${r.text} The server cannot change it and will not hear of a change made there, so someone must change the password on the device, then record that on the offboarding case (Attest password changed). The alert clears when a person with the permission attests it; the server records who attested and when, and does not verify the change.${msaK ? ` ${msaK.text}` : ''} Changing the password does not end a session already open with it.`,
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
  if (acknowledged) return { verdict: 'ok', note: ROTATION_CLEAR_NOTE.acknowledged };
  // 0.222 (§217): an attestation is a person's word, and the note says so.
  if (i.attestation && Number.isFinite(i.attestation.at)) return { verdict: 'ok', note: attestedClearNote(i.attestation) };
  if (msaK?.knowledge === 'replaced_reported') return { verdict: 'ok', note: ROTATION_CLEAR_NOTE.msa_replaced };
  return { verdict: 'ok', note: ROTATION_CLEAR_NOTE.nothing_pending };
}
