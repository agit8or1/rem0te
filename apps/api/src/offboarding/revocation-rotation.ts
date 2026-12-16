/**
 * Rotation after access is revoked (0.207, §201). Pure: no imports from Nest
 * or Prisma; the time is passed in.
 *
 * When a person loses access, every computer whose permanent RustDesk
 * password was disclosed to them (a non-denied ENDPOINT_PASSWORD_REVEALED
 * row with them as the actor: a reveal, a Connect script, a launcher grant
 * that carried the password) and that has not been rotated since gets a
 * rotation staged, unless they can still reach it some other way.
 *
 * `planRevocationRotation` decides one computer. The answer is one of:
 *
 *   stage             stage a rotation now;
 *   rotated_since     the device acknowledged a rotation after the last
 *                     disclosure to this person: what they saw no longer works;
 *   still_has_access  they still reach the computer through another
 *                     membership, assignment or grant (revoking that later
 *                     is a revocation of its own);
 *   already_pending   a rotation is staged and not yet acknowledged: the
 *                     device moves to a password nobody was shown;
 *   not_rotatable     the server cannot rotate it, with the reason. The
 *                     person's password keeps working there, and the case
 *                     says so.
 */

export type NotRotatableReason =
  | 'archived' | 'unassigned' | 'no_device_secret' | 'msa_managed' | 'read_only_agent' | 'standard_agent_read_only';

export type RevocationDecision =
  | { action: 'stage' }
  | { action: 'rotated_since'; ackAt: string }
  | { action: 'still_has_access' }
  | { action: 'already_pending'; stagedAt: string }
  | { action: 'not_rotatable'; reason: NotRotatableReason };

export interface RevocationFacts {
  /** The last disclosure of this computer's password to this person. */
  disclosedToPersonAt: Date;
  archived: boolean;
  unassigned: boolean;
  hasDeviceSecret: boolean;
  /** A Managed Secure Access row in any state: its password is the agent's. */
  msaManaged: boolean;
  /** Linux or macOS: the agent only reports. */
  readOnlyOs: boolean;
  /** A standard (unsigned) Windows agent that the heartbeat hands nothing to (§194). */
  standardReadOnly: boolean;
  pendingPasswordAt: Date | null;
  rotationAckAt: Date | null;
  stillReaches: boolean;
}

export function planRevocationRotation(f: RevocationFacts): RevocationDecision {
  if (f.rotationAckAt && f.rotationAckAt.getTime() >= f.disclosedToPersonAt.getTime()) {
    return { action: 'rotated_since', ackAt: f.rotationAckAt.toISOString() };
  }
  if (f.stillReaches) return { action: 'still_has_access' };
  if (f.archived) return { action: 'not_rotatable', reason: 'archived' };
  if (f.unassigned) return { action: 'not_rotatable', reason: 'unassigned' };
  if (f.msaManaged) return { action: 'not_rotatable', reason: 'msa_managed' };
  if (f.readOnlyOs) return { action: 'not_rotatable', reason: 'read_only_agent' };
  if (!f.hasDeviceSecret) return { action: 'not_rotatable', reason: 'no_device_secret' };
  if (f.standardReadOnly) return { action: 'not_rotatable', reason: 'standard_agent_read_only' };
  if (f.pendingPasswordAt) return { action: 'already_pending', stagedAt: f.pendingPasswordAt.toISOString() };
  return { action: 'stage' };
}

export const NOT_ROTATABLE_TEXT: Record<NotRotatableReason, string> = {
  archived: 'The device is archived: nothing is staged on it. Its password is unchanged on the device.',
  unassigned: 'The device is in the unassigned pool: nothing is staged on it.',
  no_device_secret: 'The device has no device secret, so a new password cannot be handed to it safely. Re-run its installer, then rotate it.',
  msa_managed: 'The device is in Managed Secure Access: its RustDesk password is the agent\'s, set per session. Roll it back to Legacy to rotate it.',
  read_only_agent: 'Linux and macOS agents only report: the server cannot change the RustDesk password there. Change it on the device.',
  standard_agent_read_only: 'The device runs the standard agent, which is read-only until it moves to the signed agent (§194): it is handed no rotation. Migrate it, or change the password on the device.',
};

/**
 * The words for one rotation, from real records only: the staging, the
 * heartbeat's hand-over (delivered), the device's acknowledgement
 * (confirm-rotation with the right digest) and the device's refused
 * confirmations (a wrong digest: ENDPOINT_CREDENTIAL_ROTATION_FAILED).
 * Nothing here says "done" or "rotated" without an acknowledgement.
 */
export type RotationRowState = 'pending' | 'confirmed' | 'failed' | 'not_staged' | 'not_delivered' | 'attested';

export function rotationStatusText(r: {
  state: RotationRowState;
  stagedAt: string | null;
  deliveredAt?: string | null;
  confirmedAt?: string | null;
  failedAt?: string | null;
  failReason?: string | null;
  error?: string | null;
  overdue?: boolean;
  online?: boolean;
  notStagedText?: string | null;
  attestedAt?: string | null;
  attestedBy?: string | null;
}): string {
  switch (r.state) {
    case 'attested':
      // 0.222 (§217): a person's word, recorded and audited. Never "rotated", never "verified".
      return `Changed on the device, attested by ${r.attestedBy ?? 'a person'} at ${r.attestedAt}. The server did not change this password and cannot verify the change; it records the attestation. Changing a password does not end a session already open with it.`;
    case 'confirmed':
      return `Confirmed by the agent at ${r.confirmedAt}. The password this person was shown no longer works for new connections.`;
    case 'failed':
      return r.failedAt
        ? `Failed: the device reported a password that does not match the staged one at ${r.failedAt}${r.failReason ? ` (${r.failReason})` : ''}. The old password still works; the rotation stays staged and is offered again at the next check-in.`
        : `Failed: ${r.error ?? 'the rotation could not be staged'}. The old password still works.`;
    case 'not_staged':
      return `Not staged. ${r.notStagedText ?? ''}`.trim();
    case 'not_delivered':
      // 0.210 (§205): staged, but the computer runs the read-only standard
      // agent, which is handed no rotation. Never "pending", never "done".
      return `Not delivered: standard agent, migrate to the signed agent. Staged at ${r.stagedAt}, but a standard agent is handed no rotation: the password this person was shown still works on this device until it is migrated or the password is changed on the device.`;
    default: {
      const base = r.deliveredAt
        ? `Staged at ${r.stagedAt}; handed to the device at ${r.deliveredAt}, not yet confirmed by the agent.`
        : `Staged at ${r.stagedAt}; not yet handed to the device.`;
      const off = r.online === false ? ' The device is offline: the old password keeps working on it until it comes back and confirms the new one.' : ' The old password keeps working until the agent confirms.';
      return `${base}${off}${r.overdue ? ' Overdue: no confirmation for more than 24 hours.' : ''}`;
    }
  }
}

/** The message every result and page carries about sessions already open. */
export const LEGACY_SESSION_WARNING =
  'Legacy (permanent password) sessions: Rem0te cannot end one. A RustDesk connection already established with a permanent password continues until it ends, whatever is revoked or rotated. Unlock remote desktop (an approved action) restarts RustDesk and ends every session on that device once the agent runs it.';
export const MANAGED_SESSION_NOTE =
  'Managed Secure Access sessions: each live one is revoked with a signed revocation. It ends when the agent next polls and applies it; it is shown as ended only when the agent reports that it ended.';
