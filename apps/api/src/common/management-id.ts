/**
 * A computer's management identity (0.256, §258, linux.headless-enrolment).
 *
 * Every device route used to name the computer by its RustDesk ID, and the
 * device credential (RustdeskNode.agentSecretHash) hung off a NOT NULL
 * RustDesk ID. A Linux server enrolled headless has no RustDesk at all, so
 * it is named by a management ID instead: `rm-` and 32 lower-case hex
 * characters, made from /dev/urandom by its installer and kept in
 * /etc/rem0te-agent.conf. It is never a made-up RustDesk ID: the two are
 * different columns with different patterns, a CHECK holds at least one
 * (migration 0202), and the same secret proofs apply to either.
 *
 * Exactly one of the two names a device call. A call naming both, or
 * neither, is refused before anything is looked up.
 *
 * Pure: no import, no I/O.
 */
export const MANAGEMENT_ID_RE = /^rm-[0-9a-f]{32}$/;
export const RUSTDESK_ID_RE = /^[0-9]{6,15}$/;

/** What the console shows where a Connect button would be for a computer with no RustDesk. */
export const NO_REMOTE_CONTROL = 'No remote control installed';

export type DeviceKey = { rustdeskId: string; managementId?: undefined } | { managementId: string; rustdeskId?: undefined };

/** The one name a device call carries, or null (both, neither, or malformed). */
export function deviceKeyOf(dto: { rustdeskId?: string | null; managementId?: string | null }): DeviceKey | null {
  const rid = dto.rustdeskId ?? null, mid = dto.managementId ?? null;
  if ((rid === null) === (mid === null)) return null;
  if (rid !== null) return RUSTDESK_ID_RE.test(rid) ? { rustdeskId: rid } : null;
  return MANAGEMENT_ID_RE.test(mid!) ? { managementId: mid! } : null;
}

/** The unique lookup for a key (RustdeskNode has a unique index on each). */
export function deviceWhere(k: DeviceKey): { rustdeskId: string } | { managementId: string } {
  return k.rustdeskId !== undefined ? { rustdeskId: k.rustdeskId } : { managementId: k.managementId! };
}

/** For an audit row: which name the call used, and nothing else. */
export function deviceMeta(k: DeviceKey): { rustdeskId: string } | { managementId: string } {
  return deviceWhere(k);
}

/** For a message: "RustDesk ID 123456789" or "management ID rm-…". */
export function deviceLabel(k: DeviceKey): string {
  return k.rustdeskId !== undefined ? `RustDesk ID ${k.rustdeskId}` : `management ID ${k.managementId}`;
}

/** The node columns a claim writes for this key: the one name, the other cleared. */
export function nodeNames(k: DeviceKey): { rustdeskId: string | null; managementId: string | null } {
  return k.rustdeskId !== undefined ? { rustdeskId: k.rustdeskId, managementId: null } : { rustdeskId: null, managementId: k.managementId! };
}

/** Whether a node (as stored) is headless: named by a management ID, with no RustDesk ID. */
export function isHeadless(n: { rustdeskId?: string | null; managementId?: string | null } | null | undefined): boolean {
  return !!n?.managementId && !n.rustdeskId;
}
