/**
 * Rotate after use (0.194, §182; docs/connecting.md "Rotate after use"):
 * after Rem0te hands out a computer's PERMANENT RustDesk password (a reveal,
 * a Connect, a launcher grant), how long before it stages a rotation, so the
 * password that left stops working in RustDesk once the device acknowledges
 * the new one.
 *
 * It is a setting of the remote access policy (fallback.ts), at the same
 * levels and with the same precedence: site > business > server, decided by
 * the 0.35 precedence code, never row order. A row that leaves the setting
 * null inherits it from the next level up, exactly as a null fallback does.
 *
 *   0          off: nothing is staged automatically;
 *   1–72       hours after the LAST release (each release starts the hold
 *              again), the sweep stages one rotation through the existing
 *              rotation path (EndpointsService), audited;
 *   no policy  DEFAULT_ROTATE_AFTER_USE_HOURS (on).
 *
 * Migration 0165 set 0 (off) on every server-wide and customer policy that
 * existed, so an upgrade changes nothing until someone turns it on; a site's
 * existing policy inherits its customer's. A customer added later, with no
 * policy of its own and no server-wide one, gets the default.
 *
 * What it does not do, stated where the console shows it: a rotation never
 * ends a session that is already open; it takes effect when the device
 * applies and acknowledges it (an offline device keeps the old password until
 * then); Rem0te's own Connect keeps working because it hands out whatever the
 * current password is. A Managed Secure Access computer is never rotated this
 * way (its password is the agent's), nor a Linux or macOS computer (the agent
 * only reports), nor one without a device secret, nor an unassigned one.
 *
 * Pure: it imports only the precedence code (itself import-free) and reads no
 * clock, environment or database.
 */
import { applies, resolve, type PolicyScope } from '../group-policy/precedence';

/** The longest hold a policy may set, in hours. */
export const ROTATE_AFTER_USE_MAX_HOURS = 72;
/** No policy sets it: rotate a day after the last release. */
export const DEFAULT_ROTATE_AFTER_USE_HOURS = 24;

const SCOPES = ['global', 'business', 'site'] as const;
type Scope = (typeof SCOPES)[number];

export interface RotationRow {
  id: string;
  scope: string;
  customerId: string | null;
  siteId: string | null;
  rotateAfterUseHours: number | null;
}

export interface RotationDecision {
  /** 0 is off. */
  hours: number;
  source: Scope | 'default';
  policyId: string | null;
  text: string;
}

/** A value a policy may store: 0 (off) or a whole number of hours, 1–72. */
export const isRotateHours = (v: unknown): v is number =>
  typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= ROTATE_AFTER_USE_MAX_HOURS;

const SOURCE_WORDS: Record<Scope | 'default', string> = {
  global: 'the server-wide remote access policy',
  business: "this customer's remote access policy",
  site: "this site's remote access policy",
  default: 'the default (no remote access policy sets it)',
};

/**
 * The setting that governs one computer: the most specific row that sets it.
 * A row whose scope is not listed applies nowhere; a stored value outside the
 * closed range (written around 0165's CHECK) is read as the default, never as
 * off.
 */
export function effectiveRotation(rows: readonly RotationRow[], ep: { id: string; customerId: string | null; siteId: string | null }): RotationDecision {
  const applicable = rows.filter((r) => r.rotateAfterUseHours !== null && (SCOPES as readonly string[]).includes(r.scope)
    && applies({ scope: r.scope as PolicyScope, customerId: r.customerId, siteId: r.siteId }, { ...ep, groupIds: [] }));
  const { winner } = resolve(applicable.map((r) => ({ ...r, scope: r.scope as PolicyScope })));
  if (!winner) return decision(DEFAULT_ROTATE_AFTER_USE_HOURS, 'default', null);
  const hours = isRotateHours(winner.rotateAfterUseHours) ? winner.rotateAfterUseHours : DEFAULT_ROTATE_AFTER_USE_HOURS;
  return decision(hours, winner.scope as Scope, winner.id);
}

function decision(hours: number, source: Scope | 'default', policyId: string | null): RotationDecision {
  return { hours, source, policyId, text: rotationText(hours, source) };
}

export function rotationText(hours: number, source: Scope | 'default'): string {
  return hours === 0
    ? `A handed-out permanent password is not rotated automatically, by ${SOURCE_WORDS[source]}. It keeps working in RustDesk until someone rotates it.`
    : `${hours} hour${hours === 1 ? '' : 's'} after the permanent password was last handed out, a rotation is staged, by ${SOURCE_WORDS[source]}. The old password stops working once the device applies and acknowledges the new one; a session already open is not ended.`;
}

/** Hours as an ordering where off is the loosest. */
const strictness = (h: number): number => (h === 0 ? Number.POSITIVE_INFINITY : h);

/**
 * Does a change let a handed-out password live longer where it governs?
 * Turning it off, or a longer hold, loosens; a shorter hold or turning it on
 * tightens. Loosening asks to confirm it is you; tightening never does.
 */
export const rotationLoosens = (before: number, after: number): boolean => strictness(after) > strictness(before);

export interface DisclosureFacts {
  /** The last release of the permanent password (passwordDisclosedAt). */
  disclosedAt: number | null;
  /** The device's last acknowledgement of a rotation (rotationAckAt). */
  ackAt: number | null;
  /** A rotation staged and not yet acknowledged (pendingPasswordAt). */
  pendingAt: number | null;
}

/**
 * Is a rotation due now? Only when the setting is on, a password was handed
 * out, no acknowledged rotation came after that release (an acknowledgement
 * after it means the released password is already dead), none is staged
 * now, and the hold since the last release has passed.
 */
export function rotationDue(f: DisclosureFacts, hours: number, now: number): boolean {
  if (!isRotateHours(hours) || hours === 0) return false;
  if (f.disclosedAt === null || f.pendingAt !== null) return false;
  if (f.ackAt !== null && f.ackAt >= f.disclosedAt) return false;
  return f.disclosedAt + hours * 3_600_000 <= now;
}
