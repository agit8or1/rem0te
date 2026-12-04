/**
 * Security finding exceptions (0.124, sec.exceptions, §117; design:
 * docs/security-center-design.md §3.3; the rules in words:
 * docs/security-exceptions.md).
 *
 * Pure: it imports only types from controls.ts, reads no clock (`now` is
 * passed in, every time is epoch milliseconds) and touches no database. The
 * unit test (scripts/unit-security-exceptions.mjs) runs exactly what the API
 * runs, and §117 checks the imports.
 *
 * An exception is an accepted risk on one control, for one computer, a
 * device group or a whole customer, with a reason and a required expiry.
 * The rules that keep it from becoming a way to hide problems:
 *
 *   1. **Some controls can never be excepted** (NEVER_EXCEPTABLE): every
 *      control the catalog marks critical. Those are fixed, not accepted.
 *   2. **Only a failing finding can be excepted.** Unknown needs evidence,
 *      not acceptance; a pass needs nothing.
 *   3. **It holds only on the evidence it was granted against.** It records
 *      the fingerprint of the finding it was granted from (controls.ts
 *      fingerprintOf: the control, the status and the exact facts decided
 *      on — nothing about which computer). On a computer it holds only while
 *      that computer's finding has exactly that fingerprint. So a customer-
 *      or group-wide exception covers each computer whose evidence is the
 *      same as the one accepted, and no computer whose evidence differs.
 *   4. **It always expires**, at most 365 days after it was granted.
 *   5. **An excepted finding keeps its real status** and is counted apart:
 *      never as passing, never shown as OK. In the posture score it is
 *      neither passed nor failed (scores.ts), so it carries no penalty and
 *      lowers coverage.
 *
 * Ending: a revocation by a person; `expired` once the expiry passes; and,
 * for a one-computer exception, `evidence_changed` once that computer's
 * finding moves to another fingerprint (fixed, or failing differently). A
 * group or customer exception is never ended by one computer's change: it
 * simply stops holding there.
 */
import type { ControlStatus } from './controls';

export const SCOPE_KINDS = ['endpoint', 'group', 'customer'] as const;
export type ScopeKind = (typeof SCOPE_KINDS)[number];
export const END_REASONS = ['revoked', 'expired', 'evidence_changed'] as const;
export type EndReason = (typeof END_REASONS)[number];

export const REASON_MIN = 3;
export const REASON_MAX = 500;
export const MAX_EXPIRY_DAYS = 365;
export const DEFAULT_EXPIRY_DAYS = 90;
const DAY = 86_400_000;

/** The only stored status an exception may be granted against. */
export const EXCEPTABLE_STATUSES: readonly ControlStatus[] = ['fail'];

/**
 * Controls that must be fixed, never excepted, and why: every control the
 * catalog marks `critical: true` (§117 checks this list against the catalog,
 * so a control made critical later must be added here in the same commit).
 * The design names critical identity and encryption controls: in catalog v1
 * the encryption one is BitLocker, and no identity control is critical, so
 * none is listed for identity.
 */
export const NEVER_EXCEPTABLE: ReadonlyArray<{ id: string; why: string }> = [
  { id: 'win.defender.realtime', why: 'A computer with antivirus real-time protection off runs whatever it is given. Turn it on, or install another antivirus product that Windows reports.' },
  { id: 'win.firewall.profile.public', why: 'The Public profile is the one in force on untrusted networks. A computer that leaves the office with it off is open to everyone on the network it joins.' },
  { id: 'win.bitlocker.os_volume', why: 'An unencrypted Windows volume gives its data to whoever holds the disk. A lost or stolen laptop is a breach.' },
  { id: 'win.uac.enabled', why: 'With User Account Control off, every program a person starts runs with their full rights, and an administrator\'s with full control of the computer.' },
  // 0.126 (sec.assessment-posix): the two critical macOS and Linux controls, for parity with BitLocker.
  { id: 'mac.filevault.enabled', why: 'A Mac without FileVault gives its data to whoever holds it. A lost or stolen laptop is a breach.' },
  { id: 'linux.disk.root_encrypted', why: 'An unencrypted root filesystem gives its data to whoever holds the disk. A lost or stolen laptop, or a disk sent for disposal, is a breach.' },
];

/** Why `controlId` can never be excepted, or null. */
export function notExceptableWhy(controlId: string): string | null {
  return NEVER_EXCEPTABLE.find((n) => n.id === controlId)?.why ?? null;
}

/** A reason, trimmed, 3–500 characters with no control characters; or null. */
export function cleanReason(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = v.trim();
  // eslint-disable-next-line no-control-regex -- refusing control characters is the point
  if (t.length < REASON_MIN || t.length > REASON_MAX || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(t)) return null;
  return t;
}

/** The expiry (epoch ms) `days` whole days after `now`, or null when `days` is not 1–365. Required: there is no "never". */
export function expiryFor(days: unknown, now: number): number | null {
  if (typeof days !== 'number' || !Number.isInteger(days) || days < 1 || days > MAX_EXPIRY_DAYS) return null;
  return now + days * DAY;
}

/** An exception, as stored. Times are epoch ms. */
export interface ExceptionFacts {
  id: string;
  customerId: string;
  controlId: string;
  scopeKind: ScopeKind | string;
  endpointId: string | null;
  groupId: string | null;
  fingerprint: string;
  expiresAt: number;
  createdAt: number;
  endedAt: number | null;
}

/** One computer's stored finding for one control, with the groups that computer is in. */
export interface FindingFacts {
  endpointId: string;
  customerId: string;
  controlId: string;
  /** The stored status. */
  status: ControlStatus | string;
  fingerprint: string;
  groupIds: readonly string[];
}

export type Standing = 'holds' | 'ended' | 'expired' | 'other_control' | 'out_of_scope' | 'not_failing' | 'evidence_changed';

/** Whether the exception covers this computer at all: the same business, then its target. */
export function inScope(e: Pick<ExceptionFacts, 'customerId' | 'scopeKind' | 'endpointId' | 'groupId'>, f: Pick<FindingFacts, 'customerId' | 'endpointId' | 'groupIds'>): boolean {
  if (e.customerId !== f.customerId) return false;
  if (e.scopeKind === 'endpoint') return e.endpointId !== null && e.endpointId === f.endpointId;
  if (e.scopeKind === 'group') return e.groupId !== null && f.groupIds.includes(e.groupId);
  if (e.scopeKind === 'customer') return e.endpointId === null && e.groupId === null;
  return false;
}

/**
 * Where an exception stands against one finding, in this order: ended,
 * expired, another control, out of scope, not failing, a different
 * fingerprint; otherwise it holds.
 */
export function exceptionStanding(e: ExceptionFacts, f: FindingFacts, now: number): Standing {
  if (e.endedAt !== null) return 'ended';
  if (!Number.isFinite(e.expiresAt) || e.expiresAt <= now) return 'expired';
  if (e.controlId !== f.controlId) return 'other_control';
  if (!inScope(e, f)) return 'out_of_scope';
  if (!(EXCEPTABLE_STATUSES as readonly string[]).includes(f.status)) return 'not_failing';
  if (e.fingerprint !== f.fingerprint) return 'evidence_changed';
  return 'holds';
}

/** Open, unexpired, for this control, in scope, failing, and the fingerprint matches. */
export function exceptionHolds(e: ExceptionFacts, f: FindingFacts, now: number): boolean {
  return exceptionStanding(e, f, now) === 'holds';
}

/** Narrower first: one computer, then a group, then the customer. */
export const SCOPE_RANK: Readonly<Record<ScopeKind, number>> = { endpoint: 0, group: 1, customer: 2 };

/**
 * The one exception shown for a finding when several hold: the narrowest
 * scope, then the latest expiry, then the earliest granted, then the id.
 * Null when none holds. Which one is shown never changes whether the
 * finding is excepted, only whose reason and expiry are named.
 */
export function pickException<E extends ExceptionFacts>(list: readonly E[], f: FindingFacts, now: number): E | null {
  const holding = list.filter((e) => exceptionHolds(e, f, now));
  if (!holding.length) return null;
  const rank = (e: E) => SCOPE_RANK[e.scopeKind as ScopeKind] ?? 99;
  return [...holding].sort((a, b) => rank(a) - rank(b) || b.expiresAt - a.expiresAt || a.createdAt - b.createdAt || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))[0];
}

/**
 * What the server should end an open exception with now, or null.
 *   - `expired` once the expiry has passed, whatever its scope;
 *   - `evidence_changed` for a one-computer exception whose computer's
 *     finding for the control (`finding`, read now; null when there is none)
 *     has another fingerprint. A finding that is missing (not yet checked
 *     again, or the computer moved business) ends nothing.
 * A group or customer exception is never ended by one computer's evidence.
 */
export function endingFor(e: ExceptionFacts, finding: Pick<FindingFacts, 'endpointId' | 'customerId' | 'controlId' | 'fingerprint'> | null, now: number): Exclude<EndReason, 'revoked'> | null {
  if (e.endedAt !== null) return null;
  if (!Number.isFinite(e.expiresAt) || e.expiresAt <= now) return 'expired';
  if (e.scopeKind !== 'endpoint' || !finding) return null;
  if (finding.endpointId !== e.endpointId || finding.customerId !== e.customerId || finding.controlId !== e.controlId) return null;
  return finding.fingerprint === e.fingerprint ? null : 'evidence_changed';
}

/** The state shown for an exception on the list. */
export type ExceptionState = 'active' | 'expired' | 'ended';
export function exceptionState(e: Pick<ExceptionFacts, 'endedAt' | 'expiresAt'>, now: number): ExceptionState {
  if (e.endedAt !== null) return 'ended';
  return e.expiresAt <= now ? 'expired' : 'active';
}
