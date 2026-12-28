/**
 * 0.282 (mdm.endpoint-correlation, §289): which of its customer's MDM devices
 * a computer is, decided here from what the computer reported about itself.
 *
 * The owner's rule (2026-11-21, and the 2026-12-24 directive): Rem0te is not a
 * second Microsoft 365 administration system. Nothing here, or anywhere in
 * Rem0te, asks Microsoft Graph or Intune for a device. The computer's agent
 * reads its own Entra device id and join type (dsregcmd /status) and its own
 * MDM enrolment (the enrolment registry) in the security_baseline check, and
 * this module matches those to the MobileDevice rows Rem0te already holds.
 *
 * The rules, in order:
 *
 *   1. Within the computer's own customer only. A device of another customer
 *      is never a candidate, even if a caller hands one in.
 *   2. An identifier first: the Entra device id or the MDM's id for the
 *      computer (EntDMID), equal to a device's provider id (case-insensitive
 *      GUIDs).
 *   3. Then the serial, cleaned by warranty's rule (cleanSerial: trimmed,
 *      upper-cased, a placeholder such as "To be filled by O.E.M." or
 *      "0000000" is no serial at all).
 *   4. Never the host name: no input here carries one.
 *   5. One device and no other live computer of the customer reporting the
 *      same identifier or serial: exact. Several devices, or another live
 *      computer (a reimage whose old record is not retired yet, a clone):
 *      ambiguous, for a person to review. Nothing: none.
 *
 * A retired (archived) computer is never a candidate's competitor and is not
 * evaluated: its current row is ended with `endpoint_retired`, which is how a
 * reimaged computer's match moves to its new record while the old one keeps
 * its history.
 *
 * Pure: no Nest, no Prisma, no clock (now is passed in). The service
 * (mdm-correlation.service.ts) and the unit test run it.
 */
import { cleanSerial } from '../warranty/vendors';

export const MATCHES = ['exact', 'ambiguous', 'none'] as const;
export type Match = (typeof MATCHES)[number];
export const MATCHED_BY = ['entra_device_id', 'mdm_device_id', 'serial', 'manual'] as const;
export type MatchedBy = (typeof MATCHED_BY)[number];
export const REASONS = ['no_customer', 'no_identifier', 'no_device', 'several_devices', 'several_computers', 'identifier', 'serial', 'confirmed', 'dismissed'] as const;
export type Reason = (typeof REASONS)[number];
export const REVIEWS = ['pending', 'confirmed', 'dismissed'] as const;
export type Review = (typeof REVIEWS)[number];
export const ENDED_REASONS = ['rematched', 'reviewed', 'endpoint_retired', 'business_changed'] as const;
export type EndedReason = (typeof ENDED_REASONS)[number];
export const ENTRA_JOIN_TYPES = ['azure_ad', 'hybrid', 'workplace', 'none', 'unknown'] as const;
export type EntraJoinType = (typeof ENTRA_JOIN_TYPES)[number];
export const MDM_ENROLMENT_STATES = ['enrolled', 'not_enrolled', 'unknown'] as const;
export type MdmEnrolmentState = (typeof MDM_ENROLMENT_STATES)[number];

/** At most this many candidates are kept on an ambiguous decision (0229 CHECK). */
export const MAX_CANDIDATES = 10;
/** The baseline runs daily: an identity read older than this is labelled stale. */
export const IDENTITY_STALE_DAYS = 3;
/** An MDM device that has not checked in for this long is labelled stale. */
export const MDM_STALE_DAYS = 7;

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** A GUID, lower-cased, or null. */
export function guid(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim().toLowerCase();
  return GUID_RE.test(s) ? s : null;
}

export interface EndpointFacts {
  id: string;
  customerId: string | null;
  status: string;
  /** Raw, from the inventory (or the endpoint row); cleaned here. */
  serial: string | null;
  entraDeviceId: string | null;
  mdmDeviceId: string | null;
}
export interface DeviceFacts {
  id: string;
  customerId: string;
  /** Raw; cleaned here. */
  serial: string | null;
  providerDeviceId: string;
  enrollmentState: string;
  label: string | null;
}
export type PeerFacts = EndpointFacts;

export interface Decision {
  match: Match;
  matchedBy: MatchedBy | null;
  mobileDeviceId: string | null;
  targetLabel: string | null;
  serial: string | null;
  candidates: { id: string; label: string | null }[];
  candidateKey: string;
  competingEndpoints: number;
  reason: Reason;
}

const live = (e: { status: string }) => e.status !== 'ARCHIVED';

function keyOf(devices: string[], computers: string[]): string {
  return `${[...devices].sort().join(',')}|${[...computers].sort().join(',')}`;
}

function none(reason: Reason, serial: string | null): Decision {
  return { match: 'none', matchedBy: null, mobileDeviceId: null, targetLabel: null, serial, candidates: [], candidateKey: keyOf([], []), competingEndpoints: 0, reason };
}

function ambiguous(reason: Reason, serial: string | null, devs: DeviceFacts[], computers: string[]): Decision {
  return {
    match: 'ambiguous', matchedBy: null, mobileDeviceId: null, targetLabel: null, serial,
    candidates: devs.slice(0, MAX_CANDIDATES).map((d) => ({ id: d.id, label: d.label })),
    candidateKey: keyOf(devs.map((d) => d.id), computers), competingEndpoints: computers.length, reason,
  };
}

/**
 * The decision for one live computer. `devices` and `peers` may hold rows of
 * any customer; only the computer's own customer's are ever considered.
 */
export function decideMatch(ep: EndpointFacts, devices: DeviceFacts[], peers: PeerFacts[]): Decision {
  const serial = cleanSerial(ep.serial);
  if (!ep.customerId) return none('no_customer', serial);
  const own = devices.filter((d) => d.customerId === ep.customerId && d.enrollmentState !== 'unenrolled');
  const others = peers.filter((p) => p.id !== ep.id && p.customerId === ep.customerId && live(p));

  // 1. An identifier the computer reported, equal to a device's provider id.
  const ids: [MatchedBy, string][] = [];
  const entra = guid(ep.entraDeviceId), dm = guid(ep.mdmDeviceId);
  if (entra) ids.push(['entra_device_id', entra]);
  if (dm && dm !== entra) ids.push(['mdm_device_id', dm]);
  for (const [by, id] of ids) {
    const hits = own.filter((d) => guid(d.providerDeviceId) === id);
    if (!hits.length) continue;
    const rivals = others.filter((p) => guid(p.entraDeviceId) === id || guid(p.mdmDeviceId) === id).map((p) => p.id);
    if (hits.length > 1) return ambiguous('several_devices', serial, hits, rivals);
    if (rivals.length) return ambiguous('several_computers', serial, hits, rivals);
    return { match: 'exact', matchedBy: by, mobileDeviceId: hits[0].id, targetLabel: hits[0].label, serial, candidates: [], candidateKey: keyOf([hits[0].id], []), competingEndpoints: 0, reason: 'identifier' };
  }

  // 2. The cleaned serial. A placeholder is no serial.
  if (!serial) return none(ids.length ? 'no_device' : 'no_identifier', null);
  const hits = own.filter((d) => cleanSerial(d.serial) === serial);
  if (!hits.length) return none('no_device', serial);
  const rivals = others.filter((p) => cleanSerial(p.serial) === serial).map((p) => p.id);
  if (hits.length > 1) return ambiguous('several_devices', serial, hits, rivals);
  if (rivals.length) return ambiguous('several_computers', serial, hits, rivals);
  return { match: 'exact', matchedBy: 'serial', mobileDeviceId: hits[0].id, targetLabel: hits[0].label, serial, candidates: [], candidateKey: keyOf([hits[0].id], []), competingEndpoints: 0, reason: 'serial' };
}

export interface CurrentRow {
  match: string;
  mobileDeviceId: string | null;
  candidateKey: string;
  reason: string;
  review: string | null;
}

/**
 * Keep the current row (only its evaluatedAt moves) or replace it. A
 * person's answer to an ambiguous decision (confirmed or dismissed) stands
 * while the same devices and computers are in question; a new device or
 * computer reopens it.
 */
export function transition(current: CurrentRow | null, d: Decision): 'keep' | 'replace' {
  if (!current) return 'replace';
  if ((current.review === 'confirmed' || current.review === 'dismissed') && d.match === 'ambiguous') {
    return current.candidateKey === d.candidateKey ? 'keep' : 'replace';
  }
  const same = current.match === d.match && current.mobileDeviceId === d.mobileDeviceId && current.candidateKey === d.candidateKey && current.reason === d.reason;
  return same ? 'keep' : 'replace';
}

/** How old a reading is, and whether it is past its threshold. Unknown is stale. */
export function staleness(at: Date | null, now: Date, days: number): { ageSeconds: number | null; stale: boolean } {
  if (!at) return { ageSeconds: null, stale: true };
  const age = Math.max(0, Math.floor((now.getTime() - at.getTime()) / 1000));
  return { ageSeconds: age, stale: age > days * 86_400 };
}

/** The sanitised identity section of a security_baseline result (catalog.ts sanitizeIdentity). */
export interface IdentityReading {
  read: boolean;
  dsreg: { ran: boolean; exitCode: number | null; azureAdJoined: boolean | null; domainJoined: boolean | null; workplaceJoined: boolean | null; deviceId: string | null };
  mdm: { state: string; enrollmentId: string | null; provider: string | null; deviceId: string | null; count: number | null };
}

export interface IdentityColumns {
  entraDeviceId: string | null;
  entraJoinType: EntraJoinType;
  mdmEnrollmentState: MdmEnrolmentState;
  mdmEnrollmentId: string | null;
  mdmDeviceId: string | null;
  mdmProvider: string | null;
}

/**
 * The inventory columns from one reading, or null when the agent sent none
 * (an agent before 0.282): then nothing is overwritten. Unknown is never
 * "not joined" or "not enrolled": dsregcmd that did not run, or exited
 * non-zero, is unknown, and so is an enrolment registry that could not be read.
 */
export function identityColumns(r: IdentityReading | null | undefined): IdentityColumns | null {
  if (!r || r.read !== true) return null;
  const d = r.dsreg;
  let join: EntraJoinType = 'unknown';
  if (d.ran && d.exitCode === 0) {
    if (d.azureAdJoined === true && d.domainJoined === true) join = 'hybrid';
    else if (d.azureAdJoined === true) join = 'azure_ad';
    else if (d.workplaceJoined === true) join = 'workplace';
    else if (d.azureAdJoined === false) join = 'none';
  }
  const joined = join === 'azure_ad' || join === 'hybrid' || join === 'workplace';
  const m = r.mdm;
  const mdm: MdmEnrolmentState = m.state === 'set' ? 'enrolled' : m.state === 'absent' || m.state === 'nokey' ? 'not_enrolled' : 'unknown';
  const enrolled = mdm === 'enrolled';
  return {
    entraDeviceId: joined ? guid(d.deviceId) : null,
    entraJoinType: join,
    mdmEnrollmentState: mdm,
    mdmEnrollmentId: enrolled ? guid(m.enrollmentId) : null,
    mdmDeviceId: enrolled ? guid(m.deviceId) : null,
    mdmProvider: enrolled && typeof m.provider === 'string' && /^[A-Za-z0-9 ._-]{1,64}$/.test(m.provider) ? m.provider : null,
  };
}

/**
 * 0.313 (mdm.endpoint-identity-macos-linux): a Mac's own MDM enrolment, from
 * the macOS agent's `profiles status -type enrollment` (its `mdmEnrolled`
 * security fact, read since 0.145, §137). That output names no enrolment or
 * device identifier, so only the state is written and the identifiers stay
 * null; Entra registration is not read on a Mac (nothing here guesses it).
 * Null when the fact was not reported: then nothing is overwritten.
 */
export function macosIdentityColumns(facts: Readonly<Record<string, string>> | null | undefined): Pick<IdentityColumns, 'mdmEnrollmentState' | 'mdmEnrollmentId' | 'mdmDeviceId' | 'mdmProvider'> | null {
  const v = facts?.mdmEnrolled;
  if (v !== 'yes' && v !== 'no') return null;
  return { mdmEnrollmentState: v === 'yes' ? 'enrolled' : 'not_enrolled', mdmEnrollmentId: null, mdmDeviceId: null, mdmProvider: null };
}

/** A device's label for the history and the review list: its name, else its model, and its platform. */
export function deviceLabel(d: { name: string | null; model: string | null; platform: string }): string {
  const base = (d.name ?? d.model ?? 'Unnamed device').replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 80); // eslint-disable-line no-control-regex
  return `${base} (${d.platform})`;
}
