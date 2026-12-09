/**
 * Vulnerability exceptions: an accepted risk on one CVE (0.143,
 * sec.vuln-exceptions, §135; docs/vulnerabilities.md). The rules of §117's
 * security exceptions (exceptions.ts), applied to an exposure:
 *
 *   1. **Only a current exposure can be excepted**: a fresh Windows Update
 *      scan naming the CVE, or a decided build match. Unknown needs
 *      evidence, not acceptance.
 *   2. **It holds only on the evidence it was granted against**: the
 *      fingerprint of the CVE, where the exposure came from (Windows Update
 *      or a build match) and the updates that fix it. A group or customer
 *      exception holds on each computer whose evidence is the same.
 *   3. **It always expires**, 1 to 365 days after it is granted.
 *   4. **A known-exploited CVE needs an explicit acknowledgement**: when the
 *      CVE is in the CISA KEV catalogue, or when that cannot be told (the KEV
 *      feed off or not fresh), the request must say so. An exception granted
 *      without one stops holding, and is ended, once the CVE is listed.
 *   5. **An excepted exposure is still an exposure.** It is counted as
 *      exposed and shown as "Risk accepted until …", never as not exposed.
 *
 * Pure: it imports node:crypto and ./exceptions (itself pure), reads no
 * clock (`now` is passed in) and touches no database.
 */
import { createHash } from 'node:crypto';
import { SCOPE_RANK, type ScopeKind } from './exceptions';

export const VULN_SOURCES = ['windows_update', 'build_match'] as const;
export type VulnSource = (typeof VULN_SOURCES)[number];
export const VULN_END_REASONS = ['revoked', 'expired', 'evidence_changed', 'kev_listed'] as const;
export type VulnEndReason = (typeof VULN_END_REASONS)[number];
/** Whether the CVE was in the KEV catalogue when the exception was granted: listed, not listed, or not known (the feed off or not fresh). */
export const KEV_STATUSES = ['listed', 'not_listed', 'unknown'] as const;
export type KevStatus = (typeof KEV_STATUSES)[number];

export const VULN_FINGERPRINT_PREFIX = 'rem0te-vuln-exception-v1\n';

/** The evidence fingerprint: the CVE, its source and the fixing updates (sorted, once each). Nothing about which computer. */
export function vulnFingerprint(cve: string, source: VulnSource, kbs: readonly (string | null)[]): string {
  const k = [...new Set(kbs.filter((x): x is string => typeof x === 'string' && x.length > 0))].sort();
  return createHash('sha256').update(VULN_FINGERPRINT_PREFIX + JSON.stringify({ cve, source, kbs: k })).digest('hex');
}

/** Whether a grant must carry `acknowledgeKev: true`: a listed CVE, or one whose KEV status cannot be told. */
export function kevAckRequired(kev: KevStatus): boolean {
  return kev !== 'not_listed';
}

export interface VulnExceptionFacts {
  id: string;
  customerId: string;
  cveId: string;
  source: VulnSource | string;
  scopeKind: ScopeKind | string;
  endpointId: string | null;
  groupId: string | null;
  fingerprint: string;
  kevAcknowledged: boolean;
  expiresAt: number;
  createdAt: number;
  endedAt: number | null;
}

/** One computer's current, decided exposure to one CVE from one source. */
export interface VulnEvidence {
  endpointId: string;
  customerId: string;
  cveId: string;
  source: VulnSource;
  fingerprint: string;
  groupIds: readonly string[];
}

export type VulnStanding = 'holds' | 'ended' | 'expired' | 'other_cve' | 'other_source' | 'out_of_scope' | 'evidence_changed' | 'kev_unacknowledged';

function inScope(e: Pick<VulnExceptionFacts, 'customerId' | 'scopeKind' | 'endpointId' | 'groupId'>, v: Pick<VulnEvidence, 'customerId' | 'endpointId' | 'groupIds'>): boolean {
  if (e.customerId !== v.customerId) return false;
  if (e.scopeKind === 'endpoint') return e.endpointId !== null && e.endpointId === v.endpointId;
  if (e.scopeKind === 'group') return e.groupId !== null && v.groupIds.includes(e.groupId);
  if (e.scopeKind === 'customer') return e.endpointId === null && e.groupId === null;
  return false;
}

/**
 * Where an exception stands against one computer's current exposure, in
 * this order: ended, expired, another CVE, another source, out of scope, a
 * different fingerprint, a now-listed KEV CVE never acknowledged; otherwise
 * it holds. `kev` is the CVE's KEV status now.
 */
export function vulnStanding(e: VulnExceptionFacts, v: VulnEvidence, kev: KevStatus, now: number): VulnStanding {
  if (e.endedAt !== null) return 'ended';
  if (!Number.isFinite(e.expiresAt) || e.expiresAt <= now) return 'expired';
  if (e.cveId !== v.cveId) return 'other_cve';
  if (e.source !== v.source) return 'other_source';
  if (!inScope(e, v)) return 'out_of_scope';
  if (e.fingerprint !== v.fingerprint) return 'evidence_changed';
  if (kev === 'listed' && !e.kevAcknowledged) return 'kev_unacknowledged';
  return 'holds';
}

/** The one exception shown for an exposure when several hold: the narrowest scope, then the latest expiry, then the earliest, then the id. */
export function pickVulnException<E extends VulnExceptionFacts>(list: readonly E[], v: VulnEvidence, kev: KevStatus, now: number): E | null {
  const holding = list.filter((e) => vulnStanding(e, v, kev, now) === 'holds');
  if (!holding.length) return null;
  const rank = (e: E) => SCOPE_RANK[e.scopeKind as ScopeKind] ?? 99;
  return [...holding].sort((a, b) => rank(a) - rank(b) || b.expiresAt - a.expiresAt || a.createdAt - b.createdAt || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))[0];
}

/**
 * What the server should end an open exception with now, or null:
 *   - `expired` once the expiry has passed;
 *   - `kev_listed` once the CVE is in the KEV catalogue and the grant did
 *     not acknowledge it;
 *   - `evidence_changed` for a one-computer exception whose computer's
 *     decided evidence now differs: `current` is that computer's evidence
 *     for this CVE and source, `'absent'` when a decided source no longer
 *     names it (fixed), or null when nothing is decided (unknown, stale,
 *     the feed off) — which ends nothing.
 * A group or customer exception is never ended by one computer's evidence.
 */
export function vulnEndingFor(e: VulnExceptionFacts, current: VulnEvidence | 'absent' | null, kev: KevStatus, now: number): Exclude<VulnEndReason, 'revoked'> | null {
  if (e.endedAt !== null) return null;
  if (!Number.isFinite(e.expiresAt) || e.expiresAt <= now) return 'expired';
  if (kev === 'listed' && !e.kevAcknowledged) return 'kev_listed';
  if (e.scopeKind !== 'endpoint' || current === null) return null;
  if (current === 'absent') return 'evidence_changed';
  if (current.endpointId !== e.endpointId || current.customerId !== e.customerId || current.cveId !== e.cveId || current.source !== e.source) return null;
  return current.fingerprint === e.fingerprint ? null : 'evidence_changed';
}

export type VulnExceptionState = 'active' | 'expired' | 'ended';
export function vulnExceptionState(e: Pick<VulnExceptionFacts, 'endedAt' | 'expiresAt'>, now: number): VulnExceptionState {
  if (e.endedAt !== null) return 'ended';
  return e.expiresAt <= now ? 'expired' : 'active';
}
