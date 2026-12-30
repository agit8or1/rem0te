/**
 * 0.294 (§301, cs.revision5-events, cs.alert-evidence-peer): the alert kinds
 * and evidence of PROPOSED revision 5 (P13, P26; INTEGRATION_COORDINATION.md
 * §5B and §12H). NOT AGREED by ClientSt0r: built, switched off.
 *
 * P13's rule, kept exactly: a revision 5 event goes only to a peer that has
 * declared it implements revision 5, never to an older one — not as an extra
 * enum value, not as an extra field, not as a new event type on the existing
 * feed. Here a peer is a revision 5 peer only when ALL of:
 *
 *   1. this server's switch names `alert_events_r5` (CLIENTST0R_PROPOSED_FEATURES,
 *      P19; checked first, so with it off the peer is not even asked);
 *   2. the peer's signed capabilities document (P12) lists `alert_events_r5`
 *      in `features` (P19's second half); and
 *   3. the same document declares `contract_revision` of 5 or more (P13).
 *
 * A revision 5 event has its own per-(peer, organization) sequence
 * (IntegrationOrgMapping.lastAlertR5Sequence), so an older peer's revision 3
 * feed has no gap, and it carries P26's `evidence`, `observed_at`,
 * `freshness`, `recovery` and `maintenance` — which nothing at revision 3
 * does. The revision 3 path, its kinds and its sequence are unchanged, and
 * `CONTRACT_REVISION` stays 3: rem0te reports 5 only once P14 and P15 are
 * built and both sides agree (§5B).
 */
import type { Prisma } from '@prisma/client';
import { ALERT_KINDS_R5_ONLY, AlertR5 } from './contract';
import type { Peer } from './peers';
import { proposedFeatureActive, proposedFeatureOn, type PeerFeatureDoc } from './proposed-features';
import { peerCapabilities } from './timeline.client';
import { redactForPeer } from './timeline';
import { evidenceOf, freshnessNow, recoveryOf } from '../monitoring/evidence';

export const ALERT_R5_FEATURE = 'alert_events_r5' as const;
export const ALERT_R5_REVISION = 5 as const;

/** The eleven kinds only revision 5 carries (AGENT_SILENT, DRIVE_FREE, … SECURITY_POLICY_DRIFT). */
export const R5_ONLY_KINDS: ReadonlySet<string> = new Set(ALERT_KINDS_R5_ONLY);

/**
 * A kind this server may carry at revision 5 at all: one of the eleven, and
 * the switch names `alert_events_r5`. Which peer gets it is revision5Offered's.
 */
export function revision5Kind(kind: string, env: Record<string, string | undefined> = process.env): boolean {
  return R5_ONLY_KINDS.has(kind) && proposedFeatureOn(ALERT_R5_FEATURE, env);
}

/** A capabilities document that declares revision 5 or later (P13's declaration). */
export function revision5Declared(doc: (PeerFeatureDoc & { contract_revision?: number }) | null | undefined): boolean {
  return !!doc && typeof doc.contract_revision === 'number' && Number.isInteger(doc.contract_revision) && doc.contract_revision >= ALERT_R5_REVISION;
}

/** The whole rule, pure: the switch, the peer's signed feature, and its declared revision. */
export function revision5Active(doc: (PeerFeatureDoc & { contract_revision?: number }) | null | undefined, env: Record<string, string | undefined> = process.env): boolean {
  return proposedFeatureActive(ALERT_R5_FEATURE, doc, env) && revision5Declared(doc);
}

/**
 * Whether this peer is a revision 5 peer now. `unknown` when the switch is on
 * and the peer's document could not be read (unreachable, unsigned, breaker
 * open): the caller keeps the event owed and retries, rather than deciding
 * either way on a failure. `no` without asking when the switch is off.
 */
export async function revision5Offered(peer: Peer): Promise<'yes' | 'no' | 'unknown'> {
  if (!proposedFeatureOn(ALERT_R5_FEATURE) || !peer.capabilitiesUrl) return 'no';
  const caps = await peerCapabilities.get(peer);
  if (!caps.ok) return 'unknown';
  return revision5Active(caps.doc) ? 'yes' : 'no';
}

/** The revision 3 view (toContractAlert); AlertR5.parse below checks every field. */
type R3View = Record<string, unknown>;
type Held = Pick<Prisma.MonitorAlertGetPayload<object>, 'detail' | 'lastSeenAt' | 'suppressed' | 'notifyFrom'>;

/**
 * P26's alert: the revision 3 view plus the evidence the monitor recorded
 * (0.281, monitoring/evidence.ts — P26's names, so this is a mapping), its
 * freshness now, the recovery observation and the maintenance hold. The
 * subject is the monitor's own (a volume, an allowlisted service) and still
 * passes redactForPeer; `source`, `stale_after` and `basis` stay local.
 * Parsed, so nothing the proposed schema would refuse is ever signed.
 */
export function toContractAlertR5(view: R3View, a: Held, now: Date = new Date()) {
  const e = evidenceOf(a.detail);
  const r = recoveryOf(a.detail);
  return AlertR5.parse({
    ...view,
    evidence: e ? {
      metric: e.metric, value: e.value, threshold: e.threshold, unit: e.unit,
      subject: e.subject === null ? null : redactForPeer(e.subject).text.slice(0, 128) || null,
    } : null,
    observed_at: e ? e.observed_at : a.lastSeenAt.toISOString(),
    // No evidence (an alert raised before 0.281) is never claimed fresh.
    freshness: e ? freshnessNow(e, now) : 'stale',
    recovery: r ? { observed_at: r.observed_at, value: r.value, by: r.by } : null,
    maintenance: { held: a.suppressed, until: a.suppressed ? a.notifyFrom.toISOString() : null },
  });
}
