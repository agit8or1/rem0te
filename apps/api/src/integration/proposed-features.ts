/**
 * 0.189 (§179): ClientSt0r features that are PROPOSED and not shipped by
 * both peers are off on this server until an operator switches each one on.
 *
 * Rem0te built its half of three contract proposals ahead of ClientSt0r
 * (INTEGRATION_COORDINATION.md §5A, §5C, §5D):
 *
 *   device_timeline_v1        P11–P12, a device summary through the gateway
 *   ticket_create_request_v1  P16, "Create ticket" in ClientSt0r
 *   security_findings_v1      P17, a device's security summary
 *   device_identity_v1        P29 (0.282, §289), device-read identifiers in the P10 summary
 *   inventory_snapshots_v1    P24 (0.289, §296), signed inventory snapshots ClientSt0r reads
 *   actions_r8_v1             P25 (0.293, §300), six more catalog actions proposable, with action_schemas
 *   alert_events_r5           P13/P26 (0.294, §301), the revision 5 alert kinds and evidence; also
 *                             needs the peer's signed `contract_revision` of 5 or more
 *   ticket_state_v1           P27 (0.295, §302), ClientSt0r's ticket state on an alert, as a view
 *   proposal_events_v1        P28 (0.295, §302), action-proposal status as signed events
 *   period_summary_v1         P32 (0.296, §303), period summaries and device change history ClientSt0r reads
 *   summary_assets_v1         P33 (0.296, §303), hardware, warranty, backup and protection in the P10 summary
 *
 * Until 0.189 each was gated on one thing only: the peer's signed
 * capabilities document listing it. A peer that advertised a proposal
 * before ClientSt0r agreed it (a test peer, a ClientSt0r build that read
 * `proposed/`, a misconfigured pairing) switched Rem0te's sending on with
 * no decision on Rem0te's side. ClientSt0r's own position (2026-12-10) is
 * that it keeps P17 inactive and wants a per-pairing opt-in, off by
 * default. So a proposed feature is active only when BOTH:
 *
 *   1. this server's switch names it: `CLIENTST0R_PROPOSED_FEATURES`, a
 *      comma-separated list of exact names from PROPOSED_FEATURES (absent,
 *      empty or any other word is off); and
 *   2. the peer's signed capabilities document lists it.
 *
 * The switch is checked first, so with it off the peer is not even asked for
 * its capabilities. An unknown name in the switch or in the peer's document
 * changes nothing. This module is pure: it reads only the environment object
 * it is handed (process.env by default) and imports nothing.
 *
 * It is not a console setting, as MSA_GRANTS is not: switching a proposal on
 * is a deployment decision taken once both sides ship it.
 */

export const PROPOSED_FEATURES = ['device_timeline_v1', 'ticket_create_request_v1', 'security_findings_v1', 'device_identity_v1', 'inventory_snapshots_v1', 'actions_r8_v1', 'alert_events_r5', 'ticket_state_v1', 'proposal_events_v1', 'period_summary_v1', 'summary_assets_v1'] as const;
export type ProposedFeature = (typeof PROPOSED_FEATURES)[number];

/** The one environment variable that switches a proposed feature on. */
export const PROPOSED_FEATURES_ENV = 'CLIENTST0R_PROPOSED_FEATURES';

type Env = Record<string, string | undefined>;

/** The proposed features this server's switch names; anything not in PROPOSED_FEATURES is ignored. */
export function switchedOnFeatures(env: Env = process.env): ProposedFeature[] {
  const raw = env[PROPOSED_FEATURES_ENV];
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 512) return [];
  const named = new Set(raw.split(',').map((s) => s.trim()));
  return PROPOSED_FEATURES.filter((f) => named.has(f));
}

/** Whether this server has switched the proposed feature on. */
export function proposedFeatureOn(feature: ProposedFeature, env: Env = process.env): boolean {
  return switchedOnFeatures(env).includes(feature);
}

/** The parts of a peer's signed capabilities document a feature is read from. */
export interface PeerFeatureDoc {
  inference_tasks?: { task: string }[];
  features?: string[];
}

/**
 * The whole rule: the server's switch AND the peer's signed document. The
 * timeline is an inference task (it is listed in `inference_tasks`); the
 * others are `features`. Anything the peer lists that is not one of these
 * eleven is never read here.
 */
export function proposedFeatureActive(feature: ProposedFeature, doc: PeerFeatureDoc | null | undefined, env: Env = process.env): boolean {
  if (!proposedFeatureOn(feature, env) || !doc) return false;
  if (feature === 'device_timeline_v1') return (doc.inference_tasks ?? []).some((t) => t.task === feature);
  return (doc.features ?? []).includes(feature);
}

/** What the console says while the switch is off. */
export function switchedOffMessage(feature: ProposedFeature): string {
  return `${feature} is a proposed ClientSt0r feature, and it is switched off on this server (${PROPOSED_FEATURES_ENV}). It stays off until both Rem0te and ClientSt0r ship it.`;
}
