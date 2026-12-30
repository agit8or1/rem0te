/**
 * 0.296 (§303): whether PROPOSED P32 (`period_summary_v1`, period summaries
 * and device change history, INTEGRATION_COORDINATION.md §12N) or P33
 * (`summary_assets_v1`, hardware, warranty, backup and protection in the P10
 * summary, §12O) is active for one peer. P19's double opt-in and nothing
 * else (proposed-features.ts):
 *
 *   1. this server's switch, CLIENTST0R_PROPOSED_FEATURES, names it — checked
 *      first, so with it off the peer is not even asked; then
 *   2. the peer's signed capabilities document (P12, through the one shared
 *      cache, timeline.client.ts) lists it in `features`.
 *
 * Anything else (no capabilitiesUrl, a document that cannot be read or does
 * not list it) is off. Unknown is never on. P32's routes, P33's groups in the
 * summary and rem0te's own `/capabilities` all ask here.
 */
import { PERIOD_SUMMARY_FEATURE, SUMMARY_ASSETS_FEATURE } from './contract';
import type { Peer } from './peers';
import { proposedFeatureActive, proposedFeatureOn } from './proposed-features';
import { peerCapabilities } from './timeline.client';

export type SummaryFeature = typeof PERIOD_SUMMARY_FEATURE | typeof SUMMARY_ASSETS_FEATURE;

export async function summaryFeatureActive(feature: SummaryFeature, peer: Peer): Promise<boolean> {
  if (!proposedFeatureOn(feature) || !peer.capabilitiesUrl) return false;
  const caps = await peerCapabilities.get(peer);
  if (!caps.ok) return false;
  return proposedFeatureActive(feature, caps.doc);
}

/** The two, in a fixed order, that are active for this peer: what `/capabilities` names in `proposed_features`. */
export async function servedSummaryFeatures(peer: Peer): Promise<SummaryFeature[]> {
  const out: SummaryFeature[] = [];
  for (const f of [PERIOD_SUMMARY_FEATURE, SUMMARY_ASSETS_FEATURE] as const) if (await summaryFeatureActive(f, peer)) out.push(f);
  return out;
}
