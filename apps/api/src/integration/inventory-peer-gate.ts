/**
 * 0.289 (§296): whether PROPOSED P24 (`inventory_snapshots_v1`, signed
 * inventory snapshots, INTEGRATION_COORDINATION.md §12F) is active for one
 * peer. P19's double opt-in and nothing else (proposed-features.ts):
 *
 *   1. this server's switch, CLIENTST0R_PROPOSED_FEATURES, names it — checked
 *      first, so with it off the peer is not even asked; then
 *   2. the peer's signed capabilities document (P12, through the one shared
 *      cache, timeline.client.ts) lists it in `features`.
 *
 * Anything else (no capabilitiesUrl, a document that cannot be read or does
 * not list it) is off. Unknown is never on. The API's routes, rem0te's own
 * `/capabilities`, the event writer and the worker's delivery all ask here.
 */
import { INVENTORY_SNAPSHOTS_FEATURE } from './contract';
import type { Peer } from './peers';
import { proposedFeatureActive, proposedFeatureOn } from './proposed-features';
import { peerCapabilities } from './timeline.client';

export async function inventoryFeatureActive(peer: Peer): Promise<{ active: boolean; code: string | null }> {
  if (!proposedFeatureOn(INVENTORY_SNAPSHOTS_FEATURE) || !peer.capabilitiesUrl) return { active: false, code: null };
  const caps = await peerCapabilities.get(peer);
  if (!caps.ok) return { active: false, code: caps.code };
  return { active: proposedFeatureActive(INVENTORY_SNAPSHOTS_FEATURE, caps.doc), code: null };
}
