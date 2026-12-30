/**
 * 0.295 (§302, cs.ticket-status-r9): PROPOSED P27 (`ticket_state_v1`,
 * INTEGRATION_COORDINATION.md §12I, answers ClientSt0r's R9). NOT AGREED by
 * ClientSt0r: built, switched off.
 *
 * ClientSt0r may say what state its ticket for a rem0te alert is in (open,
 * acknowledged, resolved, closed) on the existing ticket-link route. rem0te
 * stores it on the alert as a VIEW and shows it; it never acknowledges,
 * resolves or suppresses the alert, never marks a computer healthy, and sends
 * no event because of it — the same rule as Agit8or Connect's ticket status
 * (ConnectTicketLink, §277). A newer `state_at` wins; an older one is ignored.
 */
import type { Peer } from './peers';
import { proposedFeatureActive, proposedFeatureOn } from './proposed-features';
import { peerCapabilities } from './timeline.client';

export const TICKET_STATE_FEATURE = 'ticket_state_v1' as const;
export const TICKET_STATES = ['open', 'acknowledged', 'resolved', 'closed'] as const;
/** A state_at more than this ahead of the server is refused (it would pin the view against every later state). */
export const TICKET_STATE_FUTURE_SKEW_MS = 5 * 60_000;

/** P19: this server's switch first (the peer is not asked while it is off), then the peer's signed features. False on any doubt. */
export async function ticketStateOffered(peer: Peer): Promise<boolean> {
  if (!proposedFeatureOn(TICKET_STATE_FEATURE) || !peer.capabilitiesUrl) return false;
  const caps = await peerCapabilities.get(peer);
  return caps.ok && proposedFeatureActive(TICKET_STATE_FEATURE, caps.doc);
}
