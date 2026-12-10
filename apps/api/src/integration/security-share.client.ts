/**
 * Sending a device's security snapshot to ClientSt0r (0.154, cs.security;
 * PROPOSED P17 — INTEGRATION_COORDINATION.md §5D). Not agreed by
 * ClientSt0r: nothing is offered or sent until the peer's own signed
 * capabilities document lists `security_findings_v1`.
 *
 * The event goes to the peer's events URL through signer.signedPost (the
 * integration's one outbound call site), signed as data under
 * `rem0te-security-event-v1\n`; the response must be signed by the peer over
 * our nonce and echo the event id. The body is built by security-share.ts,
 * ids and closed values only.
 */
import { CONTRACT, SECURITY_SNAPSHOT_FEATURE, SecuritySnapshotEvent, SecuritySnapshotResponse } from './contract';
import type { Peer } from './peers';
import { signedPost, signSecuritySnapshot, verifyPeerResponse } from './signer';
import { peerCapabilities } from './timeline.client';
import type { buildSecuritySnapshot } from './security-share';
import { proposedFeatureActive, proposedFeatureOn } from './proposed-features';

const TIMEOUT_MS = 15_000;
const MAX_RESPONSE = 16 * 1024;

/** Whether the peer's signed capabilities list the feature: 'yes', 'no', or why it could not be read. */
export async function peerOffersSecurity(peer: Peer): Promise<{ offered: boolean; code: string | null }> {
  // 0.189 (§179): this server's switch first, so with it off the peer is not asked.
  if (!proposedFeatureOn(SECURITY_SNAPSHOT_FEATURE) || !peer.capabilitiesUrl) return { offered: false, code: null };
  const caps = await peerCapabilities.get(peer);
  if (!caps.ok) return { offered: false, code: caps.code };
  return { offered: proposedFeatureActive(SECURITY_SNAPSHOT_FEATURE, caps.doc), code: null };
}

/**
 * 0.186 (§176, R07): `eventId` is the snapshot's stable id
 * (security-share.service.ts snapshotEventId), so the same snapshot sent
 * twice is one event to the peer.
 */
export function securitySnapshotEvent(peer: Peer, organizationId: string, body: ReturnType<typeof buildSecuritySnapshot>, eventId: string): SecuritySnapshotEvent {
  return SecuritySnapshotEvent.parse({
    contract: CONTRACT, event_id: eventId, type: 'security.snapshot', occurred_at: new Date().toISOString(),
    peer_id: peer.id, organization_id: organizationId, ...body,
  });
}

export async function sendSecuritySnapshot(peer: Peer, ev: SecuritySnapshotEvent): Promise<{ ok: boolean; status: string }> {
  // 0.189 (§179): never sent while this server has the proposal switched off, whoever calls.
  if (!proposedFeatureOn(SECURITY_SNAPSHOT_FEATURE)) return { ok: false, status: 'FEATURE_OFF' };
  let r;
  try { r = await signedPost(peer, 'events', JSON.stringify({ security_snapshot: ev, signature: signSecuritySnapshot(ev) }), TIMEOUT_MS, MAX_RESPONSE); }
  catch (e) { return { ok: false, status: e instanceof Error && e.name === 'TimeoutError' ? 'TIMEOUT' : 'UNREACHABLE' }; }
  if (r.status < 200 || r.status >= 300) return { ok: false, status: `HTTP_${r.status}` };
  if (!verifyPeerResponse(peer, r)) return { ok: false, status: 'RESPONSE_SIGNATURE_INVALID' };
  let j: unknown; try { j = JSON.parse(r.body.toString('utf8')); } catch { return { ok: false, status: 'RESPONSE_INVALID' }; }
  const p = SecuritySnapshotResponse.safeParse(j);
  if (!p.success || p.data.event_id !== ev.event_id) return { ok: false, status: 'RESPONSE_INVALID' };
  if (p.data.status !== 'accepted') return { ok: false, status: `REFUSED${p.data.error_code ? `_${p.data.error_code.replace(/[^A-Za-z0-9_]/g, '').slice(0, 48)}` : ''}` };
  return { ok: true, status: 'accepted' };
}
