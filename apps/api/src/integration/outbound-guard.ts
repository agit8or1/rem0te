import { createHash } from 'node:crypto';

/**
 * 0.186 (§176, R07): the decision made immediately before anything leaves
 * rem0te for a ClientSt0r peer, and before every retry of it.
 *
 * A send was authorized when it was asked for or queued. By the time it goes
 * (a retry minutes later, a delivery loop, a second after a slow capability
 * read) the peer may have been removed from the peers file, the customer's
 * organization mapping revoked or pointed elsewhere, the device moved to
 * another customer, an `integration` pause put on, or the person who asked
 * may have lost the permission. Every one of those is checked again, here,
 * from the database, right before the call:
 *
 *   - hold: a pause. Nothing is sent and no attempt is spent; it goes when
 *     the pause is lifted (or expires on its own clock).
 *   - withhold: anything else. It is never sent, never retried, and the
 *     worker records INTEGRATION_EVENT_WITHHELD (ids and this code only).
 *
 * A peer answering 401 or 403 has refused the sender as unauthorized. That
 * is permanent: retrying it as if it were transient hammers a peer that has
 * said no, so it is withheld too (PERMANENT_REFUSAL).
 *
 * Pure: no imports, no clock, no database. The callers read the facts.
 */

export const WITHHELD_REASONS = [
  'PEER_REMOVED', 'NOT_MAPPED', 'MAPPING_CHANGED', 'DEVICE_MOVED', 'REQUESTER_REVOKED', 'PEER_REFUSED_UNAUTHORIZED',
] as const;
export type WithheldReason = (typeof WITHHELD_REASONS)[number];

/** HTTP statuses that mean "you are not authorized": never retried. */
export const PERMANENT_REFUSAL_STATUSES: readonly number[] = [401, 403];
export const isPermanentRefusal = (status: number) => PERMANENT_REFUSAL_STATUSES.includes(status);

export interface OutboundFacts {
  /** The peer is still in the loaded peers file. */
  peerConfigured: boolean;
  /** The customer the (peer, organization) mapping names now; null when revoked or absent. */
  mappingCustomerId: string | null;
  /** The customer the send was authorized for. */
  expectedCustomerId: string;
  /**
   * The customer the device belongs to now. `undefined` when the send names
   * no device; null when the device is gone or has no customer.
   */
  deviceCustomerId?: string | null;
  /** The requester still holds what the send needs on that device (undefined: not a person's send). */
  requesterAllowed?: boolean;
  /** An `integration` pause covers the customer. */
  paused: boolean;
}

export type OutboundDecision =
  | { action: 'send' }
  | { action: 'hold'; reason: 'CONTAINED' }
  | { action: 'withhold'; reason: WithheldReason };

/** Order matters only for which reason is recorded; any failure stops the send. */
export function outboundDecision(f: OutboundFacts): OutboundDecision {
  if (!f.peerConfigured) return { action: 'withhold', reason: 'PEER_REMOVED' };
  if (f.mappingCustomerId === null) return { action: 'withhold', reason: 'NOT_MAPPED' };
  if (f.mappingCustomerId !== f.expectedCustomerId) return { action: 'withhold', reason: 'MAPPING_CHANGED' };
  if (f.deviceCustomerId !== undefined && f.deviceCustomerId !== f.expectedCustomerId) return { action: 'withhold', reason: 'DEVICE_MOVED' };
  if (f.requesterAllowed === false) return { action: 'withhold', reason: 'REQUESTER_REVOKED' };
  if (f.paused) return { action: 'hold', reason: 'CONTAINED' };
  return { action: 'send' };
}

/**
 * A stable event id for a security snapshot (R07 idempotency): the same
 * snapshot of the same device, for the same peer and organization, always
 * has the same id, so a resend after a lost answer is one event to the peer
 * (which de-duplicates by event_id), never two. Shaped as a UUID (version 5
 * nibble, RFC 4122 variant) because the contract's event_id is a UUID.
 * `digestHex` is a SHA-256 the caller computed over those inputs.
 */
export function stableEventId(digestHex: string): string {
  if (!/^[0-9a-f]{64}$/.test(digestHex)) throw new Error('stableEventId: expected a SHA-256 hex digest');
  const h = digestHex.slice(0, 32).split('');
  h[12] = '5';
  h[16] = ((parseInt(h[16], 16) & 0x3) | 0x8).toString(16);
  const s = h.join('');
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20, 32)}`;
}

/** stableEventId over a SHA-256 of a label and its parts, one per line. */
export function stableEventIdOf(label: string, parts: readonly string[]): string {
  return stableEventId(createHash('sha256').update([label, ...parts].join('\n')).digest('hex'));
}
