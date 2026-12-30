import { createHash } from 'node:crypto';
import { canonicalJson } from '../integration/crypto';
import { redactForPeer } from '../integration/timeline';
import { byId, countsOf, type CountCell, type SnapshotMember } from './inventory-snapshot';

/**
 * 0.289 (§296, cs.billable-inventory-peer): a snapshot member in P24's peer
 * form (INTEGRATION_COORDINATION.md §12F, PROPOSED, NOT AGREED), worked out
 * from the stored member (inventory-snapshot.ts) in this one place. Pure: no
 * database, no clock, no environment.
 *
 * The stored member is 0.285's (§292) and keeps every value Rem0te recorded.
 * P24's schema (`InventorySnapshotMember` in integration/contract.ts, the
 * 0.278.1 proposal, unchanged) is narrower in five places, so the peer form
 * maps them, the same way for every member:
 *
 *   platform     `unknown` (nothing reported) is P24's `other`; the rest as stored
 *   enrolment    `retired` when the member is retired or its enrolment was
 *                revoked; `pending` when the enrolment is pending or claimed
 *                (or the computer is pending); otherwise `active` (an enrolled
 *                computer, and one enrolled before enrolment records existed)
 *   replaces     P24 names one computer: the first, in id order, of the
 *                members that name this one as `replaced_by`. Each of those
 *                still says `replaced_by` itself, so no link is lost
 *   os.caption   device-reported text: through redactForPeer, control
 *                characters dropped, at most 128 characters
 *   os.build, agent.version   kept only when they are short version words
 *                (letters, digits, `.`, `_`, `-`; at most 32), else null
 *
 * Nothing is added: no hostname, address, user, RustDesk id, serial (only
 * `serial_present`), exclusion note, price or eligibility verdict exists in
 * the stored member to be mapped. `identity` (P29) is not built on this base.
 *
 * The peer digest is the lower-case hex sha256 of ticket-rmm-v1's canonical
 * JSON (integration/crypto.ts canonicalJson: keys sorted, no whitespace) of
 * the array of peer-form members ordered by `rem0te_endpoint_id` in code-unit
 * order: what a peer re-computes from the pages it read with the contract's
 * own canonicalisation. The peer counts are countsOf over the peer-form
 * members. Both are written with the snapshot (InventorySnapshotsService.take)
 * and never change; a change to anything in this file is a new
 * PEER_FORM_VERSION, so `rule_version` says which mapping a digest covers.
 */
export const PEER_FORM_VERSION = 'p24-1';

export type PeerPlatform = 'windows' | 'macos' | 'linux' | 'other';
export interface PeerMember {
  rem0te_endpoint_id: string;
  site_id: string | null;
  platform: PeerPlatform;
  os: { caption: string | null; build: string | null };
  device_class: string;
  agent: { type: 'signed' | 'standard' | 'none'; version: string | null };
  enrolment: 'active' | 'pending' | 'retired';
  connectivity: SnapshotMember['connectivity'];
  inventory_state: SnapshotMember['inventory_state'];
  last_check_in_at: string | null;
  retired_at: string | null;
  retired_reason: 'archived' | 'decommissioned' | 'replaced' | 'agent_removed' | null;
  replaced_by: string | null;
  replaces: string | null;
  exclusion: string;
  serial_present: boolean;
}

const RETIRED_REASONS = new Set(['archived', 'decommissioned', 'replaced', 'agent_removed']);
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g;
const WORD = /^[A-Za-z0-9._-]{1,32}$/;

const captionOf = (s: string | null) => {
  if (!s) return null;
  const t = redactForPeer(s).text.replace(CONTROL, ' ').replace(/\s+/g, ' ').trim().slice(0, 128).trim();
  return t.length ? t : null;
};
const wordOf = (s: string | null) => (s && WORD.test(s) ? s : null);

/** P24's rule_version for a snapshot: the counting rules it was taken with, then this mapping. */
export const peerRuleVersion = (ruleVersion: number) => `${ruleVersion}.${PEER_FORM_VERSION}`;

/** One stored member in P24's peer form, keys in P24's order. */
export function peerMemberOf(m: SnapshotMember): PeerMember {
  const enrolment: PeerMember['enrolment'] = m.inventory_state === 'retired' || m.enrolment === 'revoked'
    ? 'retired'
    : m.enrolment === 'pending' || m.enrolment === 'claimed' || m.inventory_state === 'pending' ? 'pending' : 'active';
  return {
    rem0te_endpoint_id: m.rem0te_endpoint_id,
    site_id: m.site_id ?? null,
    platform: m.platform === 'unknown' ? 'other' : m.platform,
    os: { caption: captionOf(m.os?.caption ?? null), build: wordOf(m.os?.build ?? null) },
    device_class: m.device_class,
    agent: { type: m.agent.type, version: wordOf(m.agent?.version ?? null) },
    enrolment,
    connectivity: m.connectivity,
    inventory_state: m.inventory_state,
    last_check_in_at: m.last_check_in_at ?? null,
    retired_at: m.retired_at ?? null,
    retired_reason: m.retired_reason && RETIRED_REASONS.has(m.retired_reason) ? (m.retired_reason as PeerMember['retired_reason']) : null,
    replaced_by: m.replaced_by ?? null,
    replaces: [...(m.replaces ?? [])].sort(byId)[0] ?? null,
    exclusion: m.exclusion,
    serial_present: !!m.serial_present,
  };
}

/** sha256 (lower-case hex) of the canonical JSON of the peer-form members in id order. */
export function peerDigestOf(members: readonly PeerMember[]): string {
  const list = [...members].sort((a, b) => byId(a.rem0te_endpoint_id, b.rem0te_endpoint_id));
  return createHash('sha256').update(canonicalJson(list), 'utf8').digest('hex');
}

/** Counts by inventory state × device class × platform × excluded over the peer-form members. */
export function peerCountsOf(members: readonly PeerMember[]): CountCell[] {
  return countsOf(members as unknown as SnapshotMember[]);
}

/** Both, from stored members: what take() writes and what a read of an older snapshot works out. */
export function peerFormOf(members: readonly SnapshotMember[]) {
  const peer = members.map(peerMemberOf);
  return { digest: peerDigestOf(peer), counts: peerCountsOf(peer) };
}
