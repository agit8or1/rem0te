import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { activePause, pauseMessage } from '../containment/pause';
import { InventorySnapshotsService } from '../inventory/inventory-snapshots.service';
import { canonicalCounts, memberFromRow } from '../inventory/inventory-snapshot';
import { peerFormOf, peerMemberOf, peerRuleVersion } from '../inventory/peer-form';
import type { z } from 'zod';
import {
  CONTRACT, INVENTORY_READ_SCOPE, InventorySnapshotEvent, InventorySnapshotList, InventorySnapshotPage, InventorySnapshotSummary,
} from './contract';
import { DelegationService } from './delegation.service';
import { E, IntegrationError } from './errors';
import { inventoryFeatureActive } from './inventory-peer-gate';
import { stableEventIdOf } from './outbound-guard';
import { loadTrust, type Peer } from './peers';
import { signInventoryEvent } from './signer';

/** P24: members per page. */
export const PEER_MEMBER_PAGE = 500;
/** P24: snapshots per list page (the schema's maximum). */
export const PEER_LIST_PAGE = 100;
/** Events per gap-fill read. */
export const PEER_EVENT_PAGE = 100;

/**
 * Smaller pages for a test stack only (NODE_ENV=test), so a suite pages
 * through a hundred members; never read otherwise, and never above P24's 500.
 */
function memberPage(): number {
  if (process.env.NODE_ENV !== 'test') return PEER_MEMBER_PAGE;
  const n = Number(process.env.INTEGRATION_INVENTORY_PAGE_TEST ?? '');
  return Number.isInteger(n) && n >= 1 && n <= PEER_MEMBER_PAGE ? n : PEER_MEMBER_PAGE;
}

const ORG_RE = /^[A-Za-z0-9._:@-]{1,128}$/;
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const MEMBER_ID_RE = /^[a-z0-9]{1,64}$/;
type Summary = z.infer<typeof InventorySnapshotSummary>;
const notFound = (what: string) => new IntegrationError(404, 'NOT_FOUND', what);

type SnapshotRow = {
  id: string; customerId: string; takenAt: Date; trigger: string; ruleVersion: number; staleAfterDays: number;
  memberCount: number; peerDigest: string | null; peerCounts: unknown;
};
const SUMMARY_SELECT = {
  id: true, customerId: true, takenAt: true, trigger: true, ruleVersion: true, staleAfterDays: true, memberCount: true, peerDigest: true, peerCounts: true,
} as const;

/**
 * 0.289 (§296, cs.billable-inventory-peer): rem0te's side of PROPOSED P24 —
 * signed managed-device inventory snapshots for ClientSt0r
 * (INTEGRATION_COORDINATION.md §12F; NOT AGREED). Built behind P19 and
 * nothing else: every route answers 404 and nothing is written or sent unless
 * inventoryFeatureActive(peer) says both switches are on.
 *
 * Reads (GET /api/integration/v1/inventory/…), in this order:
 *
 *   1. the gate (before anything is consumed or read);
 *   2. the delegation token: scope `inventory:read`, single use, its `org`
 *      equal to the `organization_id` asked for;
 *   3. the organization: mapped to THIS peer and not revoked, so the business
 *      read is exactly the peer's mapped business; the delegated technician
 *      re-checked now (DelegationService.requireActor, never a Platform
 *      Admin);
 *   4. the whole business: a snapshot covers every computer of it, so the
 *      technician must see all of it with computers:view
 *      (InventorySnapshotsService.wholeCustomer, the console's own rule);
 *   5. no `integration` pause on the business: under containment nothing
 *      leaves for a peer.
 *
 * A snapshot of another business is 404, indistinguishable from none. What
 * is served is the stored snapshot in P24's peer form (inventory/peer-form.ts),
 * parsed against the proposed schema before it is signed: no name, hostname,
 * address, user, serial, RustDesk id, secret, price or eligibility verdict.
 * The controller signs each response body `rem0te-http-resp-v1` over the
 * request's nonce with rem0te's integration key.
 *
 * The event: after a snapshot is committed (InventorySnapshotsService.onTaken),
 * one signed `inventory.snapshot_taken` per live mapping of its business
 * whose peer has the feature active, on that organization's own sequence,
 * written once (unique per snapshot), signed under
 * `rem0te-inventory-event-v1\n`; the worker delivers it to the peer's events
 * URL and GET …/inventory/events?after= fills any gap.
 */
@Injectable()
export class InventoryPeerService implements OnModuleInit {
  private readonly logger = new Logger('InventoryPeer');

  constructor(
    private readonly prisma: PrismaService,
    private readonly delegation: DelegationService,
    private readonly snapshots: InventorySnapshotsService,
  ) {}

  onModuleInit() {
    this.snapshots.onTaken((id, customerId) => this.emit(id, customerId));
  }

  // ── The gate and the caller ──────────────────────────────────────────────

  /** Whether the feature is active for this peer (both switches). */
  async active(peer: Peer): Promise<boolean> {
    return (await inventoryFeatureActive(peer)).active;
  }

  private async authorize(peer: Peer, org: string | undefined, token: string | undefined) {
    if (!(await this.active(peer))) throw notFound('Not found');
    const claims = this.delegation.verifyToken(peer, token, INVENTORY_READ_SCOPE);
    await this.delegation.consumeReadToken(peer, claims);
    if (!org || !ORG_RE.test(org)) throw E.invalid('organization_id is required');
    if (org !== claims.org) throw E.forbidden('organization_id does not match the delegation token');
    const m = await this.prisma.integrationOrgMapping.findUnique({ where: { peerId_externalOrgId: { peerId: peer.id, externalOrgId: org } } });
    if (!m || m.revokedAt) throw E.forbidden('Organization is not mapped');
    const who = await this.delegation.requireActor(peer.id, claims);
    if (who.customerId !== m.customerId) throw E.forbidden('Organization is not mapped');
    if (!this.snapshots.wholeCustomer(who.actor, m.customerId)) {
      throw new IntegrationError(403, 'WHOLE_CUSTOMER_REQUIRED', 'Inventory snapshots cover every computer of the business; the technician must see all of them with computers:view');
    }
    const pause = await activePause(this.prisma, 'integration', m.customerId);
    if (pause) throw new IntegrationError(403, 'CONTAINED', pauseMessage(pause, 'integration'));
    return m;
  }

  // ── The peer form of a snapshot's header ─────────────────────────────────

  /** P24's summary. The peer digest and counts were written with the snapshot; one from before 0236 is worked out from its members. */
  private async summary(s: SnapshotRow): Promise<Summary> {
    let digest = s.peerDigest, counts = s.peerCounts === null || s.peerCounts === undefined ? null : canonicalCounts(s.peerCounts);
    if (!digest || !counts) {
      const rows = await this.prisma.inventorySnapshotMember.findMany({ where: { snapshotId: s.id }, orderBy: { ord: 'asc' } });
      const pf = peerFormOf(rows.map(memberFromRow));
      digest = pf.digest; counts = pf.counts;
    }
    return {
      snapshot_id: s.id,
      taken_at: s.takenAt.toISOString(),
      trigger: s.trigger === 'daily' ? 'daily' : 'on_request',
      rule_version: peerRuleVersion(s.ruleVersion),
      stale_after_days: s.staleAfterDays,
      member_count: s.memberCount,
      counts: counts as Summary['counts'],
      digest,
    };
  }

  // ── Reads ────────────────────────────────────────────────────────────────

  /** The business's snapshots, oldest first, after the snapshot `after` (exclusive); headers only. */
  async list(peer: Peer, org: string | undefined, after: string | undefined, token: string | undefined): Promise<InventorySnapshotList> {
    const m = await this.authorize(peer, org, token);
    let from: { takenAt: Date; id: string } | null = null;
    if (after !== undefined && after !== '') {
      if (!ID_RE.test(after)) throw E.invalid('after is not a snapshot id');
      from = await this.prisma.inventorySnapshot.findFirst({ where: { id: after, customerId: m.customerId }, select: { takenAt: true, id: true } });
      if (!from) throw E.invalid('after is not a snapshot of this organization');
    }
    const rows = await this.prisma.inventorySnapshot.findMany({
      where: {
        AND: [
          { customerId: m.customerId },
          from ? { OR: [{ takenAt: { gt: from.takenAt } }, { takenAt: from.takenAt, id: { gt: from.id } }] } : {},
        ],
      },
      orderBy: [{ takenAt: 'asc' }, { id: 'asc' }],
      take: PEER_LIST_PAGE + 1,
      select: SUMMARY_SELECT,
    });
    const page = rows.slice(0, PEER_LIST_PAGE);
    const snapshots: Summary[] = [];
    for (const s of page) snapshots.push(await this.summary(s));
    return InventorySnapshotList.parse({
      contract: CONTRACT, organization_id: m.externalOrgId, snapshots,
      next_after: rows.length > PEER_LIST_PAGE ? page[page.length - 1].id : null,
    });
  }

  /** One snapshot of the business and a page of its members in id order, after the member `cursor`. */
  async page(peer: Peer, org: string | undefined, snapshotId: string, cursor: string | undefined, token: string | undefined): Promise<InventorySnapshotPage> {
    const m = await this.authorize(peer, org, token);
    if (!ID_RE.test(snapshotId)) throw notFound('No such snapshot');
    const s = await this.prisma.inventorySnapshot.findFirst({ where: { id: snapshotId, customerId: m.customerId }, select: SUMMARY_SELECT });
    if (!s) throw notFound('No such snapshot');
    let afterOrd = -1;
    if (cursor !== undefined && cursor !== '') {
      if (!MEMBER_ID_RE.test(cursor)) throw E.invalid('cursor is not a member of this snapshot');
      const at = await this.prisma.inventorySnapshotMember.findUnique({ where: { snapshotId_endpointId: { snapshotId: s.id, endpointId: cursor } }, select: { ord: true } });
      if (!at) throw E.invalid('cursor is not a member of this snapshot');
      afterOrd = at.ord;
    }
    const size = memberPage();
    const rows = await this.prisma.inventorySnapshotMember.findMany({ where: { snapshotId: s.id, ord: { gt: afterOrd } }, orderBy: { ord: 'asc' }, take: size + 1 });
    const members = rows.slice(0, size).map((r) => peerMemberOf(memberFromRow(r)));
    return InventorySnapshotPage.parse({
      contract: CONTRACT, organization_id: m.externalOrgId, snapshot: await this.summary(s), members,
      next_cursor: rows.length > size ? members[members.length - 1].rem0te_endpoint_id : null,
    });
  }

  /** Gap fill: this organization's signed inventory events after a sequence, as they were signed. */
  async events(peer: Peer, org: string | undefined, after: number, token: string | undefined) {
    const m = await this.authorize(peer, org, token);
    const rows = await this.prisma.integrationInventoryEvent.findMany({
      where: { peerId: peer.id, externalOrgId: m.externalOrgId, sequence: { gt: Math.max(0, after) } }, orderBy: { sequence: 'asc' }, take: PEER_EVENT_PAGE,
    });
    return {
      contract: CONTRACT,
      organization_id: m.externalOrgId,
      last_sequence: m.lastInventorySequence,
      events: rows.map((r) => ({ inventory_event: r.body, signature: { alg: 'Ed25519', kid: r.keyId, sig: r.signature } })),
    };
  }

  // ── The event ────────────────────────────────────────────────────────────

  /**
   * After a snapshot is committed: one signed event per live mapping of its
   * business whose peer has the feature active. Written once per snapshot and
   * organization (the unique index decides under any race); a mapping whose
   * peer does not have it active gets nothing.
   */
  async emit(snapshotId: string, customerId: string): Promise<number> {
    const trust = loadTrust();
    if (!trust || trust.peers.size === 0) return 0;
    const maps = (await this.prisma.integrationOrgMapping.findMany({ where: { customerId, revokedAt: null }, orderBy: { createdAt: 'asc' } }))
      .filter((m) => trust.peers.has(m.peerId));
    if (!maps.length) return 0;
    const s = await this.prisma.inventorySnapshot.findUnique({ where: { id: snapshotId }, select: SUMMARY_SELECT });
    if (!s || s.customerId !== customerId) return 0;
    let n = 0;
    for (const m of maps) {
      const peer = trust.peers.get(m.peerId)!;
      if (!(await this.active(peer))) continue;
      try {
        const snapshot = await this.summary(s);
        const wrote = await this.prisma.$transaction(async (tx) => {
          const had = await tx.integrationInventoryEvent.findFirst({ where: { peerId: m.peerId, externalOrgId: m.externalOrgId, snapshotId }, select: { id: true } });
          if (had) return false;
          const seq = await tx.integrationOrgMapping.update({ where: { id: m.id }, data: { lastInventorySequence: { increment: 1 } }, select: { lastInventorySequence: true } });
          const ev = InventorySnapshotEvent.parse({
            contract: CONTRACT,
            event_id: stableEventIdOf('rem0te-inventory-event-idem-v1', [m.peerId, m.externalOrgId, snapshotId]),
            sequence: seq.lastInventorySequence,
            type: 'inventory.snapshot_taken',
            occurred_at: s.takenAt.toISOString(),
            peer_id: m.peerId,
            organization_id: m.externalOrgId,
            snapshot,
          });
          const sig = signInventoryEvent(ev);
          await tx.integrationInventoryEvent.create({
            data: {
              id: ev.event_id, peerId: m.peerId, externalOrgId: m.externalOrgId, customerId, sequence: ev.sequence, snapshotId,
              body: ev as unknown as Prisma.InputJsonValue, signature: sig.sig, keyId: sig.kid,
            },
          });
          return true;
        });
        if (wrote) n++;
      } catch (e) {
        // A concurrent writer won the unique index: that event is this snapshot's.
        if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') continue;
        this.logger.warn(`inventory event for ${snapshotId} → ${m.peerId}/${m.externalOrgId}: ${(e as Error).message.split('\n').pop()}`);
      }
    }
    return n;
  }
}
