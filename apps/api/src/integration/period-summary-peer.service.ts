import { Injectable } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { activePause, pauseMessage } from '../containment/pause';
import { InventorySnapshotsService } from '../inventory/inventory-snapshots.service';
import { PeriodSummaryService } from '../reports/period-summary.service';
import { FIGURE_KEYS, parsePeriod } from '../reports/period-summary';
import { CONTRACT, ComputerChanges, PERIOD_SUMMARY_FEATURE, PeriodSummary, REPORTS_READ_SCOPE } from './contract';
import { DelegationService } from './delegation.service';
import { E, IntegrationError } from './errors';
import type { Peer } from './peers';
import { summaryFeatureActive } from './period-summary-peer-gate';
import { peerChangeOf, peerFigure, snapshotCountsFigure, type PeerChange, type PeerFigure } from './period-summary-peer';

/** P32: change-history rows per page (the proposed schema's maximum). */
export const PEER_CHANGES_PAGE = 500;

/**
 * Smaller pages for a test stack only (NODE_ENV=test), so a suite pages
 * through a few rows; never read otherwise, and never above P32's 500.
 */
function changesPage(): number {
  if (process.env.NODE_ENV !== 'test') return PEER_CHANGES_PAGE;
  const n = Number(process.env.INTEGRATION_CHANGES_PAGE_TEST ?? '');
  return Number.isInteger(n) && n >= 1 && n <= PEER_CHANGES_PAGE ? n : PEER_CHANGES_PAGE;
}

const ORG_RE = /^[A-Za-z0-9._:@-]{1,128}$/;
const ENDPOINT_RE = /^[a-z0-9]{1,64}$/;
const CHANGE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const notFound = (what: string) => new IntegrationError(404, 'NOT_FOUND', what);

/**
 * 0.296 (§303, cs.period-summary-peer): rem0te's side of PROPOSED P32 —
 * period summaries and device change history for ClientSt0r
 * (INTEGRATION_COORDINATION.md §12N; NOT AGREED). Built behind P19 and
 * nothing else: both routes answer 404 before anything is consumed or read
 * unless summaryFeatureActive(period_summary_v1, peer) says both switches are
 * on. Read only; nothing is written.
 *
 * Each read, in this order:
 *
 *   1. the gate;
 *   2. the delegation token: single use, scope `reports:read` (the summary)
 *      or `computers:read` (the changes), its `org` the `organization_id`
 *      asked for;
 *   3. the organization: mapped to THIS peer and not revoked; the delegated
 *      technician re-checked now (DelegationService.requireActor, never a
 *      Platform Admin) and in that business;
 *   4. no `integration` pause on the business (403 CONTAINED);
 *   5. the summary: every computer of the business with computers:view
 *      (InventorySnapshotsService.wholeCustomer, §292's rule), because the
 *      figures are the customer's; the changes: that one computer, in the
 *      business, visible to the technician with computers:view, else 404.
 *
 * Nothing is computed twice. The figures are PeriodSummaryService.summary's
 * (0.284, §291), run as the delegated technician, so a figure that needs a
 * permission the technician lacks carries no number; device_counts is the
 * business's newest inventory snapshot in the period, as stored (§292). The
 * changes are EndpointChange rows of the computer AND the business (a row
 * written while the computer belonged to another business is never read),
 * through period-summary-peer.ts's peerChangeOf. Each answer is parsed
 * against the proposed (strict) schema before the controller signs it.
 */
@Injectable()
export class PeriodSummaryPeerService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly delegation: DelegationService,
    private readonly snapshots: InventorySnapshotsService,
    private readonly periods: PeriodSummaryService,
  ) {}

  private async authorize(peer: Peer, org: string | undefined, token: string | undefined, scope: string) {
    if (!(await summaryFeatureActive(PERIOD_SUMMARY_FEATURE, peer))) throw notFound('Not found');
    const claims = this.delegation.verifyToken(peer, token, scope);
    await this.delegation.consumeReadToken(peer, claims);
    if (!org || !ORG_RE.test(org)) throw E.invalid('organization_id is required');
    if (org !== claims.org) throw E.forbidden('organization_id does not match the delegation token');
    const m = await this.prisma.integrationOrgMapping.findUnique({ where: { peerId_externalOrgId: { peerId: peer.id, externalOrgId: org } } });
    if (!m || m.revokedAt) throw E.forbidden('Organization is not mapped');
    const who = await this.delegation.requireActor(peer.id, claims);
    if (who.customerId !== m.customerId) throw E.forbidden('Organization is not mapped');
    const pause = await activePause(this.prisma, 'integration', m.customerId);
    if (pause) throw new IntegrationError(403, 'CONTAINED', pauseMessage(pause, 'integration'));
    return { m, who };
  }

  /** P32's period summary of the peer's mapped business. */
  async periodSummary(peer: Peer, org: string | undefined, from: string | undefined, to: string | undefined, token: string | undefined): Promise<PeriodSummary> {
    const { m, who } = await this.authorize(peer, org, token, REPORTS_READ_SCOPE);
    if (!this.snapshots.wholeCustomer(who.actor, m.customerId)) {
      throw new IntegrationError(403, 'WHOLE_CUSTOMER_REQUIRED', 'A period summary is the whole business\'s; the technician must see every computer of it with computers:view');
    }
    const at = new Date();
    const period = parsePeriod({ from, to }, at.getTime());
    if ('error' in period) throw E.invalid(period.error);
    const local = await this.periods.summary(who.actor, { businessId: m.customerId, from, to }, at);
    const snap = await this.prisma.inventorySnapshot.findFirst({
      where: { customerId: m.customerId, takenAt: { gte: period.from, lt: period.to } },
      orderBy: [{ takenAt: 'desc' }, { id: 'desc' }],
      select: { takenAt: true, memberCount: true, counts: true },
    });
    const figures = {} as Record<(typeof FIGURE_KEYS)[number], PeerFigure>;
    for (const k of FIGURE_KEYS) figures[k] = k === 'device_counts' ? snapshotCountsFigure(snap) : peerFigure(local.figures[k]);
    return PeriodSummary.parse({
      contract: CONTRACT, organization_id: m.externalOrgId,
      from: period.from.toISOString(), to: period.to.toISOString(), generated_at: at.toISOString(),
      figures,
    });
  }

  /** P32's change history of one computer of the peer's mapped business, oldest first, after the change `after`. */
  async changes(peer: Peer, endpointId: string, org: string | undefined, after: string | undefined, token: string | undefined): Promise<ComputerChanges> {
    const { m, who } = await this.authorize(peer, org, token, 'computers:read');
    if (!ENDPOINT_RE.test(endpointId)) throw notFound('Computer not found');
    await this.delegation.assertEndpoint(who.actor, endpointId).catch(() => { throw notFound('Computer not found'); });
    // 0.186 (§176) rule: the capability on THIS computer, from the grant that reaches it.
    if (!this.acl.canOnEndpoint(who.actor, endpointId, [CAP.COMPUTERS_VIEW])) throw notFound('Computer not found');
    const scope = { endpointId, customerId: m.customerId };
    let from: { detectedAt: Date; id: string } | null = null;
    if (after !== undefined && after !== '') {
      if (!CHANGE_ID_RE.test(after)) throw E.invalid('after is not a change of this computer');
      from = await this.prisma.endpointChange.findFirst({ where: { ...scope, id: after }, select: { detectedAt: true, id: true } });
      if (!from) throw E.invalid('after is not a change of this computer');
    }
    const size = changesPage();
    const rows = await this.prisma.endpointChange.findMany({
      where: { AND: [scope, from ? { OR: [{ detectedAt: { gt: from.detectedAt } }, { detectedAt: from.detectedAt, id: { gt: from.id } }] } : {}] },
      orderBy: [{ detectedAt: 'asc' }, { id: 'asc' }],
      take: size + 1,
      select: { id: true, category: true, change: true, subject: true, before: true, after: true, detectedAt: true },
    });
    const page = rows.slice(0, size);
    const changes = page.map(peerChangeOf).filter((c): c is PeerChange => c !== null);
    return ComputerChanges.parse({
      contract: CONTRACT, organization_id: m.externalOrgId, rem0te_endpoint_id: endpointId, changes,
      next_after: rows.length > size ? page[page.length - 1].id : null,
    });
  }
}
