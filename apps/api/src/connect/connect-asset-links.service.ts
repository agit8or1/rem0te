import { Injectable } from '@nestjs/common';
import type { ConnectConnection } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { redactAudit } from './vendor/agit8or-connect/src/index.ts';
import { ConnectService, type ConnectActor } from './connect.service';
import { cerr } from './connect-errors';
import { assetTransition, type AssetLinkStatus } from './connect-local-policy';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

@Injectable()
export class ConnectAssetLinksService {
  constructor(private readonly prisma: PrismaService, private readonly connect: ConnectService, private readonly audit: AuditService) {}

  /** For the connection page: counts, or null when there is no row at all (nothing drawn before K5). */
  async brief(c: ConnectConnection) {
    const rows = await this.prisma.connectAssetLink.groupBy({ by: ['status'], where: { connectionId: c.id, tenantId: c.tenantId }, _count: { _all: true } });
    if (!rows.length) return null;
    const n = (s: string) => rows.find((r) => r.status === s)?._count._all ?? 0;
    return { suggested: n('suggested'), confirmed: n('confirmed'), dismissed: n('dismissed'), unlinked: n('unlinked') };
  }

  /** The rows of one connection (this operator tenant's only), newest decisions last; computer names come from here, never the hub. */
  async list(actor: ConnectActor, id: string) {
    const c = await this.connect.ownedConnection(actor, id);
    const rows = await this.prisma.connectAssetLink.findMany({
      where: { connectionId: c.id, tenantId: c.tenantId }, orderBy: [{ status: 'asc' }, { suggestedAt: 'asc' }], take: 1000,
      select: { id: true, status: true, basis: true, remoteAssetId: true, suggestedAt: true, decidedAt: true, decidedById: true, customerId: true, endpoint: { select: { id: true, name: true } } },
    });
    return rows.map((r) => ({ ...r, allowed: (['confirm', 'dismiss', 'unlink'] as const).filter((a) => assetTransition(r.status as AssetLinkStatus, a)) }));
  }

  /**
   * A person's decision on one row: confirm or dismiss a suggestion, or unlink
   * a confirmed link (kept, status unlinked: nothing is deleted). The row is
   * locked, moved only along assetTransition, and audited (CONNECT_ASSET_LINK,
   * ids only) in the same transaction; a second confirmed link for the same
   * computer or the same asset is refused by the database (409).
   */
  async decide(actor: ConnectActor, id: string, linkId: string, action: unknown) {
    const c = await this.connect.ownedConnection(actor, id);
    if (action !== 'confirm' && action !== 'dismiss' && action !== 'unlink') throw cerr('invalid_request', 'action is confirm, dismiss or unlink');
    if (!UUID.test(linkId ?? '')) throw cerr('not_found', 'No such asset link', 404);
    try {
      return await this.prisma.$transaction(async (tx) => {
        const [row] = await tx.$queryRaw<{ id: string; status: AssetLinkStatus; customerId: string; endpointId: string }[]>`SELECT "id", "status", "customerId", "endpointId" FROM "ConnectAssetLink"
          WHERE "id" = ${linkId} AND "connectionId" = ${c.id} AND "tenantId" = ${c.tenantId} FOR UPDATE`;
        if (!row) throw cerr('not_found', 'No such asset link', 404);
        const to = assetTransition(row.status, action);
        if (!to) throw cerr('action_not_allowed', `An asset link that is ${row.status} cannot be ${action === 'confirm' ? 'confirmed' : action === 'dismiss' ? 'dismissed' : 'unlinked'}.`, 409);
        await tx.connectAssetLink.update({ where: { id: row.id }, data: { status: to, decidedAt: new Date(), decidedById: actor.userId } });
        await tx.activityLog.create({ data: this.audit.entry({
          action: 'CONNECT_ASSET_LINK', tenantId: c.tenantId, customerId: row.customerId, actorId: actor.userId, resource: 'connect_connection', resourceId: c.id,
          metadata: redactAudit({ op: `asset_link_${to}`, asset_link_id: row.id, endpoint_id: row.endpointId }),
        }) });
        return { id: row.id, status: to };
      });
    } catch (e) {
      const code = (e as { code?: string }).code;
      if (code === 'P2002' || /23505/.test(String((e as Error).message ?? ''))) throw cerr('conflict', 'That computer or that asset is already linked on this connection.', 409);
      throw e;
    }
  }
}
