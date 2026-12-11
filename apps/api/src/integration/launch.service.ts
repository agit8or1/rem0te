import { GoneException, Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type { ActorContext } from '../rbac/access-control.service';

/**
 * The console side of a revision 3 remote launch link (0.158, P6).
 *
 * A link names a request row and nothing else; it carries no credential and
 * opens nothing. It is good only for the rem0te user the peer's technician is
 * mapped to, signed in to rem0te in their own browser, and only until it
 * expires. Opening it shows that person the computer's own page; Connect
 * there is the ordinary Connect, so their session, the launch policy and any
 * step-up decide, exactly as without a link. The one thing the link adds is
 * the ticket reference, recorded against the session Connect starts.
 *
 * Every read and write here is the link's own user's: anyone else, an expired
 * link and a link that does not exist look the same, except that the right
 * user is told an expired link has expired.
 */
@Injectable()
export class IntegrationLaunchService {
  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService) {}

  private async mine(actor: ActorContext, id: string) {
    if (!/^[a-z0-9]{8,40}$/.test(id)) throw new NotFoundException({ code: 'LAUNCH_NOT_FOUND', message: 'This launch link does not exist, or it is not yours.' });
    const row = await this.prisma.integrationRequest.findUnique({ where: { id } });
    if (!row || row.kind !== 'launch' || row.actorUserId !== actor.userId) throw new NotFoundException({ code: 'LAUNCH_NOT_FOUND', message: 'This launch link does not exist, or it is not yours.' });
    return row;
  }

  private view(row: { id: string; endpointId: string; ticketRef: string; expiresAt: Date | null; openedAt: Date | null; sessionId: string | null }, now: number) {
    return {
      id: row.id, endpointId: row.endpointId, ticketRef: row.ticketRef, expiresAt: row.expiresAt,
      expired: !row.expiresAt || row.expiresAt.getTime() <= now, openedAt: row.openedAt, sessionId: row.sessionId,
    };
  }

  async get(actor: ActorContext, id: string) {
    return this.view(await this.mine(actor, id), Date.now());
  }

  /** Mark the link opened (once, audited), and say which computer's page to show. */
  async open(actor: ActorContext, id: string) {
    const row = await this.mine(actor, id);
    const now = new Date();
    if (!row.expiresAt || row.expiresAt <= now) throw new GoneException({ code: 'LAUNCH_EXPIRED', message: 'This launch link has expired. Ask for a new one from the ticket.' });
    const r = await this.prisma.integrationRequest.updateMany({ where: { id, kind: 'launch', actorUserId: actor.userId, openedAt: null, expiresAt: { gt: now } }, data: { openedAt: now } });
    if (r.count === 1) {
      await this.audit.log({
        action: 'INTEGRATION_LAUNCH_OPENED', tenantId: row.tenantId, customerId: row.customerId, actorId: actor.userId, actorIp: actor.ip,
        resource: 'integration_request', resourceId: row.id, meta: { stage: 'opened', peer: row.peerId, requestId: row.requestId, endpointId: row.endpointId, ticketId: row.ticketId },
      });
    }
    return this.view((await this.prisma.integrationRequest.findUnique({ where: { id } }))!, now.getTime());
  }

  /**
   * After an ordinary Connect has started a session: record it against the
   * link, once, when the link is this person's, for this computer, opened and
   * unexpired. Never a reason to refuse or delay the connection: a link that
   * does not match is ignored.
   */
  async attach(actor: ActorContext, id: string | undefined, endpointId: string, sessionId: string | null | undefined): Promise<void> {
    if (!id || !sessionId || !/^[a-z0-9]{8,40}$/.test(id)) return;
    const now = new Date();
    const r = await this.prisma.integrationRequest.updateMany({
      where: { id, kind: 'launch', actorUserId: actor.userId, endpointId, sessionId: null, openedAt: { not: null }, expiresAt: { gt: now } },
      data: { sessionId },
    });
    if (r.count !== 1) return;
    const row = await this.prisma.integrationRequest.findUnique({ where: { id }, select: { tenantId: true, customerId: true, peerId: true, requestId: true, ticketId: true } });
    await this.audit.log({
      action: 'INTEGRATION_LAUNCH_OPENED', tenantId: row?.tenantId, customerId: row?.customerId, actorId: actor.userId, actorIp: actor.ip,
      resource: 'integration_request', resourceId: id, meta: { stage: 'session', peer: row?.peerId, requestId: row?.requestId, endpointId, ticketId: row?.ticketId, sessionId },
    });
  }
}
