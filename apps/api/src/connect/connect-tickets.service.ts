import { Injectable } from '@nestjs/common';
import { Prisma, type ConnectConnection } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { redactAudit } from './vendor/agit8or-connect/src/index.ts';
import { ConnectService, type ConnectActor } from './connect.service';
import { RESOURCE } from './connect-store.service';
import { cerr } from './connect-errors';
import { usableRoutes } from './connect-sync-registry';
import { auditSafe } from './connect-directory-policy';
import { ALERT_RAISED, ALERT_SCHEMA, EXT_CLIENTST0R, PROFILE_ID, TICKET_TYPE, lockAlertRoute } from './connect-clientst0r';

/**
 * Connected Applications → a connection → Alerts and tickets (0.274, §277,
 * K4): rem0te-clientst0r/1 on one connection, and the controlled migration
 * path from ticket-rmm-v1.
 *
 * The switch is per business and explicit. With no switch (the default) a
 * business's alerts reach ClientSt0r over ticket-rmm-v1 exactly as before.
 * **Switch to Agit8or Connect** (asks `connect.pair`, audited) needs the
 * business linked on this connection, an active grant that carries
 * alert.raised, and the route negotiated; from then on a newly raised alert
 * the contract carries goes over Connect and never over ticket-rmm-v1 as well.
 * **Back to ticket-rmm-v1** (audited) removes the switch; alerts already
 * raised over Connect finish their lives there (never re-sent over
 * ticket-rmm-v1). The switch never changes a grant, a mapping or an alert.
 */
type Tx = Prisma.TransactionClient;
const CUID = /^[A-Za-z0-9_-]{8,64}$/;

export interface TicketsFacts { negotiated: boolean; canSend: boolean; canReceive: boolean; reasons: string[] }

@Injectable()
export class ConnectTicketsService {
  constructor(private readonly prisma: PrismaService, private readonly connect: ConnectService, private readonly audit: AuditService) {}

  static negotiated(c: Pick<ConnectConnection, 'negotiatedExtensions'>): boolean {
    return ((c.negotiatedExtensions ?? {}) as Record<string, number>)[EXT_CLIENTST0R] === 1;
  }

  static facts(c: ConnectConnection): TicketsFacts {
    const negotiated = ConnectTicketsService.negotiated(c);
    const routes = usableRoutes(c.remoteAppType, c.negotiatedExtensions).filter((r) => r.profile === PROFILE_ID);
    const reasons: string[] = [];
    if (!negotiated) reasons.push('not_negotiated');
    if (c.state !== 'active') reasons.push(`connection_${c.state}`);
    if (!c.outboundScopes.includes('events:publish')) reasons.push('send_not_granted');
    if (!c.inboundScopes.includes('events:publish')) reasons.push('receive_not_granted');
    return {
      negotiated,
      canSend: negotiated && c.state === 'active' && c.outboundScopes.includes('events:publish') && routes.some((r) => r.direction === 'out' && r.type === ALERT_RAISED),
      canReceive: negotiated && c.state === 'active' && c.inboundScopes.includes('events:publish') && routes.some((r) => r.direction === 'in' && r.type === TICKET_TYPE),
      reasons,
    };
  }

  private entry(tx: Tx, o: { c: ConnectConnection; actorId: string; customerId: string; op: string; meta?: Record<string, unknown> }) {
    let metadata: Record<string, unknown>;
    try { metadata = redactAudit(auditSafe({ op: o.op, ...(o.meta ?? {}) })); } catch { metadata = { op: o.op }; }
    return tx.activityLog.create({ data: this.audit.entry({ action: 'CONNECT_ALERT_ROUTE', tenantId: o.c.tenantId, customerId: o.customerId, actorId: o.actorId, resource: RESOURCE, resourceId: o.c.id, metadata }) });
  }

  /** The connection page's card, or null when the profile was never negotiated here and nothing was switched or correlated on it. */
  async brief(c: ConnectConnection) {
    const [tickets, switched] = await Promise.all([
      this.prisma.connectTicketLink.count({ where: { connectionId: c.id, tenantId: c.tenantId } }),
      this.prisma.connectAlertRoute.count({ where: { tenantId: c.tenantId, connectionId: c.id } }),
    ]);
    const f = ConnectTicketsService.facts(c);
    if (!f.negotiated && !tickets && !switched) return null;
    return { negotiated: f.negotiated, canSend: f.canSend, canReceive: f.canReceive, tickets, switched };
  }

  /**
   * Every business linked on this connection: its grant, its alert route,
   * whether ticket-rmm-v1 maps it (any peer), how many alerts went over
   * Connect, and whether it can be switched now (with the reasons when not).
   */
  async summary(actor: ConnectActor, id: string) {
    const c = await this.owned(actor, id);
    const f = ConnectTicketsService.facts(c);
    const links = await this.prisma.connectCustomerLink.findMany({
      where: { connectionId: c.id, tenantId: c.tenantId }, orderBy: { createdAt: 'asc' }, take: 2000,
      select: { id: true, customerId: true, remoteId: true, customer: { select: { name: true } } },
    });
    const ids = links.map((l) => l.customerId);
    const [grants, routes, legacy, pinned, tickets] = await Promise.all([
      this.prisma.connectTenantGrant.findMany({ where: { connectionId: c.id, tenantId: c.tenantId, customerId: { in: ids } }, select: { customerId: true, status: true, outboundEvents: true, inboundEvents: true } }),
      this.prisma.connectAlertRoute.findMany({ where: { tenantId: c.tenantId, customerId: { in: ids } } }),
      this.prisma.integrationOrgMapping.groupBy({ by: ['customerId'], where: { customerId: { in: ids }, tenantId: c.tenantId, revokedAt: null }, _count: { _all: true } }),
      this.prisma.connectSyncSource.groupBy({ by: ['customerId'], where: { tenantId: c.tenantId, customerId: { in: ids }, profile: PROFILE_ID, schema: ALERT_SCHEMA }, _count: { _all: true } }),
      this.prisma.connectTicketLink.findMany({
        where: { connectionId: c.id, tenantId: c.tenantId }, orderBy: { updatedAt: 'desc' }, take: 50,
        select: { id: true, customerId: true, incidentId: true, alertId: true, endpointId: true, ticketId: true, state: true, observedAt: true, updatedAt: true },
      }),
    ]);
    if (!f.negotiated && !tickets.length && !routes.some((r) => r.connectionId === c.id)) return null;
    const g = new Map(grants.map((x) => [x.customerId, x]));
    const r = new Map(routes.map((x) => [x.customerId, x]));
    const lg = new Map(legacy.map((x) => [x.customerId, x._count._all]));
    const pn = new Map(pinned.map((x) => [x.customerId, x._count._all]));
    const names = new Map(links.map((l) => [l.customerId, l.customer.name]));
    return {
      ...f, state: c.state,
      businesses: links.map((l) => {
        const grant = g.get(l.customerId) ?? null;
        const route = r.get(l.customerId) ?? null;
        const why: string[] = [];
        if (!f.canSend) why.push('cannot_send');
        if (!grant || grant.status !== 'active') why.push('no_grant');
        else if (!grant.outboundEvents.includes(ALERT_RAISED)) why.push('grant_without_alerts');
        const sending = !!grant && grant.status === 'active' && grant.outboundEvents.includes(ALERT_RAISED) && f.canSend;
        return {
          customerId: l.customerId, name: l.customer.name, linkId: l.id, remoteId: l.remoteId,
          grant: grant ? { status: grant.status, outboundEvents: grant.outboundEvents, inboundEvents: grant.inboundEvents } : null,
          route: route ? 'connect' : 'legacy', switchedAt: route?.switchedAt ?? null, switchedHere: route ? route.connectionId === c.id : null,
          legacyMappings: lg.get(l.customerId) ?? 0, connectAlerts: pn.get(l.customerId) ?? 0,
          // Switched, but no connection can take a raise now: new alerts go to ticket-rmm-v1 until one can (never lost, never both).
          fallingBack: !!route && !sending,
          canSwitch: !route && why.length === 0, canRevert: !!route, reasons: route ? [] : why,
        };
      }),
      tickets: tickets.map((t) => ({ ...t, business: names.get(t.customerId) ?? null })),
    };
  }

  /** Switch one linked business's alerts to Agit8or Connect (stepped up at the route; audited in the same transaction). */
  async switchToConnect(actor: ConnectActor, id: string, customerId: string, acknowledgedTicketRmm = false) {
    const c0 = await this.owned(actor, id);
    if (!CUID.test(customerId ?? '')) throw cerr('not_found', 'No such business', 404);
    return this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT "id" FROM "ConnectConnection" WHERE "id" = ${c0.id} AND "tenantId" = ${c0.tenantId} FOR SHARE`;
      const c = await tx.connectConnection.findFirst({ where: { id: c0.id, tenantId: c0.tenantId } });
      if (!c) throw cerr('not_found', 'No such connection', 404);
      const f = ConnectTicketsService.facts(c);
      if (!f.canSend) throw cerr('action_not_allowed', 'This connection cannot carry alerts now (rem0te-clientst0r/1 negotiated, active, and events:publish granted by the other installation).', 409);
      const link = await tx.connectCustomerLink.findFirst({ where: { connectionId: c.id, tenantId: c.tenantId, customerId } });
      if (!link) throw cerr('not_found', 'That business is not linked on this connection.', 404);
      await lockAlertRoute(tx, customerId);
      const grant = await tx.connectTenantGrant.findFirst({ where: { connectionId: c.id, tenantId: c.tenantId, customerId, status: 'active' } });
      if (!grant || !grant.outboundEvents.includes(ALERT_RAISED)) throw cerr('grant_required', 'Approve operational access for this business with alert.raised first (Customers).', 409);
      const existing = await tx.connectAlertRoute.findUnique({ where: { customerId } });
      if (existing) throw cerr('already_switched', 'This business already sends its alerts over Agit8or Connect.', 409);
      const legacy = await tx.integrationOrgMapping.count({ where: { customerId, tenantId: c.tenantId, revokedAt: null } });
      // 0.295 (§302, P31, cs.connect-ticket-suppression): ClientSt0r (connect/profiles.py at c90962f2) suppresses
      // Connect tickets for any customer with an active rem0te ticket integration, so a business ticket-rmm-v1 also
      // maps could get no ticket at all for the alerts switched here. rem0te cannot see ClientSt0r's rule, so the
      // switch is refused until a person acknowledges it; nothing else changes.
      if (legacy > 0 && !acknowledgedTicketRmm) throw cerr('acknowledgement_required', 'ticket-rmm-v1 is also paired for this business, and ClientSt0r may then suppress the Agit8or Connect tickets for these alerts (proposal P31). Acknowledge this to switch.', 409);
      await tx.connectAlertRoute.create({ data: { customerId, tenantId: c.tenantId, route: 'connect', connectionId: c.id, switchedById: actor.userId } });
      await this.entry(tx, { c, actorId: actor.userId, customerId, op: 'switched_to_connect', meta: { customer_id: customerId, link_id: link.id, legacy_mappings: legacy, ...(legacy > 0 ? { acknowledged_ticket_rmm_pairing: true } : {}) } });
      return { route: 'connect' as const, legacyMappings: legacy };
    });
  }

  /** Back to ticket-rmm-v1 for new alerts (audited). Alerts already raised over Connect finish there. */
  async revertToLegacy(actor: ConnectActor, id: string, customerId: string) {
    const c = await this.owned(actor, id);
    if (!CUID.test(customerId ?? '')) throw cerr('not_found', 'No such business', 404);
    return this.prisma.$transaction(async (tx) => {
      const link = await tx.connectCustomerLink.findFirst({ where: { connectionId: c.id, tenantId: c.tenantId, customerId } });
      if (!link) throw cerr('not_found', 'That business is not linked on this connection.', 404);
      await lockAlertRoute(tx, customerId);
      const n = await tx.connectAlertRoute.deleteMany({ where: { customerId, tenantId: c.tenantId } });
      if (n.count !== 1) throw cerr('not_found', 'This business already sends its alerts over ticket-rmm-v1.', 404);
      const staying = await tx.connectSyncSource.count({ where: { tenantId: c.tenantId, customerId, profile: PROFILE_ID, schema: ALERT_SCHEMA } });
      await this.entry(tx, { c, actorId: actor.userId, customerId, op: 'reverted_to_legacy', meta: { customer_id: customerId, link_id: link.id, alerts_staying_on_connect: staying } });
      return { route: 'legacy' as const, alertsStayingOnConnect: staying };
    });
  }

  private async owned(actor: ConnectActor, id: string) {
    if (!/^[0-9a-f-]{36}$/.test(id ?? '')) throw cerr('not_found', 'No such connection', 404);
    return this.connect.ownedConnection(actor, id);
  }
}
