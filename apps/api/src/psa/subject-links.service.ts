import { BadRequestException, ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { connectivityOf } from '../common/connectivity';
import { controlById, effectiveStatus } from '../security-center/controls';
import { deviceFreshness, findingFreshness, parseLinkInput, type LinkInput } from './subject-links';

/** At most this many open links are listed per computer, newest first. */
export const LINKS_MAX = 200;
/** Tickets offered for linking: the newest of each kind on this computer. */
export const TICKETS_MAX = 50;

type LinkRow = Prisma.TicketSubjectLinkGetPayload<object>;

/**
 * Ticket links for a computer's security findings and state (0.173,
 * cs.ticket-subject-links, §163). The only writer of TicketSubjectLink.
 *
 * Reading: computers:view on the computer (assertEndpointInScope; another
 * business's computer is a 404), the same as the device's findings route.
 *
 * Linking, in order: scope (computers:view), the body (subject-links.ts,
 * strict), tickets:create (the capability that makes tickets), the ticket on
 * this computer (a PsaTicket of this endpoint, or an IntegrationRequest of
 * this endpoint; anything else is a 404), the subject on this computer (a
 * finding by its control id, or the device), an open identical link (that
 * link, 200), then TICKET_SUBJECT_LINKED with logOrFail (ids and closed
 * values only), then the one insert. No step-up and no containment check:
 * a link sends nothing to any PSA or peer and changes nothing on a device.
 *
 * Ending: scope, tickets:create, then one conditional updateMany from
 * `unlinkedAt` null with TICKET_SUBJECT_UNLINKED in the same transaction.
 */
@Injectable()
export class TicketSubjectLinksService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
  ) {}

  async list(a: ActorContext, endpointId: string, now = Date.now()) {
    const ep = await this.acl.assertEndpointInScope(a, endpointId, CAP.COMPUTERS_VIEW);
    this.acl.assertCapability(a, CAP.COMPUTERS_VIEW);
    const [rows, device, findings, psa, cs] = await Promise.all([
      this.prisma.ticketSubjectLink.findMany({ where: { endpointId: ep.id, unlinkedAt: null }, orderBy: { linkedAt: 'desc' }, take: LINKS_MAX + 1 }),
      this.prisma.endpoint.findUniqueOrThrow({ where: { id: ep.id }, select: { isOnline: true, lastSeenAt: true } }),
      this.prisma.endpointSecurityFinding.findMany({ where: { endpointId: ep.id }, select: { id: true, controlId: true, status: true, checkedAt: true }, orderBy: { controlId: 'asc' } }),
      this.prisma.psaTicket.findMany({ where: { endpointId: ep.id }, orderBy: { createdAt: 'desc' }, take: TICKETS_MAX, select: { id: true, ref: true, connectorKind: true, createdAt: true } }),
      this.prisma.integrationRequest.findMany({ where: { endpointId: ep.id }, orderBy: { createdAt: 'desc' }, take: TICKETS_MAX, select: { id: true, peerId: true, kind: true, ticketId: true, ticketRef: true, createdAt: true } }),
    ]);
    const more = rows.length > LINKS_MAX;
    const open = rows.slice(0, LINKS_MAX);
    // Linked tickets older than the newest TICKETS_MAX are read by id, so a link always names its ticket.
    const psaIds = [...new Set(open.map((r) => r.psaTicketId).filter((x): x is string => !!x && !psa.some((t) => t.id === x)))];
    const csIds = [...new Set(open.map((r) => r.integrationRequestId).filter((x): x is string => !!x && !cs.some((t) => t.id === x)))];
    const [psaMore, csMore] = await Promise.all([
      psaIds.length ? this.prisma.psaTicket.findMany({ where: { id: { in: psaIds }, endpointId: ep.id }, select: { id: true, ref: true, connectorKind: true, createdAt: true } }) : [],
      csIds.length ? this.prisma.integrationRequest.findMany({ where: { id: { in: csIds }, endpointId: ep.id }, select: { id: true, peerId: true, kind: true, ticketId: true, ticketRef: true, createdAt: true } }) : [],
    ]);
    const psaAll = [...psa, ...psaMore], csAll = [...cs, ...csMore];
    const ticketOf = (r: LinkRow) => {
      if (r.ticketSource === 'psa') {
        const t = psaAll.find((x) => x.id === r.psaTicketId);
        return { source: 'psa' as const, id: r.psaTicketId!, ref: t?.ref ?? null, connectorKind: t?.connectorKind ?? null };
      }
      const t = csAll.find((x) => x.id === r.integrationRequestId);
      return { source: 'clientst0r' as const, id: r.integrationRequestId!, ref: t?.ticketRef ?? null, ticketId: t?.ticketId ?? null, peerId: t?.peerId ?? null };
    };
    const state = connectivityOf(device.isOnline, device.lastSeenAt, now);
    const links = open.map((r) => {
      const observed = { status: r.observedStatus, at: r.observedAt };
      let fresh;
      if (r.subjectKind === 'finding') {
        const f = findings.find((x) => x.controlId === r.controlId);
        const c = controlById(r.controlId ?? '');
        fresh = findingFreshness(observed, f && c ? { status: f.status, checkedAt: f.checkedAt, freshnessMs: c.freshnessMs } : null, now);
      } else {
        fresh = deviceFreshness(observed, { state, lastSeenAt: device.lastSeenAt });
      }
      return {
        id: r.id,
        ticket: ticketOf(r),
        subject: r.subjectKind === 'finding'
          ? { kind: 'finding' as const, deviceId: r.endpointId, controlId: r.controlId!, title: controlById(r.controlId ?? '')?.title ?? null }
          : { kind: 'device' as const, deviceId: r.endpointId },
        observed: { status: r.observedStatus, at: r.observedAt },
        now: { status: fresh.currentStatus, at: fresh.currentCheckedAt },
        freshness: fresh.freshness,
        newerReading: fresh.newerReading,
        linkedAt: r.linkedAt,
      };
    });
    return {
      links, more,
      device: { state, lastSeenAt: device.lastSeenAt },
      // What can be linked: this computer's tickets and findings. Ids, references and closed values; no text.
      tickets: [
        ...psa.map((t) => ({ source: 'psa' as const, id: t.id, ref: t.ref, connectorKind: t.connectorKind, createdAt: t.createdAt })),
        ...cs.map((t) => ({ source: 'clientst0r' as const, id: t.id, ref: t.ticketRef, ticketId: t.ticketId, peerId: t.peerId, kind: t.kind, createdAt: t.createdAt })),
      ],
      findings: findings.map((f) => {
        const c = controlById(f.controlId);
        return { controlId: f.controlId, title: c?.title ?? null, status: c ? effectiveStatus(c, f.status, f.checkedAt, now) : 'unknown', checkedAt: f.checkedAt };
      }),
      // 0.186 (§176, R01): tickets:create on THIS computer, from one grant for a technician
      // (link and unlink check it there since 0.183).
      canLink: this.acl.canOnEndpoint(a, ep.id, [CAP.COMPUTERS_VIEW, CAP.TICKETS_CREATE]),
    };
  }

  async link(a: ActorContext, endpointId: string, raw: unknown, now = Date.now()) {
    const ep = await this.acl.assertEndpointInScope(a, endpointId, CAP.COMPUTERS_VIEW);
    const p = parseLinkInput(raw);
    if (!p.ok) throw new BadRequestException({ code: p.code, message: p.message });
    this.acl.assertCapability(a, CAP.COMPUTERS_VIEW, CAP.TICKETS_CREATE);
    // 0.183 (§173, L1): tickets:create from the grant on this computer.
    await this.acl.assertEndpointInScope(a, endpointId, CAP.TICKETS_CREATE);
    const v: LinkInput = p.value;

    // The ticket must be one this computer has.
    const ticket = v.ticket.source === 'psa'
      ? await this.prisma.psaTicket.findFirst({ where: { id: v.ticket.id, endpointId: ep.id }, select: { id: true } })
      : await this.prisma.integrationRequest.findFirst({ where: { id: v.ticket.id, endpointId: ep.id }, select: { id: true } });
    if (!ticket) throw new NotFoundException({ code: 'TICKET_NOT_FOUND', message: 'This device has no such ticket.' });

    // What the subject reports now, as it is observed.
    let controlId: string | null = null, observedStatus: string, observedAt: Date | null;
    if (v.subject.kind === 'finding') {
      const c = controlById(v.subject.controlId);
      const f = c ? await this.prisma.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: ep.id, controlId: v.subject.controlId } }, select: { status: true, checkedAt: true } }) : null;
      if (!c || !f) throw new NotFoundException({ code: 'FINDING_NOT_FOUND', message: 'This device has no finding for that control.' });
      controlId = c.id;
      observedStatus = effectiveStatus(c, f.status, f.checkedAt, now);
      observedAt = f.checkedAt;
    } else {
      const d = await this.prisma.endpoint.findUniqueOrThrow({ where: { id: ep.id }, select: { isOnline: true, lastSeenAt: true } });
      observedStatus = connectivityOf(d.isOnline, d.lastSeenAt, now);
      observedAt = d.lastSeenAt;
    }

    const ticketKey = v.ticket.source === 'psa' ? { psaTicketId: ticket.id } : { integrationRequestId: ticket.id };
    const same = await this.prisma.ticketSubjectLink.findFirst({ where: { endpointId: ep.id, subjectKind: v.subject.kind, controlId, unlinkedAt: null, ...ticketKey } });
    if (same) return { id: same.id, existing: true };

    const meta = {
      ticketSource: v.ticket.source, ticketId: ticket.id, subjectKind: v.subject.kind, controlId,
      observedStatus, observedAt: observedAt ? observedAt.toISOString() : null,
    };
    await this.audit.logOrFail({
      action: 'TICKET_SUBJECT_LINKED', actorId: a.userId, actorIp: a.ip, actorAgent: a.userAgent,
      tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined, resource: 'endpoint', resourceId: ep.id, meta,
    });
    try {
      const row = await this.prisma.ticketSubjectLink.create({
        data: {
          tenantId: ep.tenantId, customerId: ep.customerId, endpointId: ep.id, ticketSource: v.ticket.source, ...ticketKey,
          subjectKind: v.subject.kind, controlId, observedStatus, observedAt, linkedById: a.userId,
        },
        select: { id: true },
      });
      return { id: row.id, existing: false };
    } catch (e) {
      // A concurrent identical link won the partial unique index: it is the answer.
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
        const won = await this.prisma.ticketSubjectLink.findFirst({ where: { endpointId: ep.id, subjectKind: v.subject.kind, controlId, unlinkedAt: null, ...ticketKey }, select: { id: true } });
        if (won) return { id: won.id, existing: true };
      }
      throw e;
    }
  }

  async unlink(a: ActorContext, endpointId: string, linkId: string) {
    const ep = await this.acl.assertEndpointInScope(a, endpointId, CAP.COMPUTERS_VIEW);
    this.acl.assertCapability(a, CAP.COMPUTERS_VIEW, CAP.TICKETS_CREATE);
    // 0.183 (§173, L1): tickets:create from the grant on this computer.
    await this.acl.assertEndpointInScope(a, endpointId, CAP.TICKETS_CREATE);
    const row = await this.prisma.ticketSubjectLink.findFirst({ where: { id: linkId, endpointId: ep.id } });
    if (!row) throw new NotFoundException({ code: 'LINK_NOT_FOUND', message: 'No such ticket link on this device.' });
    if (row.unlinkedAt) throw new ConflictException({ code: 'LINK_ENDED', message: 'This ticket link was already removed.' });
    const at = new Date();
    const entry = this.audit.entry({
      action: 'TICKET_SUBJECT_UNLINKED', actorId: a.userId, actorIp: a.ip, actorAgent: a.userAgent,
      tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined, resource: 'endpoint', resourceId: ep.id,
      meta: { linkId: row.id, ticketSource: row.ticketSource, ticketId: row.psaTicketId ?? row.integrationRequestId, subjectKind: row.subjectKind, controlId: row.controlId },
    });
    const ended = await this.prisma.$transaction(async (tx) => {
      const r = await tx.ticketSubjectLink.updateMany({ where: { id: row.id, endpointId: ep.id, unlinkedAt: null }, data: { unlinkedAt: at, unlinkedById: a.userId } });
      if (r.count !== 1) return false;
      await tx.activityLog.create({ data: entry });
      return true;
    });
    if (!ended) throw new ConflictException({ code: 'LINK_ENDED', message: 'This ticket link was already removed.' });
    return { id: row.id, unlinkedAt: at };
  }
}
