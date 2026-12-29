import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { cleanSerial } from '../warranty/vendors';
import { assessedPlatform, parsePosixFacts } from '../security-center/posix-facts';
import {
  decideMatch, deviceLabel, guid, identityColumns, IDENTITY_STALE_DAYS, macosIdentityColumns, MDM_STALE_DAYS, staleness, transition,
  type Decision, type DeviceFacts, type EndedReason, type EndpointFacts, type IdentityReading,
} from './correlation';

/** At most this many other computers are evaluated again after one changes. */
const PEERS_MAX = 50;
/** At most this many computers of a customer are evaluated after an MDM sync. */
const CUSTOMER_MAX = 2000;
const HISTORY_MAX = 20;
const REVIEW_MAX = 200;
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const isId = (v: unknown): v is string => typeof v === 'string' && ID_RE.test(v);

const ConfirmInput = z.object({ mobileDeviceId: z.string().regex(ID_RE) }).strict();

type Link = Prisma.EndpointMdmLinkGetPayload<object>;
type Ep = { id: string; tenantId: string | null; customerId: string | null; status: string; serialNumber: string | null; inventory: { serialNumber: string | null; entraDeviceId: string | null; mdmDeviceId: string | null } | null };

const EP_SELECT = { id: true, tenantId: true, customerId: true, status: true, serialNumber: true, inventory: { select: { serialNumber: true, entraDeviceId: true, mdmDeviceId: true } } } as const;
const facts = (e: Ep): EndpointFacts => ({
  id: e.id, customerId: e.customerId, status: e.status, serial: e.inventory?.serialNumber ?? e.serialNumber,
  entraDeviceId: e.inventory?.entraDeviceId ?? null, mdmDeviceId: e.inventory?.mdmDeviceId ?? null,
});

/**
 * 0.282 (mdm.endpoint-correlation, §289): endpoint ↔ MDM device correlation.
 *
 * Reads the identifiers the computer reported about itself (written here,
 * from security_baseline, by recordIdentity) and Rem0te's own MobileDevice
 * rows; it calls nothing outside this server, and nothing here can (no HTTP
 * client is imported). The decision is correlation.ts decideMatch: one
 * customer, identifiers first, then the cleaned serial, never the host name.
 *
 * History is kept: a changed decision ends the current row and adds one
 * (0229's trigger refuses any other change, and any delete but a cascade from
 * the customer); retiring a computer ends its row with `endpoint_retired`,
 * deletes nothing, and evaluates the customer's other computers with the same
 * serial, which is how a reimaged computer's match moves to its new record.
 *
 * Every evaluation is best-effort for its caller (the baseline report, the
 * archive, the MDM sync): a failure is logged and never fails the caller.
 * A person's confirm or dismiss of an ambiguous match is audited in the
 * same transaction as the change (no change without its record).
 */
@Injectable()
export class MdmCorrelationService {
  private readonly logger = new Logger(MdmCorrelationService.name);

  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService, private readonly acl: AccessControlService) {}

  // ── Writes from the device and the lifecycle ─────────────────────────────

  /** security_baseline's identity section, as sanitised. An agent before 0.282 sends none: nothing is overwritten. */
  async recordIdentity(endpointId: string, identity: unknown, at: Date): Promise<void> {
    try {
      const cols = identityColumns(identity as IdentityReading);
      if (!cols) return;
      await this.prisma.endpointInventory.upsert({
        where: { endpointId },
        create: { endpointId, ...cols, identityReadAt: at },
        update: { ...cols, identityReadAt: at },
      });
      await this.reconcile(endpointId);
    } catch (e) {
      this.logger.warn(`identity for ${endpointId}: ${(e as Error).name}`);
    }
  }

  /**
   * 0.313 (mdm.endpoint-identity-macos-linux): a Mac's MDM enrolment state from
   * its inventory's security facts (correlation.ts macosIdentityColumns). Only
   * on a Mac; a fact not reported overwrites nothing. Never throws.
   */
  async recordMacosEnrolment(endpointId: string, security: unknown, at: Date): Promise<void> {
    try {
      const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { platform: true } });
      if (assessedPlatform(ep?.platform) !== 'macos') return;
      const cols = macosIdentityColumns(parsePosixFacts('macos', security));
      if (!cols) return;
      await this.prisma.endpointInventory.upsert({
        where: { endpointId },
        create: { endpointId, ...cols, identityReadAt: at },
        update: { ...cols, identityReadAt: at },
      });
      await this.reconcile(endpointId);
    } catch (e) {
      this.logger.warn(`macOS enrolment for ${endpointId}: ${(e as Error).name}`);
    }
  }

  /** Evaluate one computer, and the customer's other computers it may compete with. Never throws. */
  async reconcile(endpointId: string, previousCustomerId?: string | null): Promise<void> {
    try {
      const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: EP_SELECT });
      if (!ep) return;
      const touched = new Set<string>();
      const cur = await this.prisma.endpointMdmLink.findFirst({ where: { endpointId, current: true } });
      if (cur && cur.customerId !== ep.customerId) {
        await this.end(cur, 'business_changed');
        touched.add(cur.customerId);
      }
      if (ep.status === 'ARCHIVED') {
        const now = cur && cur.customerId === ep.customerId ? cur : null;
        if (now) await this.end(now, 'endpoint_retired');
      } else if (ep.customerId) {
        await this.evaluate(ep);
      }
      if (ep.customerId) touched.add(ep.customerId);
      if (previousCustomerId) touched.add(previousCustomerId);
      for (const c of touched) await this.evaluatePeers(ep, c);
    } catch (e) {
      this.logger.warn(`reconcile ${endpointId}: ${(e as Error).name}`);
    }
  }

  /** After an MDM sync: every live computer of the customer that reported a serial or an identifier. Never throws. */
  async reconcileCustomer(customerId: string): Promise<void> {
    try {
      const eps = await this.prisma.endpoint.findMany({
        where: {
          customerId, status: { not: 'ARCHIVED' },
          OR: [{ serialNumber: { not: null } }, { inventory: { OR: [{ serialNumber: { not: null } }, { entraDeviceId: { not: null } }, { mdmDeviceId: { not: null } }] } }],
        },
        select: EP_SELECT, orderBy: { id: 'asc' }, take: CUSTOMER_MAX,
      });
      for (const ep of eps) await this.evaluate(ep);
    } catch (e) {
      this.logger.warn(`reconcile customer ${customerId}: ${(e as Error).name}`);
    }
  }

  private async evaluatePeers(ep: Ep, customerId: string) {
    const f = facts(ep);
    const where = this.sharingWhere(f, customerId);
    if (!where) return;
    const peers = await this.prisma.endpoint.findMany({ where: { AND: [where, { id: { not: ep.id } }, { status: { not: 'ARCHIVED' } }] }, select: EP_SELECT, take: PEERS_MAX });
    for (const p of peers) await this.evaluate(p);
  }

  /** Computers of `customerId` that may share this one's serial or an identifier, or null when it has neither. */
  private sharingWhere(f: EndpointFacts, customerId: string): Prisma.EndpointWhereInput | null {
    const serial = cleanSerial(f.serial);
    const ids = [guid(f.entraDeviceId), guid(f.mdmDeviceId)].filter((x): x is string => !!x);
    const or: Prisma.EndpointWhereInput[] = [];
    if (serial) or.push({ serialNumber: { contains: serial, mode: 'insensitive' } }, { inventory: { serialNumber: { contains: serial, mode: 'insensitive' } } });
    for (const id of ids) or.push({ inventory: { entraDeviceId: id } }, { inventory: { mdmDeviceId: id } });
    return or.length ? { customerId, OR: or } : null;
  }

  /** One live computer with a customer: decide, then keep or replace its current row. */
  private async evaluate(ep: Ep): Promise<void> {
    if (!ep.customerId || ep.status === 'ARCHIVED') return;
    const f = facts(ep);
    const serial = cleanSerial(f.serial);
    const ids = [guid(f.entraDeviceId), guid(f.mdmDeviceId)].filter((x): x is string => !!x);
    const devOr: Prisma.MobileDeviceWhereInput[] = [];
    if (serial) devOr.push({ serialNumber: { contains: serial, mode: 'insensitive' } });
    for (const id of ids) devOr.push({ providerDeviceId: { equals: id, mode: 'insensitive' } });
    const rows = devOr.length
      ? await this.prisma.mobileDevice.findMany({ where: { customerId: ep.customerId, OR: devOr }, select: { id: true, customerId: true, serialNumber: true, providerDeviceId: true, enrollmentState: true, name: true, model: true, platform: true }, orderBy: { id: 'asc' }, take: 50 })
      : [];
    const devices: DeviceFacts[] = rows.map((d) => ({ id: d.id, customerId: d.customerId, serial: d.serialNumber, providerDeviceId: d.providerDeviceId, enrollmentState: d.enrollmentState, label: deviceLabel(d) }));
    const where = this.sharingWhere(f, ep.customerId);
    const peers = where ? (await this.prisma.endpoint.findMany({ where: { AND: [where, { id: { not: ep.id } }] }, select: EP_SELECT, take: PEERS_MAX })).map(facts) : [];
    const d = decideMatch(f, devices, peers);
    const cur = await this.prisma.endpointMdmLink.findFirst({ where: { endpointId: ep.id, current: true } });
    if (cur && cur.customerId === ep.customerId && transition(cur, d) === 'keep') {
      await this.prisma.endpointMdmLink.updateMany({ where: { id: cur.id, current: true }, data: { evaluatedAt: new Date() } });
      return;
    }
    await this.replace(ep, cur, d);
  }

  private async replace(ep: Ep, cur: Link | null, d: Decision) {
    const movedFrom = d.match === 'exact' && d.mobileDeviceId ? await this.retiredHolder(ep, d.mobileDeviceId) : null;
    try {
      await this.prisma.$transaction(async (tx) => {
        if (cur) {
          const n = await tx.endpointMdmLink.updateMany({ where: { id: cur.id, current: true }, data: { current: false, endedAt: new Date(), endedReason: cur.customerId === ep.customerId ? 'rematched' : 'business_changed' } });
          if (n.count !== 1) throw new ConflictException('changed meanwhile');
        }
        await tx.endpointMdmLink.create({
          data: {
            tenantId: ep.tenantId, customerId: ep.customerId!, endpointId: ep.id, current: true,
            match: d.match, matchedBy: d.matchedBy, mobileDeviceId: d.mobileDeviceId, targetLabel: d.targetLabel, serial: d.serial,
            candidates: d.candidates as Prisma.InputJsonValue, candidateKey: d.candidateKey, competingEndpoints: d.competingEndpoints,
            reason: d.reason, review: d.match === 'ambiguous' ? 'pending' : null, movedFromEndpointId: movedFrom?.endpointId ?? null,
          },
        });
      });
    } catch (e) {
      // Another evaluation of the same computer won (the one-current index, or the conditional end): its row stands.
      if (e instanceof ConflictException || (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002')) return;
      throw e;
    }
  }

  /**
   * A reimage: the newest other computer of the customer that was linked to
   * this device and is now archived (or gone), so the new row can say where
   * the match moved from. Its rows stay as they are.
   */
  private async retiredHolder(ep: Ep, mobileDeviceId: string): Promise<{ endpointId: string } | null> {
    const prior = await this.prisma.endpointMdmLink.findMany({
      where: { customerId: ep.customerId!, mobileDeviceId, endpointId: { not: ep.id } },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }], select: { endpointId: true }, take: 20,
    });
    if (!prior.length) return null;
    const ids = [...new Set(prior.map((p) => p.endpointId))];
    const live = new Set((await this.prisma.endpoint.findMany({ where: { id: { in: ids }, status: { not: 'ARCHIVED' } }, select: { id: true } })).map((e) => e.id));
    const id = ids.find((x) => !live.has(x));
    return id ? { endpointId: id } : null;
  }

  private async end(row: Link, reason: EndedReason) {
    await this.prisma.endpointMdmLink.updateMany({ where: { id: row.id, current: true }, data: { current: false, endedAt: new Date(), endedReason: reason } });
  }

  // ── Who may see the MDM side ──────────────────────────────────────────────

  /**
   * Whether this caller may see the customer's mobile devices: MdmService's
   * rule (§90), restated without throwing. A technician needs mobile:view on
   * an assignment covering the whole customer.
   */
  private mobileViewIn(actor: ActorContext, customerId: string | null): boolean {
    if (!customerId) return false;
    if (actor.isPlatformAdmin) return true;
    if (actor.technician) {
      return actor.technician.businessId === customerId && actor.businessId === customerId
        && actor.technician.sources.some((s) => s.endpointIds === null && (s.capabilities as string[]).includes(CAP.MOBILE_VIEW));
    }
    return actor.businessId === customerId && this.acl.can(actor, CAP.MOBILE_VIEW);
  }

  // ── Reads ─────────────────────────────────────────────────────────────────

  /** The device page's card: what the computer reported, its current match and its history. Writes nothing. */
  async forDevice(actor: ActorContext, endpointId: string) {
    const ep = await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const now = new Date();
    const [inv, rows, connectors] = await Promise.all([
      this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { entraDeviceId: true, entraJoinType: true, mdmEnrollmentState: true, mdmEnrollmentId: true, mdmDeviceId: true, mdmProvider: true, identityReadAt: true } }),
      this.prisma.endpointMdmLink.findMany({ where: { endpointId }, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }], take: HISTORY_MAX + 1 }),
      ep.customerId ? this.prisma.mdmConnector.count({ where: { customerId: ep.customerId } }) : Promise.resolve(0),
    ]);
    const mobile = this.mobileViewIn(actor, ep.customerId);
    const current = rows.find((r) => r.current && r.customerId === ep.customerId) ?? null;
    const ids = [...new Set(rows.flatMap((r) => [r.mobileDeviceId, ...this.candidateIds(r)]).filter((x): x is string => !!x))];
    const devices = mobile && ids.length && ep.customerId
      ? new Map((await this.prisma.mobileDevice.findMany({ where: { id: { in: ids }, customerId: ep.customerId }, select: { id: true, name: true, model: true, platform: true, enrollmentState: true, complianceState: true, lastCheckInAt: true, lastSyncedAt: true, notReportedSince: true } })).map((d) => [d.id, d]))
      : new Map();
    const deviceView = (id: string | null) => {
      if (!id) return null;
      if (!mobile) return { id: null, hidden: true };
      const d = devices.get(id);
      if (!d) return { id, gone: true };
      const s = staleness(d.lastCheckInAt ?? null, now, MDM_STALE_DAYS);
      return {
        id: d.id, label: deviceLabel(d), enrollmentState: d.enrollmentState, complianceState: d.complianceState,
        lastCheckInAt: d.lastCheckInAt?.toISOString() ?? null, lastSyncedAt: d.lastSyncedAt.toISOString(), notReportedSince: d.notReportedSince?.toISOString() ?? null,
        ageSeconds: s.ageSeconds, stale: s.stale || !!d.notReportedSince || d.enrollmentState === 'not_reported',
      };
    };
    const linkView = (r: Link) => ({
      id: r.id, current: r.current, match: r.match, matchedBy: r.matchedBy, reason: r.reason, review: r.review,
      serial: r.serial, competingEndpoints: r.competingEndpoints,
      device: deviceView(r.mobileDeviceId), targetLabel: mobile ? r.targetLabel : null,
      candidates: mobile ? this.candidateIds(r).map((id) => deviceView(id)) : [],
      movedFromEndpointId: r.movedFromEndpointId, reviewedAt: r.reviewedAt?.toISOString() ?? null,
      evaluatedAt: r.evaluatedAt.toISOString(), createdAt: r.createdAt.toISOString(), endedAt: r.endedAt?.toISOString() ?? null, endedReason: r.endedReason,
    });
    const idAge = staleness(inv?.identityReadAt ?? null, now, IDENTITY_STALE_DAYS);
    return {
      identity: inv?.identityReadAt ? {
        entraDeviceId: inv.entraDeviceId, entraJoinType: inv.entraJoinType, mdmEnrollmentState: inv.mdmEnrollmentState,
        mdmEnrollmentId: inv.mdmEnrollmentId, mdmDeviceId: inv.mdmDeviceId, mdmProvider: inv.mdmProvider,
        readAt: inv.identityReadAt.toISOString(), ageSeconds: idAge.ageSeconds, stale: idAge.stale,
      } : null,
      mdmInUse: connectors > 0,
      canSeeMobile: mobile,
      canReview: mobile && this.acl.canOnEndpoint(actor, endpointId, [CAP.COMPUTERS_VIEW, CAP.COMPUTERS_EDIT]),
      current: current ? linkView(current) : null,
      history: rows.filter((r) => r !== current).slice(0, HISTORY_MAX).map(linkView),
      staleAfterDays: { identity: IDENTITY_STALE_DAYS, mdm: MDM_STALE_DAYS },
    };
  }

  private candidateIds(r: Link): string[] {
    const c = Array.isArray(r.candidates) ? r.candidates : [];
    return c.map((x) => (x && typeof x === 'object' && !Array.isArray(x) ? (x as Record<string, unknown>).id : null)).filter(isId);
  }

  /**
   * The manual review list: ambiguous matches nobody has answered, of
   * computers the caller can see, in customers whose mobile devices the
   * caller can see. Writes nothing.
   */
  async reviewList(actor: ActorContext, requestedBusinessId?: string) {
    if (requestedBusinessId !== undefined && !isId(requestedBusinessId)) throw new ForbiddenException({ code: 'INVALID_BUSINESS', message: 'That is not a business id.' });
    let customerId: string | undefined;
    if (actor.isPlatformAdmin) customerId = requestedBusinessId;
    else {
      const b = this.acl.requireScope(actor, requestedBusinessId ?? null);
      if (!this.mobileViewIn(actor, b)) throw new ForbiddenException({ code: 'MOBILE_VIEW_REQUIRED', message: 'Reviewing computer and mobile device matches needs the View mobile devices permission on the whole business.' });
      customerId = b;
    }
    const rows = await this.prisma.endpointMdmLink.findMany({
      where: { current: true, match: 'ambiguous', review: 'pending', ...(customerId ? { customerId } : {}) },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }], take: REVIEW_MAX,
    });
    if (!rows.length) return { items: [], truncated: false };
    const eps = await this.prisma.endpoint.findMany({
      where: { AND: [{ id: { in: rows.map((r) => r.endpointId) } }, this.acl.endpointVisibilityWhere(actor, customerId ?? null), { status: { not: 'ARCHIVED' } }] },
      select: { id: true, name: true, hostname: true, customerId: true, customer: { select: { name: true } } },
    });
    const byId = new Map(eps.map((e) => [e.id, e]));
    const visible = rows.filter((r) => { const e = byId.get(r.endpointId); return !!e && e.customerId === r.customerId; });
    const devIds = [...new Set(visible.flatMap((r) => this.candidateIds(r)))];
    const devs = new Map((await this.prisma.mobileDevice.findMany({ where: { id: { in: devIds } }, select: { id: true, customerId: true, name: true, model: true, platform: true, enrollmentState: true, lastCheckInAt: true, notReportedSince: true } })).map((d) => [d.id, d]));
    const now = new Date();
    return {
      items: visible.map((r) => {
        const e = byId.get(r.endpointId)!;
        return {
          id: r.id, endpoint: { id: e.id, name: e.name, hostname: e.hostname }, business: { id: r.customerId, name: e.customer?.name ?? null },
          reason: r.reason, serial: r.serial, competingEndpoints: r.competingEndpoints, createdAt: r.createdAt.toISOString(),
          candidates: this.candidateIds(r).map((id) => devs.get(id)).filter((d) => !!d && d.customerId === r.customerId).map((d) => {
            const s = staleness(d!.lastCheckInAt ?? null, now, MDM_STALE_DAYS);
            return { id: d!.id, label: deviceLabel(d!), enrollmentState: d!.enrollmentState, lastCheckInAt: d!.lastCheckInAt?.toISOString() ?? null, ageSeconds: s.ageSeconds, stale: s.stale || !!d!.notReportedSince };
          }),
        };
      }),
      truncated: rows.length === REVIEW_MAX,
    };
  }

  // ── A person's answer to an ambiguous match ───────────────────────────────

  confirm(actor: ActorContext, endpointId: string, linkId: string, raw: unknown) {
    const d = ConfirmInput.safeParse(raw ?? {});
    if (!d.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Name the mobile device this computer is (mobileDeviceId).' });
    return this.answer(actor, endpointId, linkId, 'confirmed', d.data.mobileDeviceId);
  }

  dismiss(actor: ActorContext, endpointId: string, linkId: string, raw: unknown) {
    if (raw && typeof raw === 'object' && Object.keys(raw).length) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Dismissing takes no fields.' });
    return this.answer(actor, endpointId, linkId, 'dismissed', null);
  }

  private async answer(actor: ActorContext, endpointId: string, linkId: string, review: 'confirmed' | 'dismissed', mobileDeviceId: string | null) {
    const ep = await this.acl.assertEndpointCapabilities(actor, endpointId, [CAP.COMPUTERS_VIEW, CAP.COMPUTERS_EDIT]);
    if (!this.mobileViewIn(actor, ep.customerId)) throw new ForbiddenException({ code: 'MOBILE_VIEW_REQUIRED', message: 'Reviewing a match needs the View mobile devices permission on the whole business.' });
    if (!isId(linkId)) throw new NotFoundException('Match not found');
    const row = await this.prisma.endpointMdmLink.findFirst({ where: { id: linkId, endpointId, customerId: ep.customerId ?? '__none__' } });
    if (!row) throw new NotFoundException('Match not found');
    if (!row.current || row.match !== 'ambiguous' || row.review !== 'pending') {
      throw new ConflictException({ code: 'NOT_PENDING', message: 'This match is no longer waiting for review. Reload to see the current one.' });
    }
    let label: string | null = null;
    if (review === 'confirmed') {
      if (!this.candidateIds(row).includes(mobileDeviceId!)) throw new BadRequestException({ code: 'NOT_A_CANDIDATE', message: 'That mobile device is not one of this match’s candidates.' });
      const dev = await this.prisma.mobileDevice.findFirst({ where: { id: mobileDeviceId!, customerId: row.customerId }, select: { name: true, model: true, platform: true } });
      if (!dev) throw new BadRequestException({ code: 'NOT_A_CANDIDATE', message: 'That mobile device is no longer in this business.' });
      label = deviceLabel(dev);
    }
    const at = new Date();
    const id = await this.prisma.$transaction(async (tx) => {
      const n = await tx.endpointMdmLink.updateMany({ where: { id: row.id, current: true, review: 'pending' }, data: { current: false, endedAt: at, endedReason: 'reviewed' } });
      if (n.count !== 1) throw new ConflictException({ code: 'NOT_PENDING', message: 'This match is no longer waiting for review. Reload to see the current one.' });
      const created = await tx.endpointMdmLink.create({
        data: {
          tenantId: row.tenantId, customerId: row.customerId, endpointId, current: true,
          match: review === 'confirmed' ? 'exact' : 'none', matchedBy: review === 'confirmed' ? 'manual' : null,
          mobileDeviceId: review === 'confirmed' ? mobileDeviceId : null, targetLabel: label, serial: row.serial,
          candidates: row.candidates as Prisma.InputJsonValue, candidateKey: row.candidateKey, competingEndpoints: row.competingEndpoints,
          reason: review, review, reviewedById: actor.userId, reviewedAt: at,
        },
      });
      await tx.activityLog.create({ data: this.audit.entry({
        action: review === 'confirmed' ? 'MDM_CORRELATION_CONFIRMED' : 'MDM_CORRELATION_DISMISSED',
        actorId: actor.userId, actorIp: actor.ip, tenantId: row.tenantId ?? undefined, customerId: row.customerId,
        resource: 'endpoint', resourceId: endpointId,
        meta: { linkId: created.id, replaces: row.id, reason: row.reason, mobileDeviceId: review === 'confirmed' ? mobileDeviceId : null, candidates: this.candidateIds(row).length, viaTechnicianAssignment: !!actor.technician },
      }) });
      return created.id;
    });
    return { id, review };
  }
}
