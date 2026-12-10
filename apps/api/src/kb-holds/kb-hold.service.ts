import { ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, BadRequestException } from '@nestjs/common';
import { ModuleRef } from '@nestjs/core';
import { Prisma, type PatchKbHold } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import type { GroupMembershipService } from '../group-policy/membership.service';
import { assertFresh } from '../security-controls/review';
import { CAP } from '../rbac/capabilities';
import { MAX_OPEN_PER_CUSTOMER, expiryFor, heldInPlan, heldKbs, holdState, parseKbHold, type HoldComputer, type HoldEndReason, type HoldScope } from './kb-hold';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
/** Most computers an affected-devices list reads. */
export const AFFECTED_MAX = 2000;
/** Holds ended per sweep pass. */
const EXPIRE_BATCH = 200;

type Named = { updateId: string; revision: number };
export interface PlanConflict { endpointId: string; updateId: string; revision: number; kb: string; holdId: string; expiresAt: Date }

/**
 * KB holds (0.169, patch.kb-hold, §159). The only writer of PatchKbHold.
 *
 * Who may set or end one: the people who may set a blackout (§111), with
 * reach over the whole scope. A Platform Admin or the MSP anywhere; a
 * Business Owner in their own customer; a technician whose assignment grants
 * computers:edit and actions:request over the whole customer, or, for a
 * one-computer hold, over that computer; a Business User with both
 * capabilities, for a computer they can see. Anything wider than one
 * computer needs the whole customer.
 *
 * Setting one names `patching.kbhold` (§62, default `off`), then writes its
 * audit row with logOrFail, then inserts. Ending one early never asks: it is a
 * conditional updateMany with its audit row in the same transaction, as is
 * the sweep's `expired`. A hold never relaxes anything; it only holds.
 */
@Injectable()
export class KbHoldService {
  private readonly logger = new Logger('KbHolds');

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly moduleRef: ModuleRef,
  ) {}

  /**
   * Group membership, resolved when first needed. ActionsService depends on
   * this service, and a static import of the membership service would load
   * actions.service.ts again through the device list (a module cycle).
   */
  private membershipSvc: GroupMembershipService | null = null;
  private async membership(): Promise<GroupMembershipService> {
    if (!this.membershipSvc) {
      const { GroupMembershipService: Cls } = await import('../group-policy/membership.service');
      this.membershipSvc = this.moduleRef.get(Cls, { strict: false });
    }
    return this.membershipSvc!;
  }

  // ── Who ───────────────────────────────────────────────────────────────────

  private isMsp(a: ActorContext) {
    return a.isPlatformAdmin || (!a.technician && !a.machine && (a.platformPermissions ?? []).includes('technicians:manage' as never));
  }

  private grants(caps: readonly string[]) {
    return caps.includes(CAP.COMPUTERS_EDIT) && caps.includes(CAP.ACTIONS_REQUEST);
  }

  /** Why this person may not set or end a hold on this scope, or null. */
  refusal(a: ActorContext, customerId: string, scope: string, endpointId: string | null): string | null {
    if (a.machine) return 'An API key does not set or end KB holds.';
    if (this.isMsp(a)) return null;
    if (a.technician) {
      if (a.technician.businessId !== customerId) return 'You are not assigned to this customer.';
      const whole = a.technician.sources.some((s) => s.endpointIds === null && this.grants(s.capabilities as string[]));
      if (whole) return null;
      if (scope === 'endpoint' && endpointId && a.technician.sources.some((s) => (s.endpointIds ?? []).includes(endpointId) && this.grants(s.capabilities as string[]))) return null;
      return scope === 'endpoint'
        ? 'A hold on this device needs an assignment that grants computers:edit and actions:request over it.'
        : 'A hold wider than one device needs an assignment that grants computers:edit and actions:request over the whole customer.';
    }
    if (a.businessId !== customerId) return 'You do not have access to that customer.';
    if (this.acl.isBusinessOwner(a)) return null;
    if (scope === 'endpoint' && this.grants(a.capabilities as string[])) return null;
    return 'A hold is set by a Business Owner of this customer, the MSP, a technician with computers:edit and actions:request over the whole scope, or someone with both on that one device.';
  }

  private async customer(actor: ActorContext, businessId: string) {
    if (!ID_RE.test(businessId)) throw new NotFoundException('Customer not found');
    await this.acl.assertBusinessInScope(actor, businessId);
    const b = await this.prisma.customer.findUnique({ where: { id: businessId }, select: { id: true, tenantId: true, isActive: true, isArchived: true } });
    if (!b || !b.isActive || b.isArchived || !b.tenantId) throw new NotFoundException('Customer not found');
    return b as { id: string; tenantId: string };
  }

  /** The scope's target, in this customer only: another business's (or a made-up) id is the same 404. */
  private async target(actor: ActorContext, customerId: string, scope: HoldScope, targetId: string | null) {
    if (scope === 'customer') return { endpointId: null, groupId: null, siteId: null, label: 'every device of the customer' };
    if (scope === 'endpoint') {
      const e = await this.prisma.endpoint.findFirst({ where: { id: targetId!, customerId, status: { not: 'ARCHIVED' } }, select: { id: true, name: true, hostname: true } });
      if (!e) throw new NotFoundException('Computer not found');
      await this.acl.assertEndpointInScope(actor, e.id);
      return { endpointId: e.id, groupId: null, siteId: null, label: e.hostname ?? e.name };
    }
    if (scope === 'group') {
      const g = await this.prisma.endpointGroup.findFirst({ where: { id: targetId!, customerId }, select: { id: true, name: true } });
      if (!g) throw new NotFoundException('Group not found');
      return { endpointId: null, groupId: g.id, siteId: null, label: g.name };
    }
    const s = await this.prisma.site.findFirst({ where: { id: targetId!, customerId }, select: { id: true, name: true } });
    if (!s) throw new NotFoundException('Site not found');
    return { endpointId: null, groupId: null, siteId: s.id, label: s.name };
  }

  // ── Setting ───────────────────────────────────────────────────────────────

  async create(actor: ActorContext, raw: unknown, freshMethod: string | null, now = new Date()) {
    const p = parseKbHold(raw);
    if (!p.ok) throw new BadRequestException({ code: p.code, message: p.message });
    const v = p.value;
    const b = await this.customer(actor, v.businessId);
    const t = await this.target(actor, b.id, v.scope, v.targetId);
    const why = this.refusal(actor, b.id, v.scope, t.endpointId);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    const open = await this.prisma.patchKbHold.count({ where: { customerId: b.id, endedAt: null, expiresAt: { gt: now } } });
    if (open >= MAX_OPEN_PER_CUSTOMER) throw new ConflictException({ code: 'TOO_MANY_KB_HOLDS', message: `At most ${MAX_OPEN_PER_CUSTOMER} KB holds in force per customer.` });
    const same = await this.prisma.patchKbHold.findFirst({ where: { customerId: b.id, kb: v.kb, scope: v.scope, endpointId: t.endpointId, groupId: t.groupId, siteId: t.siteId, endedAt: null } });
    if (same && same.expiresAt > now) throw new ConflictException({ code: 'KB_HOLD_EXISTS', message: `${v.kb} is already held here until ${same.expiresAt.toISOString()}. End it first to set another.` });

    assertFresh(freshMethod, { action: 'patching.kbhold', message: 'A KB hold stops this update being installed on these devices until it expires. Confirm it is you.' });

    if (same) await this.endOne(same, 'expired', null, now); // past its expiry, not yet swept
    const id = randomBytes(16).toString('hex');
    const expiresAt = expiryFor(now, v.expiresInDays);
    await this.audit.logOrFail({
      action: 'PATCH_KB_HOLD_SET', actorId: actor.userId, actorIp: actor.ip, tenantId: b.tenantId, customerId: b.id,
      resource: 'patch_kb_hold', resourceId: id,
      meta: { holdId: id, kb: v.kb, scope: v.scope, endpointId: t.endpointId, groupId: t.groupId, siteId: t.siteId, expiresAt: expiresAt.toISOString(), hasReason: true, viaTechnicianAssignment: !!actor.technician },
    });
    try {
      const row = await this.prisma.patchKbHold.create({
        data: { id, tenantId: b.tenantId, customerId: b.id, scope: v.scope, endpointId: t.endpointId, groupId: t.groupId, siteId: t.siteId, kb: v.kb, reason: v.reason, expiresAt, createdById: actor.userId, createdAt: now },
      });
      return this.view(row, now, t.label, true);
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'KB_HOLD_EXISTS', message: 'Another hold for this KB and scope was set at the same moment.' });
      throw e;
    }
  }

  // ── Ending ────────────────────────────────────────────────────────────────

  /** Move one open hold to ended, once, with its audit row in the same transaction. */
  private async endOne(h: PatchKbHold, cause: HoldEndReason, by: ActorContext | null, now: Date): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      const u = await tx.patchKbHold.updateMany({ where: { id: h.id, endedAt: null }, data: { endedAt: now, endedById: by ? by.userId : null, endReason: cause } });
      if (!u.count) return false;
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'PATCH_KB_HOLD_ENDED', actorId: by?.userId, actorIp: by?.ip, tenantId: h.tenantId, customerId: h.customerId,
          resource: 'patch_kb_hold', resourceId: h.id,
          meta: { holdId: h.id, kb: h.kb, scope: h.scope, endpointId: h.endpointId, groupId: h.groupId, siteId: h.siteId, cause, expiresAt: h.expiresAt.toISOString() },
        }),
      });
      return true;
    });
  }

  /** End a hold early. The same reach as setting it; never a fresh confirmation (what it held may then go ahead, at the next decision). */
  async revoke(actor: ActorContext, id: string, now = new Date()) {
    if (!ID_RE.test(id)) throw new NotFoundException('Hold not found');
    const h = await this.prisma.patchKbHold.findUnique({ where: { id } });
    if (!h) throw new NotFoundException('Hold not found');
    await this.customer(actor, h.customerId).catch(() => { throw new NotFoundException('Hold not found'); });
    if (h.endpointId) await this.acl.assertEndpointInScope(actor, h.endpointId).catch(() => { throw new NotFoundException('Hold not found'); });
    const why = this.refusal(actor, h.customerId, h.scope, h.endpointId);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    if (h.endedAt || h.expiresAt <= now) throw new ConflictException({ code: 'KB_HOLD_OVER', message: 'This hold has already ended.' });
    if (!(await this.endOne(h, 'revoked', actor, now))) throw new ConflictException({ code: 'KB_HOLD_OVER', message: 'This hold was ended by someone else.' });
    const row = await this.prisma.patchKbHold.findUnique({ where: { id } });
    return this.view(row!, now, null, false);
  }

  /** The sweep step (PATCH_POLICY_SWEEP): end every hold past its expiry as `expired`. A hold already reads as over from its date; this records it. Never throws. */
  async expire(now = new Date()): Promise<number> {
    let n = 0;
    try {
      const due = await this.prisma.patchKbHold.findMany({ where: { endedAt: null, expiresAt: { lte: now } }, orderBy: { expiresAt: 'asc' }, take: EXPIRE_BATCH });
      for (const h of due) if (await this.endOne(h, 'expired', null, now)) n++;
      if (n) this.logger.log(`KB holds expired: ${n}`);
    } catch (e) {
      this.logger.warn(`KB hold expiry pass failed: ${String(e)}`);
    }
    return n;
  }

  // ── Reading ───────────────────────────────────────────────────────────────

  private view(h: PatchKbHold, now: Date, target: string | null, mayEnd: boolean) {
    return {
      id: h.id, customerId: h.customerId, scope: h.scope, endpointId: h.endpointId, groupId: h.groupId, siteId: h.siteId, target,
      kb: h.kb, reason: h.reason, expiresAt: h.expiresAt, createdAt: h.createdAt, createdById: h.createdById,
      endedAt: h.endedAt, endReason: h.endReason, state: holdState(h, now), mayEnd: mayEnd && holdState(h, now) === 'in_force',
    };
  }

  /** The computers (of those visible to the reader) that a hold covers, under endpointVisibilityWhere. */
  private async covered(actor: ActorContext, h: PatchKbHold): Promise<string[]> {
    const base: Prisma.EndpointWhereInput = { AND: [this.acl.endpointVisibilityWhere(actor, h.customerId), { customerId: h.customerId, status: { not: 'ARCHIVED' } }] };
    if (h.scope === 'endpoint') return (await this.prisma.endpoint.findMany({ where: { AND: [base, { id: h.endpointId! }] }, select: { id: true } })).map((e) => e.id);
    if (h.scope === 'site') return (await this.prisma.endpoint.findMany({ where: { AND: [base, { siteId: h.siteId! }] }, select: { id: true }, take: AFFECTED_MAX })).map((e) => e.id);
    const visible = (await this.prisma.endpoint.findMany({ where: base, select: { id: true }, take: AFFECTED_MAX })).map((e) => e.id);
    if (h.scope === 'customer') return visible;
    const m = await (await this.membership()).snapshot([h.groupId!], visible);
    return m.members(h.groupId!);
  }

  /** The devices a hold affects: covered, visible to the reader, and whose last scan offers the KB. */
  async affected(actor: ActorContext, id: string, now = new Date()) {
    if (!ID_RE.test(id)) throw new NotFoundException('Hold not found');
    const h = await this.prisma.patchKbHold.findUnique({ where: { id } });
    if (!h) throw new NotFoundException('Hold not found');
    await this.customer(actor, h.customerId).catch(() => { throw new NotFoundException('Hold not found'); });
    if (h.endpointId) await this.acl.assertEndpointInScope(actor, h.endpointId).catch(() => { throw new NotFoundException('Hold not found'); });
    const ids = await this.covered(actor, h);
    const offered = await this.offering(ids, h.kb);
    const eps = await this.prisma.endpoint.findMany({ where: { id: { in: [...offered.keys()] } }, select: { id: true, name: true, hostname: true }, orderBy: { name: 'asc' } });
    return {
      hold: this.view(h, now, null, false), covered: ids.length,
      devices: eps.map((e) => ({ id: e.id, hostname: e.hostname ?? e.name, scannedAt: offered.get(e.id) ?? null })),
    };
  }

  /** Of these computers, those whose last scan offers this KB, with when they scanned. */
  private async offering(ids: string[], kb: string): Promise<Map<string, Date | null>> {
    if (!ids.length) return new Map();
    const rows = await this.prisma.endpointInventory.findMany({
      where: { endpointId: { in: ids }, pendingUpdates: { array_contains: [{ kb }] } },
      select: { endpointId: true, patchScannedAt: true, updatesCheckedAt: true },
    });
    return new Map(rows.map((r) => [r.endpointId, r.patchScannedAt ?? r.updatesCheckedAt ?? null]));
  }

  /** A customer's holds: in force, then ended in the last 90 days. A one-device hold the reader cannot see is not listed. */
  async list(actor: ActorContext, businessId: string, now = new Date()) {
    const b = await this.customer(actor, businessId);
    const since = new Date(now.getTime() - 90 * 86_400_000);
    const rows = await this.prisma.patchKbHold.findMany({
      where: { customerId: b.id, OR: [{ endedAt: null }, { endedAt: { gt: since } }] },
      orderBy: [{ endedAt: { sort: 'desc', nulls: 'first' } }, { expiresAt: 'desc' }], take: 200,
    });
    const epIds = [...new Set(rows.map((r) => r.endpointId).filter((x): x is string => !!x))];
    const visible = new Map((await this.prisma.endpoint.findMany({ where: { AND: [this.acl.endpointVisibilityWhere(actor, b.id), { id: { in: epIds } }] }, select: { id: true, name: true, hostname: true } })).map((e) => [e.id, e.hostname ?? e.name]));
    const groups = new Map((await this.prisma.endpointGroup.findMany({ where: { customerId: b.id, id: { in: rows.map((r) => r.groupId).filter((x): x is string => !!x) } }, select: { id: true, name: true } })).map((g) => [g.id, g.name]));
    const sites = new Map((await this.prisma.site.findMany({ where: { customerId: b.id, id: { in: rows.map((r) => r.siteId).filter((x): x is string => !!x) } }, select: { id: true, name: true } })).map((s) => [s.id, s.name]));
    const out = [];
    for (const r of rows) {
      if (r.endpointId && !visible.has(r.endpointId)) continue;
      const label = r.scope === 'endpoint' ? visible.get(r.endpointId!)! : r.scope === 'group' ? groups.get(r.groupId!) ?? 'a removed group' : r.scope === 'site' ? sites.get(r.siteId!) ?? 'a removed site' : 'every device of the customer';
      const v = this.view(r, now, label, this.refusal(actor, r.customerId, r.scope, r.endpointId) === null);
      const affected = v.state === 'in_force' ? (await this.offering(await this.covered(actor, r), r.kb)).size : null;
      out.push({ ...v, affected });
    }
    return {
      holds: out,
      canSetWide: this.refusal(actor, b.id, 'customer', null) === null,
      refusal: this.refusal(actor, b.id, 'customer', null),
      limits: { reasonMin: 3, reasonMax: 500, expiryMinDays: 1, expiryMaxDays: 90 },
      groups: (await this.prisma.endpointGroup.findMany({ where: { customerId: b.id }, select: { id: true, name: true }, orderBy: { name: 'asc' }, take: 200 })),
      sites: (await this.prisma.site.findMany({ where: { customerId: b.id }, select: { id: true, name: true }, orderBy: { name: 'asc' }, take: 200 })),
    };
  }

  // ── Deciding (no access check: callers check scope; this only reads) ──────

  /** The KBs held at `at` for each of these computers, each with the hold that ends last. */
  async heldFor(endpointIds: string[], at = new Date()): Promise<Map<string, Map<string, PatchKbHold>>> {
    const out = new Map<string, Map<string, PatchKbHold>>();
    const ids = [...new Set(endpointIds)];
    if (!ids.length) return out;
    const eps = await this.prisma.endpoint.findMany({ where: { id: { in: ids } }, select: { id: true, customerId: true, siteId: true } });
    const customers = [...new Set(eps.map((e) => e.customerId).filter((x): x is string => !!x))];
    if (!customers.length) return out;
    const holds = await this.prisma.patchKbHold.findMany({ where: { customerId: { in: customers }, endedAt: null, expiresAt: { gt: at } } });
    if (!holds.length) return out;
    const groupIds = [...new Set(holds.map((h) => h.groupId).filter((x): x is string => !!x))];
    const m = groupIds.length ? await (await this.membership()).snapshot(groupIds, ids) : null;
    for (const e of eps) {
      const c: HoldComputer = { id: e.id, customerId: e.customerId, siteId: e.siteId, groups: m ? m.groupsOf(e.id) : new Set() };
      const k = heldKbs(holds, c, at);
      if (k.size) out.set(e.id, k);
    }
    return out;
  }

  /** The holds in force on one computer (no access check). */
  async forDevice(endpointId: string, at = new Date()) {
    const held = (await this.heldFor([endpointId], at)).get(endpointId);
    return [...(held?.values() ?? [])].map((h) => ({ id: h.id, kb: h.kb, scope: h.scope, expiresAt: h.expiresAt, reason: h.reason }));
  }

  /**
   * Which named updates a plan would install that are held on which of its
   * computers. The KB of an update comes from the computer's own last scan,
   * then from what the deployment recorded about it (`recorded`).
   */
  async planConflicts(endpointIds: string[], named: readonly Named[], recorded: readonly (Named & { kb?: string | null })[], at = new Date()): Promise<PlanConflict[]> {
    const held = await this.heldFor(endpointIds, at);
    if (!held.size) return [];
    const inv = await this.prisma.endpointInventory.findMany({ where: { endpointId: { in: [...held.keys()] } }, select: { endpointId: true, patchPosture: true } });
    const scanned = new Map<string, Map<string, string>>();
    for (const r of inv) {
      const ups = (r.patchPosture as { updates?: unknown } | null)?.updates;
      const m = new Map<string, string>();
      if (Array.isArray(ups)) for (const u of ups as { updateId?: unknown; revision?: unknown; kb?: unknown }[]) if (typeof u?.updateId === 'string' && typeof u.revision === 'number' && typeof u.kb === 'string') m.set(`${u.updateId}@${u.revision}`, u.kb);
      scanned.set(r.endpointId, m);
    }
    const rec = new Map(recorded.filter((u) => typeof u.kb === 'string').map((u) => [`${u.updateId}@${u.revision}`, u.kb as string]));
    const out: PlanConflict[] = [];
    for (const [endpointId, kbs] of held) {
      const own = scanned.get(endpointId);
      for (const c of heldInPlan(named, (u) => own?.get(`${u.updateId}@${u.revision}`) ?? rec.get(`${u.updateId}@${u.revision}`) ?? null, kbs)) out.push({ endpointId, ...c });
    }
    return out;
  }

  /** Every KB held on any of these computers (the policy sweep's deployment choice). */
  async heldAnywhere(endpointIds: string[], at = new Date()): Promise<Set<string>> {
    const out = new Set<string>();
    for (const k of (await this.heldFor(endpointIds, at)).values()) for (const kb of k.keys()) out.add(kb);
    return out;
  }
}
