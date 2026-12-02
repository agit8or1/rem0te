import { ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import type { PatchBlackout } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { assertFresh } from '../security-controls/review';
import { CAP } from '../rbac/capabilities';
import { MAX_OPEN_PER_SCOPE, activeBlackout, parseBlackout } from './blackout';

const Id = { safeParse: (v: unknown) => ({ success: typeof v === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(v) }) };

/**
 * Patch blackout windows (0.117, §111). The only writer of PatchBlackout.
 *
 * Setting one never asks to confirm it is you: it only holds work back.
 * Ending one early (or cancelling one that has not started) does, naming
 * `patching.blackout`, because work it held then goes ahead. Both are
 * audited. Every customer's blackout (customerId null) is a Platform
 * Admin's to set and end; a customer's is its Business Owner's, a
 * whole-customer technician's with computers:edit and actions:request, or
 * the MSP's — the people who may set its restart window.
 */
@Injectable()
export class BlackoutService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
  ) {}

  /** The blackout holding a customer now, or null. Read by ActionsService (requests, delivery) and the sweeps. */
  async activeFor(customerId: string | null, at = new Date()): Promise<PatchBlackout | null> {
    const rows = await this.prisma.patchBlackout.findMany({
      where: { endedAt: null, startsAt: { lte: at }, endsAt: { gt: at }, OR: [{ customerId: null }, ...(customerId ? [{ customerId }] : [])] },
      orderBy: { endsAt: 'desc' }, take: 5,
    });
    return activeBlackout(rows, customerId, at);
  }

  private isMsp(a: ActorContext) {
    return a.isPlatformAdmin || (!a.technician && (a.platformPermissions ?? []).includes('technicians:manage' as never));
  }

  /** Why this person may not set or end a blackout for this scope, or null. */
  editRefusal(a: ActorContext, customerId: string | null): string | null {
    if (customerId === null) return a.isPlatformAdmin ? null : 'A blackout for every customer is set by a Platform Admin.';
    if (this.isMsp(a)) return null;
    if (a.technician) {
      if (a.technician.businessId !== customerId) return 'You are not assigned to this customer.';
      const whole = a.technician.sources.some((s) => s.endpointIds === null && (s.capabilities as string[]).includes(CAP.COMPUTERS_EDIT) && (s.capabilities as string[]).includes(CAP.ACTIONS_REQUEST));
      return whole ? null : 'A blackout needs an assignment that grants computers:edit and actions:request over the whole customer.';
    }
    if (a.businessId !== customerId) return 'You do not have access to that customer.';
    return this.acl.isBusinessOwner(a) ? null : 'A blackout is set by a Business Owner of this customer, a technician with computers:edit and actions:request over the whole customer, or the MSP.';
  }

  private async customer(actor: ActorContext, businessId: string) {
    if (!Id.safeParse(businessId).success) throw new NotFoundException('Customer not found');
    await this.acl.assertBusinessInScope(actor, businessId);
    const b = await this.prisma.customer.findUnique({ where: { id: businessId }, select: { id: true, tenantId: true, name: true, isActive: true, isArchived: true } });
    if (!b || !b.isActive || b.isArchived) throw new NotFoundException('Customer not found');
    return b;
  }

  private view(b: PatchBlackout, now: Date) {
    const state = b.endedAt ? 'ended' : now < b.startsAt ? 'scheduled' : now < b.endsAt ? 'in_force' : 'over';
    return { id: b.id, scope: b.customerId ? 'customer' : 'all', customerId: b.customerId, name: b.name, startsAt: b.startsAt, endsAt: b.endsAt, createdAt: b.createdAt, endedAt: b.endedAt, state };
  }

  /**
   * A customer's blackouts and every customer's, newest first, with what is
   * in force now. Without a customer, a Platform Admin sees every customer's
   * blackouts only. Needs the customer in scope.
   */
  async list(actor: ActorContext, businessId: string | null, now = new Date()) {
    if (businessId) await this.customer(actor, businessId);
    else if (!actor.isPlatformAdmin) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Name a customer.' });
    const since = new Date(now.getTime() - 90 * 86_400_000);
    const rows = await this.prisma.patchBlackout.findMany({
      where: { endsAt: { gt: since }, OR: [{ customerId: null }, ...(businessId ? [{ customerId: businessId }] : [])] },
      orderBy: { startsAt: 'desc' }, take: 120,
    });
    const active = activeBlackout(rows, businessId, now);
    return {
      blackouts: rows.map((r) => this.view(r, now)),
      active: active ? this.view(active, now) : null,
      canEdit: businessId ? this.editRefusal(actor, businessId) === null : false,
      canEditAll: actor.isPlatformAdmin,
      refusal: businessId ? this.editRefusal(actor, businessId) : null,
    };
  }

  async create(actor: ActorContext, raw: unknown, now = new Date()) {
    const businessId = raw && typeof raw === 'object' && 'businessId' in raw ? (raw as { businessId?: unknown }).businessId : null;
    if (businessId !== null && typeof businessId !== 'string') throw new ConflictException({ code: 'BAD_BLACKOUT', message: 'businessId is a customer id, or null for every customer.' });
    const b = businessId ? await this.customer(actor, businessId) : null;
    const why = this.editRefusal(actor, b?.id ?? null);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    const p = parseBlackout(raw, now);
    if (!p.ok) throw new ConflictException({ code: p.code, message: p.message });
    const open = await this.prisma.patchBlackout.count({ where: { customerId: b?.id ?? null, endedAt: null, endsAt: { gt: now } } });
    if (open >= MAX_OPEN_PER_SCOPE) throw new ConflictException({ code: 'TOO_MANY_BLACKOUTS', message: `At most ${MAX_OPEN_PER_SCOPE} blackouts that have not ended, per customer.` });
    const row = await this.prisma.patchBlackout.create({
      data: { tenantId: b?.tenantId ?? actor.tenantId ?? null, customerId: b?.id ?? null, name: p.value.name, startsAt: p.value.startsAt, endsAt: p.value.endsAt, createdById: actor.userId },
    });
    await this.audit.log({ tenantId: row.tenantId ?? undefined, customerId: row.customerId ?? undefined, actorId: actor.userId, action: 'PATCH_BLACKOUT_SET', resource: 'patch_blackout', resourceId: row.id,
      meta: { scope: row.customerId ? 'customer' : 'all', startsAt: row.startsAt.toISOString(), endsAt: row.endsAt.toISOString() } });
    return this.view(row, now);
  }

  /** End a blackout early, or cancel one that has not started. Work it held then goes ahead, so it may ask to confirm. */
  async end(actor: ActorContext, id: string, freshMethod: string | null, now = new Date()) {
    if (!Id.safeParse(id).success) throw new NotFoundException('Blackout not found');
    const row = await this.prisma.patchBlackout.findUnique({ where: { id } });
    if (!row) throw new NotFoundException('Blackout not found');
    if (row.customerId) await this.customer(actor, row.customerId);
    else if (!actor.isPlatformAdmin) throw new NotFoundException('Blackout not found');
    const why = this.editRefusal(actor, row.customerId);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    if (row.endedAt || row.endsAt <= now) throw new ConflictException({ code: 'BLACKOUT_OVER', message: 'This blackout is already over.' });
    assertFresh(freshMethod, { action: 'patching.blackout', message: 'Ending a blackout lets the updates, restarts and deployments it held go ahead. Confirm it is you.' });
    const u = await this.prisma.patchBlackout.updateMany({ where: { id, endedAt: null }, data: { endedAt: now, endedById: actor.userId } });
    if (!u.count) throw new ConflictException({ code: 'BLACKOUT_OVER', message: 'This blackout was ended by someone else.' });
    await this.audit.log({ tenantId: row.tenantId ?? undefined, customerId: row.customerId ?? undefined, actorId: actor.userId, action: 'PATCH_BLACKOUT_ENDED', resource: 'patch_blackout', resourceId: row.id,
      meta: { scope: row.customerId ? 'customer' : 'all', started: row.startsAt <= now, endsAt: row.endsAt.toISOString() } });
    return this.view({ ...row, endedAt: now, endedById: actor.userId }, now);
  }
}
