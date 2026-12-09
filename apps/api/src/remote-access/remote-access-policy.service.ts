import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { PLATFORM_PERM } from '../rbac/platform-permissions';
import { assertFresh } from '../security-controls/review';
import { msaGrantsEnabled } from '../msa/msa-grants-flag';
import {
  DEFAULT_FALLBACK, effectiveFallback, fallbackText, isFallbackScope, isFallbackValue, removeAsks, setAsks,
  type FallbackDecision, type FallbackRow, type FallbackScope, type FallbackValue,
} from './fallback';

const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const SELECT = { id: true, scope: true, customerId: true, siteId: true, passwordFallback: true, updatedAt: true } as const;

/**
 * The remote access policy (0.162, §153): the one writer of
 * RemoteAccessPolicy, and the one reader every release path asks.
 *
 *   forEndpoint   the decision for one computer (remote-access/fallback.ts).
 *                 No cache: a tightening holds on the next request.
 *   overview      the server's, one business's and its sites' policies.
 *   set / remove  one row, by scope. In order: who (global is a Platform
 *                 Admin's; a business or site is its Business Owner's or a
 *                 Platform Admin's, never a technician context), the target,
 *                 `assertFresh` naming remote.fallback ONLY when the change
 *                 could hand the password out more widely (setting `allowed`,
 *                 removing a row that is not `allowed`), then
 *                 REMOTE_ACCESS_POLICY_CHANGED with logOrFail, then one
 *                 conditional write. Tightening never asks.
 */
@Injectable()
export class RemoteAccessPolicyService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
  ) {}

  private async rowsFor(ep: { customerId: string | null; siteId: string | null }): Promise<FallbackRow[]> {
    return this.prisma.remoteAccessPolicy.findMany({
      where: {
        OR: [
          { scope: 'global' },
          ...(ep.customerId ? [{ scope: 'business', customerId: ep.customerId }] : []),
          ...(ep.siteId ? [{ scope: 'site', siteId: ep.siteId }] : []),
        ],
      },
      select: SELECT,
    });
  }

  /** May this computer's permanent password be handed out? Unknown computer: off. */
  async forEndpoint(endpointId: string): Promise<FallbackDecision> {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { id: true, customerId: true, siteId: true } });
    if (!ep) return { value: DEFAULT_FALLBACK, source: 'default', policyId: null, text: fallbackText(DEFAULT_FALLBACK, 'default') };
    return effectiveFallback(await this.rowsFor(ep), ep);
  }

  // ── Who ─────────────────────────────────────────────────────────────────

  /** Reading: Platform Admins and technician managers, any scope; a Business Owner, their own. */
  private readScope(actor: ActorContext, businessId?: string): string | null {
    if (actor.technician) throw new ForbiddenException('Switch back to your own account context to view the remote access policy');
    if (businessId !== undefined && businessId !== '' && !ID_RE.test(businessId)) throw new NotFoundException('Customer not found');
    if (actor.isPlatformAdmin || (actor.platformPermissions ?? []).includes(PLATFORM_PERM.TECHNICIANS_MANAGE)) return businessId || null;
    if (actor.businessId && this.acl.isBusinessOwner(actor)) {
      if (businessId && businessId !== actor.businessId) throw new NotFoundException('Customer not found');
      return actor.businessId;
    }
    throw new ForbiddenException('The remote access policy is visible to Platform Admins, technician managers and Business Owners');
  }

  /** Writing: global is a Platform Admin's; a business or site, its Business Owner's or a Platform Admin's. */
  private mayWrite(actor: ActorContext, scope: FallbackScope, customerId: string | null): boolean {
    if (actor.technician) return false;
    if (actor.isPlatformAdmin) return true;
    return scope !== 'global' && !!customerId && actor.businessId === customerId && this.acl.isBusinessOwner(actor);
  }

  // ── Read ────────────────────────────────────────────────────────────────

  async overview(actor: ActorContext, requestedBusinessId?: string) {
    const businessId = this.readScope(actor, requestedBusinessId);
    const global = await this.prisma.remoteAccessPolicy.findFirst({ where: { scope: 'global' }, select: SELECT });
    const out = {
      msaGrants: msaGrantsEnabled(),
      defaultValue: DEFAULT_FALLBACK,
      global: global ? view(global) : null,
      mayEditGlobal: this.mayWrite(actor, 'global', null),
      business: null as null | {
        id: string; name: string; policy: ReturnType<typeof view> | null; effective: FallbackDecision; mayEdit: boolean;
        sites: { id: string; name: string; policy: ReturnType<typeof view> | null; effective: FallbackDecision }[];
      },
    };
    if (!businessId) return out;
    const customer = await this.prisma.customer.findUnique({ where: { id: businessId }, select: { id: true, name: true } });
    if (!customer) throw new NotFoundException('Customer not found');
    const [rows, sites] = await Promise.all([
      this.prisma.remoteAccessPolicy.findMany({ where: { OR: [{ scope: 'global' }, { customerId: businessId }] }, select: SELECT }),
      this.prisma.site.findMany({ where: { customerId: businessId }, select: { id: true, name: true }, orderBy: { name: 'asc' }, take: 500 }),
    ]);
    const own = rows.find((r) => r.scope === 'business') ?? null;
    out.business = {
      id: customer.id, name: customer.name, policy: own ? view(own) : null,
      effective: effectiveFallback(rows, { id: '', customerId: businessId, siteId: null }),
      mayEdit: this.mayWrite(actor, 'business', businessId),
      sites: sites.map((s) => {
        const r = rows.find((x) => x.scope === 'site' && x.siteId === s.id) ?? null;
        return { id: s.id, name: s.name, policy: r ? view(r) : null, effective: effectiveFallback(rows, { id: '', customerId: businessId, siteId: s.id }) };
      }),
    };
    return out;
  }

  // ── Write ───────────────────────────────────────────────────────────────

  private async target(actor: ActorContext, body: Record<string, unknown>) {
    const scope = body.scope;
    if (!isFallbackScope(scope)) throw new BadRequestException({ code: 'BAD_SCOPE', message: 'The scope is global, business or site.' });
    const businessId = typeof body.businessId === 'string' && body.businessId ? body.businessId : null;
    const siteId = typeof body.siteId === 'string' && body.siteId ? body.siteId : null;
    if ((businessId && !ID_RE.test(businessId)) || (siteId && !ID_RE.test(siteId))) throw new NotFoundException('Not found');
    if (scope === 'global') {
      if (businessId || siteId) throw new BadRequestException({ code: 'BAD_SCOPE', message: 'A server-wide policy names no customer or site.' });
      if (!this.mayWrite(actor, 'global', null)) throw new ForbiddenException('Only a Platform Admin can set the server-wide remote access policy');
      return { scope, customerId: null as string | null, siteId: null as string | null, tenantId: null as string | null };
    }
    if (!businessId) throw new BadRequestException({ code: 'BAD_SCOPE', message: 'Name the customer.' });
    if (!this.mayWrite(actor, scope, businessId)) {
      if (!actor.isPlatformAdmin && actor.businessId !== businessId) throw new NotFoundException('Customer not found');
      throw new ForbiddenException("Only the customer's Business Owner or a Platform Admin can change its remote access policy");
    }
    const customer = await this.prisma.customer.findUnique({ where: { id: businessId }, select: { id: true, tenantId: true } });
    if (!customer) throw new NotFoundException('Customer not found');
    if (scope === 'business') {
      if (siteId) throw new BadRequestException({ code: 'BAD_SCOPE', message: 'A customer policy names no site.' });
      return { scope, customerId: customer.id, siteId: null, tenantId: customer.tenantId };
    }
    if (!siteId) throw new BadRequestException({ code: 'BAD_SCOPE', message: 'Name the site.' });
    const site = await this.prisma.site.findFirst({ where: { id: siteId, customerId: customer.id }, select: { id: true } });
    if (!site) throw new NotFoundException('Site not found');
    return { scope, customerId: customer.id, siteId: site.id, tenantId: customer.tenantId };
  }

  private existing(t: { scope: FallbackScope; customerId: string | null; siteId: string | null }) {
    return this.prisma.remoteAccessPolicy.findFirst({
      where: t.scope === 'global' ? { scope: 'global' } : t.scope === 'business' ? { scope: 'business', customerId: t.customerId } : { scope: 'site', siteId: t.siteId },
      select: SELECT,
    });
  }

  async set(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const body = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
    const t = await this.target(actor, body);
    const after = body.passwordFallback;
    if (!isFallbackValue(after)) throw new BadRequestException({ code: 'BAD_VALUE', message: 'The permanent password fallback is allowed or off.' });
    const before = await this.existing(t);
    if (before?.passwordFallback === after) return view(before);
    if (setAsks(after)) {
      assertFresh(freshMethod, { action: 'remote.fallback', message: 'Allowing the permanent RustDesk password lets it be handed out on every device this policy governs. Confirm it is you.' });
    }
    const id = before?.id ?? newId();
    await this.audit.logOrFail({
      action: 'REMOTE_ACCESS_POLICY_CHANGED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: t.tenantId ?? undefined, customerId: t.customerId ?? undefined,
      resource: 'remote_access_policy', resourceId: id,
      meta: { scope: t.scope, customerId: t.customerId, siteId: t.siteId, before: before?.passwordFallback ?? null, after },
    });
    if (before) {
      const r = await this.prisma.remoteAccessPolicy.updateMany({
        where: { id: before.id, passwordFallback: before.passwordFallback },
        data: { passwordFallback: after, updatedById: actor.userId },
      });
      if (r.count !== 1) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'The policy changed while you were saving it. Reload and try again.' });
    } else {
      try {
        await this.prisma.remoteAccessPolicy.create({
          data: { id, scope: t.scope, tenantId: t.tenantId, customerId: t.customerId, siteId: t.siteId, passwordFallback: after, updatedById: actor.userId },
        });
      } catch (e) {
        if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
          throw new ConflictException({ code: 'POLICY_CHANGED', message: 'The policy changed while you were saving it. Reload and try again.' });
        }
        throw e;
      }
    }
    const row = await this.prisma.remoteAccessPolicy.findUnique({ where: { id }, select: SELECT });
    return view(row!);
  }

  /** Remove one policy, so the next one up applies. */
  async remove(actor: ActorContext, id: string, freshMethod: string | null) {
    if (!ID_RE.test(id)) throw new NotFoundException('Policy not found');
    const row = await this.prisma.remoteAccessPolicy.findUnique({ where: { id }, select: { ...SELECT, tenantId: true } });
    if (!row || !isFallbackScope(row.scope)) throw new NotFoundException('Policy not found');
    if (!this.mayWrite(actor, row.scope, row.customerId)) {
      if (row.scope !== 'global' && !actor.isPlatformAdmin && actor.businessId !== row.customerId) throw new NotFoundException('Policy not found');
      throw new ForbiddenException('You cannot change this remote access policy');
    }
    if (removeAsks(row.passwordFallback)) {
      assertFresh(freshMethod, { action: 'remote.fallback', message: 'Removing a policy that does not allow the permanent password may let a wider one allow it. Confirm it is you.' });
    }
    await this.audit.logOrFail({
      action: 'REMOTE_ACCESS_POLICY_CHANGED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: row.tenantId ?? undefined, customerId: row.customerId ?? undefined,
      resource: 'remote_access_policy', resourceId: row.id,
      meta: { scope: row.scope, customerId: row.customerId, siteId: row.siteId, before: row.passwordFallback, after: null, removed: true },
    });
    const r = await this.prisma.remoteAccessPolicy.deleteMany({ where: { id: row.id, passwordFallback: row.passwordFallback } });
    if (r.count !== 1) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'The policy changed while you were removing it. Reload and try again.' });
    return { removed: true };
  }
}

function view(r: { id: string; scope: string; customerId: string | null; siteId: string | null; passwordFallback: string; updatedAt: Date }) {
  return { id: r.id, scope: r.scope, customerId: r.customerId, siteId: r.siteId, passwordFallback: r.passwordFallback as FallbackValue, updatedAt: r.updatedAt.toISOString() };
}

function newId(): string {
  return `rap${randomBytes(12).toString('hex')}`;
}
