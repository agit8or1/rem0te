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
import {
  DEFAULT_ROTATE_AFTER_USE_HOURS, ROTATE_AFTER_USE_MAX_HOURS, effectiveRotation, isRotateHours, rotationLoosens,
  type RotationDecision, type RotationRow,
} from './rotate-after-use';
import { ROTATION_OVERDUE_HOURS } from './rotation-evidence';
import { ROTATE_AFTER_USE_MAX_ATTEMPTS } from './rotation-queue';

const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const SELECT = { id: true, scope: true, customerId: true, siteId: true, passwordFallback: true, rotateAfterUseHours: true, updatedAt: true } as const;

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
 *
 * 0.194 (§182): a row carries a second setting, rotate-after-use
 * (rotate-after-use.ts), and either setting may be null, inherited from the
 * next level up. Letting a handed-out password live longer where the row
 * governs (off, or a longer hold) asks remote.fallback too; rotating sooner
 * never does. rotationFor is what the rotate-after-use sweep reads.
 */
@Injectable()
export class RemoteAccessPolicyService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
  ) {}

  private async rowsFor(ep: { customerId: string | null; siteId: string | null }): Promise<(FallbackRow & RotationRow)[]> {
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

  /**
   * Rotate-after-use for many computers at once (the sweep): one read of the
   * server-wide row and every row of the computers' customers. Read only.
   */
  async rotationFor(eps: readonly { id: string; customerId: string | null; siteId: string | null }[]): Promise<Map<string, RotationDecision>> {
    const customers = [...new Set(eps.map((e) => e.customerId).filter((c): c is string => !!c))];
    const rows = await this.prisma.remoteAccessPolicy.findMany({
      where: { OR: [{ scope: 'global' }, ...(customers.length ? [{ customerId: { in: customers } }] : [])] },
      select: SELECT,
    });
    return new Map(eps.map((e) => [e.id, effectiveRotation(rows, e)]));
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
      defaultRotateAfterUseHours: DEFAULT_ROTATE_AFTER_USE_HOURS,
      maxRotateAfterUseHours: ROTATE_AFTER_USE_MAX_HOURS,
      global: global ? view(global) : null,
      globalRotation: effectiveRotation(global ? [global] : [], { id: '', customerId: null, siteId: null }),
      mayEditGlobal: this.mayWrite(actor, 'global', null),
      business: null as null | {
        id: string; name: string; policy: ReturnType<typeof view> | null; effective: FallbackDecision; rotation: RotationDecision; mayEdit: boolean;
        sites: { id: string; name: string; policy: ReturnType<typeof view> | null; effective: FallbackDecision; rotation: RotationDecision }[];
      },
    };
    if (!businessId) return { ...out, rotationQueue: await this.rotationQueue(null, true) };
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
      rotation: effectiveRotation(rows, { id: '', customerId: businessId, siteId: null }),
      mayEdit: this.mayWrite(actor, 'business', businessId),
      sites: sites.map((s) => {
        const r = rows.find((x) => x.scope === 'site' && x.siteId === s.id) ?? null;
        const at = { id: '', customerId: businessId, siteId: s.id };
        return { id: s.id, name: s.name, policy: r ? view(r) : null, effective: effectiveFallback(rows, at), rotation: effectiveRotation(rows, at) };
      }),
    };
    return { ...out, rotationQueue: await this.rotationQueue(businessId, actor.isPlatformAdmin || (actor.platformPermissions ?? []).includes(PLATFORM_PERM.TECHNICIANS_MANAGE)) };
  }

  /**
   * What rotate after use is doing (0.205, §199): counts, never "staged" alone.
   * Read only, in the database. `pending` is every rotation staged and not
   * acknowledged; `overdue` those pending longer than ROTATION_OVERDUE_HOURS
   * (a staged rotation is done only when the device acknowledges it).
   * `retrying`, `failed` and `held` are the sweep's own jobs whose computer
   * is still not rotated since the release they were about. The last pass's
   * server-wide counts are only for a server-wide reader.
   */
  private async rotationQueue(customerId: string | null, serverWide: boolean) {
    const now = Date.now();
    const scope = { status: { not: 'ARCHIVED' as const }, ...(customerId ? { customerId } : {}) };
    const [pending, overdue, jobs, sweep] = await Promise.all([
      this.prisma.rustdeskNode.count({ where: { pendingPasswordAt: { not: null }, endpoint: scope } }),
      this.prisma.rustdeskNode.count({ where: { pendingPasswordAt: { not: null, lt: new Date(now - ROTATION_OVERDUE_HOURS * 3_600_000) }, endpoint: scope } }),
      this.prisma.$queryRaw<{ failed: number; retrying: number; held: number }[]>`
        SELECT count(*) FILTER (WHERE j."state" = 'failed')::int AS "failed",
               count(*) FILTER (WHERE j."state" = 'retrying')::int AS "retrying",
               count(*) FILTER (WHERE j."state" = 'held')::int AS "held"
          FROM "RotateAfterUseJob" j
          JOIN "RustdeskNode" n ON n."id" = j."nodeId"
          JOIN "Endpoint" e ON e."id" = j."endpointId"
         WHERE e."status" <> 'ARCHIVED' AND (${customerId}::text IS NULL OR e."customerId" = ${customerId}::text)
           AND j."disclosedAt" = n."passwordDisclosedAt" AND n."pendingPassword" IS NULL
           AND (n."rotationAckAt" IS NULL OR n."rotationAckAt" < n."passwordDisclosedAt")`,
      this.prisma.rotateAfterUseSweep.findUnique({ where: { id: 'rotate_after_use' } }),
    ]);
    const j = jobs[0] ?? { failed: 0, retrying: 0, held: 0 };
    return {
      enabled: process.env.ROTATE_AFTER_USE_SWEEP !== 'off',
      pending, overdue, failed: Number(j.failed), retrying: Number(j.retrying), held: Number(j.held),
      overdueHours: ROTATION_OVERDUE_HOURS, maxAttempts: ROTATE_AFTER_USE_MAX_ATTEMPTS,
      lastRunAt: sweep?.lastRunAt?.toISOString() ?? null,
      lastPass: serverWide && sweep ? {
        passes: sweep.passes, wraps: sweep.wraps, lastWrapAt: sweep.lastWrapAt?.toISOString() ?? null,
        visited: sweep.lastScanned, staged: sweep.lastStaged, held: sweep.lastHeld, failed: sweep.lastFailed, notDue: sweep.lastNotDue,
      } : null,
    };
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

  /** Every row that could govern this target: the server's, its customer's and (for a site) its own. */
  private async rowsForTarget(t: { customerId: string | null; siteId: string | null }) {
    return this.prisma.remoteAccessPolicy.findMany({
      where: { OR: [{ scope: 'global' }, ...(t.customerId ? [{ scope: 'business', customerId: t.customerId }] : []), ...(t.siteId ? [{ scope: 'site', siteId: t.siteId }] : [])] },
      select: SELECT,
    });
  }

  /**
   * Rotate-after-use where this target governs, before and after replacing (or
   * removing) its own row: does the change let a handed-out password live
   * longer? Judged at the target itself; a site with its own setting below a
   * customer is not changed by the customer's row.
   */
  private async rotationLoosensAt(t: { scope: FallbackScope; customerId: string | null; siteId: string | null }, ownId: string | null, after: number | null): Promise<boolean> {
    const rows = await this.rowsForTarget(t);
    const at = { id: '', customerId: t.customerId, siteId: t.siteId };
    const before = effectiveRotation(rows, at).hours;
    const others = rows.filter((r) => r.id !== ownId);
    const next = after === null ? others : [...others, { id: ownId ?? 'new', scope: t.scope, customerId: t.customerId, siteId: t.siteId, passwordFallback: null, rotateAfterUseHours: after }];
    return rotationLoosens(before, effectiveRotation(next, at).hours);
  }

  /**
   * Set one row's settings. The body names either or both:
   * passwordFallback ('allowed' | 'off' | null to inherit) and
   * rotateAfterUseHours (0 off, 1-72, or null to inherit). A setting the body
   * leaves out keeps its value.
   */
  async set(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const body = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
    const t = await this.target(actor, body);
    const hasFallback = Object.prototype.hasOwnProperty.call(body, 'passwordFallback');
    const hasRotation = Object.prototype.hasOwnProperty.call(body, 'rotateAfterUseHours');
    if (!hasFallback && !hasRotation) throw new BadRequestException({ code: 'BAD_VALUE', message: 'Name the permanent password fallback, rotate-after-use, or both.' });
    if (hasFallback && body.passwordFallback !== null && !isFallbackValue(body.passwordFallback)) {
      throw new BadRequestException({ code: 'BAD_VALUE', message: 'The permanent password fallback is allowed, off, or null to use the next policy up.' });
    }
    if (hasRotation && body.rotateAfterUseHours !== null && !isRotateHours(body.rotateAfterUseHours)) {
      throw new BadRequestException({ code: 'BAD_ROTATION', message: `Rotate after use is 0 (off), a whole number of hours from 1 to ${ROTATE_AFTER_USE_MAX_HOURS}, or null to use the next policy up.` });
    }
    const before = await this.existing(t);
    const fallbackBefore = (before?.passwordFallback ?? null) as FallbackValue | null;
    const rotationBefore = before?.rotateAfterUseHours ?? null;
    const after = (hasFallback ? body.passwordFallback : fallbackBefore) as FallbackValue | null;
    const rotationAfter = (hasRotation ? body.rotateAfterUseHours : rotationBefore) as number | null;
    if (before && after === fallbackBefore && rotationAfter === rotationBefore) return view(before);
    if (after === null && rotationAfter === null) {
      throw new BadRequestException({ code: 'NOTHING_SET', message: 'A policy sets the fallback, rotate-after-use or both. Remove it instead, so the next one up applies.' });
    }
    // Asks only when the change could hand the password out more widely, or
    // let one that was handed out live longer. Tightening never asks.
    const fallbackWidens = after !== fallbackBefore && (after === null ? removeAsks(fallbackBefore) : setAsks(after));
    const rotationWidens = rotationAfter !== rotationBefore && await this.rotationLoosensAt(t, before?.id ?? null, rotationAfter);
    if (fallbackWidens || rotationWidens) {
      assertFresh(freshMethod, {
        action: 'remote.fallback',
        message: fallbackWidens
          ? 'Allowing the permanent RustDesk password lets it be handed out on every device this policy governs. Confirm it is you.'
          : 'Turning rotate-after-use off, or a longer hold, lets a handed-out permanent password keep working longer on every device this policy governs. Confirm it is you.',
      });
    }
    const id = before?.id ?? newId();
    await this.audit.logOrFail({
      action: 'REMOTE_ACCESS_POLICY_CHANGED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: t.tenantId ?? undefined, customerId: t.customerId ?? undefined,
      resource: 'remote_access_policy', resourceId: id,
      meta: { scope: t.scope, customerId: t.customerId, siteId: t.siteId, before: fallbackBefore, after, rotateBefore: rotationBefore, rotateAfter: rotationAfter },
    });
    if (before) {
      const r = await this.prisma.remoteAccessPolicy.updateMany({
        where: { id: before.id, passwordFallback: fallbackBefore, rotateAfterUseHours: rotationBefore },
        data: { passwordFallback: after, rotateAfterUseHours: rotationAfter, updatedById: actor.userId },
      });
      if (r.count !== 1) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'The policy changed while you were saving it. Reload and try again.' });
    } else {
      try {
        await this.prisma.remoteAccessPolicy.create({
          data: { id, scope: t.scope, tenantId: t.tenantId, customerId: t.customerId, siteId: t.siteId, passwordFallback: after, rotateAfterUseHours: rotationAfter, updatedById: actor.userId },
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
    const fallbackWidens = removeAsks(row.passwordFallback);
    const rotationWidens = row.rotateAfterUseHours !== null
      && await this.rotationLoosensAt({ scope: row.scope, customerId: row.customerId, siteId: row.siteId }, row.id, null);
    if (fallbackWidens || rotationWidens) {
      assertFresh(freshMethod, {
        action: 'remote.fallback',
        message: fallbackWidens
          ? 'Removing a policy that does not allow the permanent password may let a wider one allow it. Confirm it is you.'
          : 'Removing this policy lets a handed-out permanent password keep working longer, under the next policy up. Confirm it is you.',
      });
    }
    await this.audit.logOrFail({
      action: 'REMOTE_ACCESS_POLICY_CHANGED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: row.tenantId ?? undefined, customerId: row.customerId ?? undefined,
      resource: 'remote_access_policy', resourceId: row.id,
      meta: { scope: row.scope, customerId: row.customerId, siteId: row.siteId, before: row.passwordFallback, after: null, rotateBefore: row.rotateAfterUseHours, rotateAfter: null, removed: true },
    });
    const r = await this.prisma.remoteAccessPolicy.deleteMany({ where: { id: row.id, passwordFallback: row.passwordFallback, rotateAfterUseHours: row.rotateAfterUseHours } });
    if (r.count !== 1) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'The policy changed while you were removing it. Reload and try again.' });
    return { removed: true };
  }
}

function view(r: { id: string; scope: string; customerId: string | null; siteId: string | null; passwordFallback: string | null; rotateAfterUseHours: number | null; updatedAt: Date }) {
  return {
    id: r.id, scope: r.scope, customerId: r.customerId, siteId: r.siteId,
    passwordFallback: r.passwordFallback as FallbackValue | null, rotateAfterUseHours: r.rotateAfterUseHours,
    updatedAt: r.updatedAt.toISOString(),
  };
}

function newId(): string {
  return `rap${randomBytes(12).toString('hex')}`;
}
