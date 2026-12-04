import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException } from '@nestjs/common';
import { Prisma, type SecurityException } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { GroupMembershipService } from '../group-policy/membership.service';
import { controlById, effectiveStatus } from './controls';
import {
  DEFAULT_EXPIRY_DAYS, SCOPE_KINDS, cleanReason, endingFor, exceptionState, expiryFor, notExceptableWhy, pickException,
  type EndReason, type ExceptionFacts, type FindingFacts, type ScopeKind,
} from './exceptions';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
/** Open exceptions read for one decision. Far above any real customer's. */
const OPEN_READ_MAX = 5000;
/** Exceptions ended per sweep pass, for each cause. */
const RECONCILE_BATCH = 200;
export const LIST_PAGE_SIZE = 50;
export const LIST_STATES = ['active', 'ended', 'all'] as const;
export type ListState = (typeof LIST_STATES)[number];

/** What a reader is told about the exception that holds on a finding: never the reason or who granted it. */
export interface HeldException { id: string; scopeKind: ScopeKind; expiresAt: string }

/** A stored finding as the decision needs it. */
export interface FindingRow { id: string; endpointId: string; customerId: string; controlId: string; status: string; fingerprint: string }

const facts = (e: SecurityException): ExceptionFacts => ({
  id: e.id, customerId: e.customerId, controlId: e.controlId, scopeKind: e.scopeKind, endpointId: e.endpointId, groupId: e.groupId,
  fingerprint: e.fingerprint, expiresAt: e.expiresAt.getTime(), createdAt: e.createdAt.getTime(), endedAt: e.endedAt ? e.endedAt.getTime() : null,
});

/**
 * Security finding exceptions (0.124, sec.exceptions, §117;
 * docs/security-exceptions.md). The only writer of SecurityException.
 *
 *   create   security:configure, then scope (the finding's computer through
 *            endpointVisibilityWhere AND a grant carrying security:configure;
 *            a group or the whole customer needs whole-customer reach), then
 *            the NEVER_EXCEPTABLE refusal, then validation, then
 *            assertFresh naming `security.exception`, then the audit row
 *            (logOrFail, SECURITY_EXCEPTION_GRANTED: ids, control, scope,
 *            expiry and hasReason — never the reason), then the row.
 *   revoke   security:configure and the same reach; never a fresh
 *            confirmation; one conditional write and its audit row in one
 *            transaction (SECURITY_EXCEPTION_ENDED).
 *   list     security:view, the business, and the visibility rule.
 *   reconcile  from the score sweep (SecurityScoresService.sweep): ends expired exceptions
 *            and one-computer exceptions whose evidence changed, each by a
 *            conditional write audited in the same transaction. Also run for
 *            one computer when its findings are assessed.
 *
 * Whether an exception holds is decided by exceptions.ts (pure), on every
 * read: an expired or out-of-date exception never holds, whether or not
 * the sweep has ended it yet.
 */
@Injectable()
export class SecurityExceptionsService {
  private readonly logger = new Logger('SecurityExceptions');
  /** The evidence check walks the open one-computer exceptions in id order, a batch a pass. */
  private cursor = '';

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly groups: GroupMembershipService,
  ) {}

  // ── Who may do what ───────────────────────────────────────────────────────

  private has(actor: ActorContext, cap: string): boolean {
    return actor.isPlatformAdmin || (actor.capabilities as string[]).includes(cap);
  }

  /** Whether the person reaches every computer of `customerId` with `cap`: a Platform Admin, its Business Owner, or a technician whose grant carrying it covers the whole customer. */
  private wholeCustomer(actor: ActorContext, customerId: string, cap: string): boolean {
    if (actor.isPlatformAdmin) return true;
    if (!this.has(actor, cap)) return false;
    if (actor.technician) {
      return actor.technician.businessId === customerId
        && actor.technician.sources.some((s) => s.endpointIds === null && (s.capabilities as string[]).includes(cap));
    }
    return actor.businessId === customerId && this.acl.isBusinessOwner(actor);
  }

  /** Whether this person may grant (and end) a group or customer-wide exception in `customerId`. */
  mayWiden(actor: ActorContext, customerId: string | null): boolean {
    return !!customerId && this.wholeCustomer(actor, customerId, CAP.SECURITY_CONFIGURE);
  }

  /** The computers among `ids` this person may grant or end a one-computer exception on. */
  async configurable(actor: ActorContext, ids: string[]): Promise<Set<string>> {
    if (!ids.length || !this.has(actor, CAP.SECURITY_CONFIGURE)) return new Set();
    const rows = await this.prisma.endpoint.findMany({
      where: { AND: [this.acl.endpointVisibilityWhere(actor), this.acl.endpointRestrictionWhere(actor, CAP.SECURITY_CONFIGURE), { id: { in: [...new Set(ids)] } }] },
      select: { id: true },
    });
    return new Set(rows.map((r) => r.id));
  }

  // ── Which exceptions hold ─────────────────────────────────────────────────

  /**
   * For each failing finding, the exception that holds on it now (by
   * exceptions.ts), or none. Callers pass only findings whose effective
   * status is fail: a stale finding is unknown, and nothing is excepted on it.
   */
  async holdingFor(rows: readonly FindingRow[], now = Date.now()): Promise<Map<string, HeldException>> {
    const out = new Map<string, HeldException>();
    const fails = rows.filter((r) => r.status === 'fail');
    if (!fails.length) return out;
    const uniq = (xs: string[]) => [...new Set(xs)];
    const open = await this.prisma.securityException.findMany({
      where: {
        endedAt: null, expiresAt: { gt: new Date(now) },
        customerId: { in: uniq(fails.map((r) => r.customerId)) },
        controlId: { in: uniq(fails.map((r) => r.controlId)) },
        fingerprint: { in: uniq(fails.map((r) => r.fingerprint)) },
      },
      take: OPEN_READ_MAX,
    });
    if (!open.length) return out;
    const groupIds = uniq(open.filter((e) => e.scopeKind === 'group' && e.groupId).map((e) => e.groupId!));
    const membership = groupIds.length ? await this.groups.snapshot(groupIds, uniq(fails.map((r) => r.endpointId))) : null;
    const list = open.map(facts);
    for (const r of fails) {
      const f: FindingFacts = {
        endpointId: r.endpointId, customerId: r.customerId, controlId: r.controlId, status: r.status, fingerprint: r.fingerprint,
        groupIds: membership ? [...membership.groupsOf(r.endpointId)] : [],
      };
      const e = pickException(list, f, now);
      if (e) out.set(r.id, { id: e.id, scopeKind: e.scopeKind as ScopeKind, expiresAt: new Date(e.expiresAt).toISOString() });
    }
    return out;
  }

  /**
   * The open, unexpired exceptions whose control and fingerprint a finding
   * in `customerIds` could match: the candidates the Center narrows its
   * findings query with before deciding each one with holdingFor.
   */
  async openPairs(customerIds: string[] | null, now = Date.now()): Promise<{ customerId: string; controlId: string; fingerprint: string }[]> {
    const rows = await this.prisma.securityException.findMany({
      where: { endedAt: null, expiresAt: { gt: new Date(now) }, ...(customerIds ? { customerId: { in: customerIds } } : {}) },
      select: { customerId: true, controlId: true, fingerprint: true },
      take: OPEN_READ_MAX,
    });
    const seen = new Set<string>();
    return rows.filter((r) => { const k = `${r.customerId}|${r.controlId}|${r.fingerprint}`; if (seen.has(k)) return false; seen.add(k); return true; });
  }

  // ── Create ────────────────────────────────────────────────────────────────

  async create(actor: ActorContext, raw: unknown, freshMethod: string | null, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const body = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
    const findingId = typeof body.findingId === 'string' && ID_RE.test(body.findingId) ? body.findingId : null;
    if (!findingId) throw new NotFoundException('Finding not found');
    const scope = (SCOPE_KINDS as readonly unknown[]).includes(body.scope ?? 'endpoint') ? ((body.scope ?? 'endpoint') as ScopeKind) : null;
    if (!scope) throw new BadRequestException({ code: 'BAD_SCOPE', message: `scope must be one of: ${SCOPE_KINDS.join(', ')}.` });

    // Scope: the finding's computer, as this person sees it with security:configure. Anything else is the same 404.
    const finding = await this.prisma.endpointSecurityFinding.findFirst({
      where: { id: findingId, endpoint: { AND: [this.acl.endpointVisibilityWhere(actor), this.acl.endpointRestrictionWhere(actor, CAP.SECURITY_CONFIGURE)] } },
      select: { id: true, endpointId: true, tenantId: true, customerId: true, controlId: true, status: true, fingerprint: true, checkedAt: true },
    });
    if (!finding) throw new NotFoundException('Finding not found');
    await this.acl.assertEndpointInScope(actor, finding.endpointId, CAP.SECURITY_CONFIGURE);
    let groupId: string | null = null;
    if (scope !== 'endpoint') {
      if (!this.wholeCustomer(actor, finding.customerId, CAP.SECURITY_CONFIGURE)) {
        throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: 'An exception for a device group or a whole customer needs access to every device of the customer. Except this device only.' });
      }
      if (scope === 'group') {
        const g = await this.groups.groupForPolicy(finding.customerId, body.groupId);
        const m = await this.groups.snapshot([g.id], [finding.endpointId]);
        if (!m.groupsOf(finding.endpointId).has(g.id)) {
          throw new BadRequestException({ code: 'NOT_IN_GROUP', message: `This device is not in "${g.name}". Grant a group exception from a finding on one of its devices.` });
        }
        groupId = g.id;
      }
    }

    // Never excepted: the critical controls.
    const never = notExceptableWhy(finding.controlId);
    if (never) throw new ForbiddenException({ code: 'CONTROL_NOT_EXCEPTABLE', message: `This control cannot be excepted. ${never}` });

    // Validation.
    const control = controlById(finding.controlId);
    if (!control) throw new ConflictException({ code: 'CONTROL_UNKNOWN', message: 'This control is no longer in the catalog.' });
    if (effectiveStatus(control, finding.status, finding.checkedAt, now) !== 'fail') {
      throw new ConflictException({ code: 'FINDING_NOT_FAILING', message: 'Only a current failing finding can be excepted. An unknown or stale one needs evidence first; run the security checks again.' });
    }
    const reason = cleanReason(body.reason);
    if (!reason) throw new BadRequestException({ code: 'BAD_REASON', message: 'Say why this risk is acceptable: 3–500 characters, no control characters.' });
    const expires = expiryFor(body.expiresInDays ?? DEFAULT_EXPIRY_DAYS, now);
    if (expires === null) throw new BadRequestException({ code: 'BAD_EXPIRY', message: 'An exception expires after 1 to 365 whole days.' });
    const target = { customerId: finding.customerId, controlId: finding.controlId, scopeKind: scope, endpointId: scope === 'endpoint' ? finding.endpointId : null, groupId };
    const existing = await this.prisma.securityException.findFirst({ where: { ...target, endedAt: null } });
    if (existing && existing.expiresAt.getTime() > now) {
      throw new ConflictException({ code: 'EXCEPTION_EXISTS', message: `An exception for this control already holds here until ${existing.expiresAt.toISOString().slice(0, 10)}. End it first to grant another.` });
    }

    assertFresh(freshMethod, { action: 'security.exception', message: 'An exception stops a failing security control counting against the posture score until it expires. Confirm it is you.' });

    // An open one past its expiry is ended (expired) before its successor is granted.
    if (existing) await this.end(existing, 'expired', null, now);
    const id = randomBytes(16).toString('hex');
    const expiresAt = new Date(expires);
    await this.audit.logOrFail({
      action: 'SECURITY_EXCEPTION_GRANTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: finding.tenantId, customerId: finding.customerId,
      resource: 'security_exception', resourceId: id,
      meta: {
        exceptionId: id, controlId: finding.controlId, scope, endpointId: target.endpointId, groupId, findingId: finding.id,
        findingEndpointId: finding.endpointId, expiresAt: expiresAt.toISOString(), hasReason: true,
        viaTechnicianAssignment: !!actor.technician,
      },
    });
    try {
      const row = await this.prisma.securityException.create({
        data: { id, tenantId: finding.tenantId, ...target, fingerprint: finding.fingerprint, reason, expiresAt, createdById: actor.userId, createdAt: new Date(now) },
      });
      return this.view(row, now, { canRevoke: true });
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
        throw new ConflictException({ code: 'EXCEPTION_EXISTS', message: 'Another exception for this control and scope was granted at the same moment.' });
      }
      throw e;
    }
  }

  // ── End ───────────────────────────────────────────────────────────────────

  /**
   * Move one open exception to ended, once, with its audit row in the same
   * transaction. False when it had already ended (someone else, or the sweep).
   */
  private async end(e: SecurityException, cause: EndReason, by: ActorContext | null, now: number): Promise<boolean> {
    const at = new Date(now);
    return this.prisma.$transaction(async (tx) => {
      const u = await tx.securityException.updateMany({ where: { id: e.id, endedAt: null }, data: { endedAt: at, endedById: by ? by.userId : null, endReason: cause } });
      if (!u.count) return false;
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'SECURITY_EXCEPTION_ENDED', actorId: by?.userId, actorIp: by?.ip, tenantId: e.tenantId, customerId: e.customerId,
          resource: 'security_exception', resourceId: e.id,
          meta: { exceptionId: e.id, controlId: e.controlId, scope: e.scopeKind, endpointId: e.endpointId, groupId: e.groupId, cause, expiresAt: e.expiresAt.toISOString() },
        }),
      });
      return true;
    });
  }

  /** End an exception early. security:configure and the reach to grant it; never a fresh confirmation. */
  async revoke(actor: ActorContext, id: string, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    if (!ID_RE.test(id)) throw new NotFoundException('Exception not found');
    const e = await this.prisma.securityException.findUnique({ where: { id } });
    if (!e || !(await this.mayEnd(actor, e))) throw new NotFoundException('Exception not found');
    if (e.endedAt) throw new ConflictException({ code: 'EXCEPTION_ENDED', message: 'This exception has already ended.' });
    if (!(await this.end(e, 'revoked', actor, now))) throw new ConflictException({ code: 'EXCEPTION_ENDED', message: 'This exception was ended by someone else.' });
    const row = await this.prisma.securityException.findUnique({ where: { id } });
    return this.view(row!, now, { canRevoke: false });
  }

  private async mayEnd(actor: ActorContext, e: SecurityException): Promise<boolean> {
    if (!actor.isPlatformAdmin && e.customerId !== (actor.technician?.businessId ?? actor.businessId)) return false;
    if (e.scopeKind === 'endpoint') return !!e.endpointId && (await this.configurable(actor, [e.endpointId])).has(e.endpointId);
    return this.wholeCustomer(actor, e.customerId, CAP.SECURITY_CONFIGURE);
  }

  // ── The sweep ─────────────────────────────────────────────────────────────

  /**
   * One bounded pass, from SecurityScoresService's sweep: end exceptions
   * whose expiry has passed (`expired`), then check a batch of open
   * one-computer exceptions against their computer's finding
   * (`evidence_changed`). Never throws into the caller.
   */
  async reconcile(now = Date.now()): Promise<{ expired: number; changed: number }> {
    let expired = 0, changed = 0;
    try {
      const due = await this.prisma.securityException.findMany({ where: { endedAt: null, expiresAt: { lte: new Date(now) } }, orderBy: { expiresAt: 'asc' }, take: RECONCILE_BATCH });
      for (const e of due) if (await this.end(e, 'expired', null, now)) expired++;
      const batch = await this.prisma.securityException.findMany({
        where: { endedAt: null, scopeKind: 'endpoint', id: { gt: this.cursor } }, orderBy: { id: 'asc' }, take: RECONCILE_BATCH,
      });
      this.cursor = batch.length === RECONCILE_BATCH ? batch[batch.length - 1].id : '';
      changed = await this.checkEvidence(batch, now);
      if (expired || changed) this.logger.log(`exceptions ended: ${expired} expired, ${changed} evidence changed`);
    } catch (e) {
      this.logger.warn(`exception reconcile failed: ${String(e)}`);
    }
    return { expired, changed };
  }

  /** After a computer's findings were assessed: end its one-computer exceptions whose evidence moved. Never throws. */
  async reconcileEndpoint(endpointId: string, now = Date.now()): Promise<number> {
    try {
      const open = await this.prisma.securityException.findMany({ where: { endedAt: null, scopeKind: 'endpoint', endpointId }, take: RECONCILE_BATCH });
      return await this.checkEvidence(open, now);
    } catch (e) {
      this.logger.warn(`exception check for one computer failed: ${String(e)}`);
      return 0;
    }
  }

  private async checkEvidence(open: SecurityException[], now: number): Promise<number> {
    if (!open.length) return 0;
    const findings = await this.prisma.endpointSecurityFinding.findMany({
      where: { OR: open.map((e) => ({ endpointId: e.endpointId!, controlId: e.controlId })) },
      select: { endpointId: true, customerId: true, controlId: true, fingerprint: true },
    });
    const by = new Map(findings.map((f) => [`${f.endpointId}|${f.controlId}`, f]));
    let n = 0;
    for (const e of open) {
      const cause = endingFor(facts(e), by.get(`${e.endpointId}|${e.controlId}`) ?? null, now);
      if (cause && (await this.end(e, cause, null, now))) n++;
    }
    return n;
  }

  // ── List ──────────────────────────────────────────────────────────────────

  private view(e: SecurityException, now: number, extra: { canRevoke: boolean }) {
    return {
      id: e.id, controlId: e.controlId, title: controlById(e.controlId)?.title ?? e.controlId,
      scopeKind: e.scopeKind as ScopeKind, endpointId: e.endpointId, groupId: e.groupId, customerId: e.customerId,
      reason: e.reason, expiresAt: e.expiresAt.toISOString(), createdAt: e.createdAt.toISOString(), createdById: e.createdById,
      endedAt: e.endedAt ? e.endedAt.toISOString() : null, endReason: e.endReason as EndReason | null,
      state: exceptionState({ endedAt: e.endedAt ? e.endedAt.getTime() : null, expiresAt: e.expiresAt.getTime() }, now),
      canRevoke: extra.canRevoke,
    };
  }

  /**
   * The exceptions of the business this person may read: security:view,
   * then the business (another business's id is a 404), then what is
   * visible — a one-computer exception when its computer is visible with a
   * grant carrying security:view, a group or customer exception only to
   * someone who reads the whole customer.
   */
  async list(actor: ActorContext, q: Record<string, unknown>, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_VIEW);
    const asked = typeof q.customerId === 'string' && q.customerId ? q.customerId : null;
    if (asked !== null && !ID_RE.test(asked)) throw new BadRequestException({ code: 'BAD_ID', message: 'customerId is not an id.' });
    if (!actor.isPlatformAdmin && asked && asked !== (actor.technician?.businessId ?? actor.businessId)) throw new NotFoundException('Customer not found');
    const business = actor.isPlatformAdmin ? asked : this.acl.requireScope(actor, null);
    if (business && !(await this.prisma.customer.findUnique({ where: { id: business }, select: { id: true } }))) throw new NotFoundException('Customer not found');
    const state = (typeof q.state === 'string' && q.state ? q.state : 'active') as ListState;
    if (!(LIST_STATES as readonly string[]).includes(state)) throw new BadRequestException({ code: 'BAD_FILTER', message: `state must be one of: ${LIST_STATES.join(', ')}.` });
    const page = Number(q.page ?? 1);
    if (!Number.isInteger(page) || page < 1 || page > 10_000) throw new BadRequestException({ code: 'BAD_FILTER', message: 'page must be a whole number from 1 to 10000.' });

    const visibleEndpoints = { AND: [this.acl.endpointVisibilityWhere(actor, business), this.acl.endpointRestrictionWhere(actor, CAP.SECURITY_VIEW)] };
    const ids = (await this.prisma.endpoint.findMany({ where: visibleEndpoints, select: { id: true }, take: 50_000 })).map((x) => x.id);
    const wholeIds = actor.isPlatformAdmin ? null : (business && this.wholeCustomer(actor, business, CAP.SECURITY_VIEW) ? [business] : []);
    const where: Prisma.SecurityExceptionWhereInput = {
      AND: [
        business ? { customerId: business } : {},
        state === 'active' ? { endedAt: null, expiresAt: { gt: new Date(now) } } : state === 'ended' ? { OR: [{ endedAt: { not: null } }, { expiresAt: { lte: new Date(now) } }] } : {},
        {
          OR: [
            { scopeKind: 'endpoint', endpointId: { in: ids } },
            wholeIds === null ? { scopeKind: { in: ['group', 'customer'] } } : { scopeKind: { in: ['group', 'customer'] }, customerId: { in: wholeIds } },
          ],
        },
      ],
    };
    const [total, rows] = await Promise.all([
      this.prisma.securityException.count({ where }),
      this.prisma.securityException.findMany({ where, orderBy: [{ endedAt: { sort: 'desc', nulls: 'first' } }, { expiresAt: 'asc' }, { id: 'asc' }], skip: (page - 1) * LIST_PAGE_SIZE, take: LIST_PAGE_SIZE }),
    ]);
    const epIds = [...new Set(rows.map((r) => r.endpointId).filter((x): x is string => !!x))];
    const groupIds = [...new Set(rows.map((r) => r.groupId).filter((x): x is string => !!x))];
    const custIds = [...new Set(rows.map((r) => r.customerId))];
    const userIds = [...new Set(rows.flatMap((r) => [r.createdById, r.endedById]).filter((x): x is string => !!x))];
    const [eps, groups, custs, users, canEp] = await Promise.all([
      this.prisma.endpoint.findMany({ where: { id: { in: epIds } }, select: { id: true, name: true, hostname: true } }),
      this.prisma.endpointGroup.findMany({ where: { id: { in: groupIds } }, select: { id: true, name: true } }),
      this.prisma.customer.findMany({ where: { id: { in: custIds } }, select: { id: true, name: true } }),
      this.prisma.user.findMany({ where: { id: { in: userIds } }, select: { id: true, email: true, firstName: true, lastName: true } }),
      this.configurable(actor, epIds),
    ]);
    const epName = new Map(eps.map((e) => [e.id, e.hostname || e.name]));
    const groupName = new Map(groups.map((g) => [g.id, g.name]));
    const custName = new Map(custs.map((c) => [c.id, c.name]));
    const userName = new Map(users.map((u) => [u.id, [u.firstName, u.lastName].filter(Boolean).join(' ') || u.email]));
    return {
      state, page, pageSize: LIST_PAGE_SIZE, total,
      canConfigure: this.has(actor, CAP.SECURITY_CONFIGURE),
      exceptions: rows.map((r) => {
        const v = this.view(r, now, {
          canRevoke: !r.endedAt && (r.scopeKind === 'endpoint' ? canEp.has(r.endpointId ?? '') : this.wholeCustomer(actor, r.customerId, CAP.SECURITY_CONFIGURE)),
        });
        return {
          ...v,
          target: r.scopeKind === 'endpoint' ? { kind: 'endpoint', id: r.endpointId, name: epName.get(r.endpointId ?? '') ?? 'A device no longer here' }
            : r.scopeKind === 'group' ? { kind: 'group', id: r.groupId, name: groupName.get(r.groupId ?? '') ?? 'A group no longer here' }
              : { kind: 'customer', id: r.customerId, name: custName.get(r.customerId) ?? '—' },
          customer: { id: r.customerId, name: custName.get(r.customerId) ?? '—' },
          createdBy: userName.get(r.createdById) ?? null,
          endedBy: r.endedById ? userName.get(r.endedById) ?? null : null,
        };
      }),
    };
  }
}
