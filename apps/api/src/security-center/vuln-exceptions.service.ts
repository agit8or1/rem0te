import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Prisma, type VulnException } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { GroupMembershipService } from '../group-policy/membership.service';
import { CVE_RE, vulnFeedSweepEnabled } from './vulnerabilities';
import { DEFAULT_EXPIRY_DAYS, SCOPE_KINDS, cleanReason, expiryFor, type ScopeKind } from './exceptions';
import {
  VULN_SOURCES, kevAckRequired, pickVulnException, vulnEndingFor, vulnExceptionState,
  type KevStatus, type VulnEndReason, type VulnEvidence, type VulnExceptionFacts, type VulnSource,
} from './vuln-exceptions';
import { VulnAssessService, VULN_DEVICE_SELECT, evidenceOf, type Assessed } from './vuln-assess.service';
import { VulnFeedService } from './feeds/vuln-feed.service';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
/** Open exceptions read for one decision. Far above any real customer's. */
const OPEN_READ_MAX = 5000;
/** Exceptions ended per sweep pass, for each cause. */
const RECONCILE_BATCH = 200;
export const VULN_LIST_PAGE_SIZE = 50;
export const VULN_LIST_STATES = ['active', 'ended', 'all'] as const;

/** What a reader is told about the exception that holds on an exposure: never the reason or who granted it. */
export interface HeldVulnException { id: string; scopeKind: ScopeKind; expiresAt: string }
export const heldKey = (endpointId: string, cve: string, source: VulnSource) => `${endpointId}|${cve}|${source}`;

const facts = (e: VulnException): VulnExceptionFacts => ({
  id: e.id, customerId: e.customerId, cveId: e.cveId, source: e.source, scopeKind: e.scopeKind, endpointId: e.endpointId, groupId: e.groupId,
  fingerprint: e.fingerprint, kevAcknowledged: e.kevAcknowledged, expiresAt: e.expiresAt.getTime(), createdAt: e.createdAt.getTime(),
  endedAt: e.endedAt ? e.endedAt.getTime() : null,
});

/**
 * Vulnerability exceptions (0.143, sec.vuln-exceptions, §135;
 * docs/vulnerabilities.md). The only writer of VulnException. §117's rules,
 * applied to an exposure (vuln-exceptions.ts, pure):
 *
 *   create   security:configure, then scope (the computer through
 *            endpointVisibilityWhere AND a grant carrying security:configure;
 *            a group or the whole customer needs whole-customer reach), then
 *            validation (the reason, the expiry, a current exposure from that
 *            source, the KEV acknowledgement), then assertFresh naming
 *            `vulnerability.exception`, then the audit row (logOrFail,
 *            VULN_EXCEPTION_GRANTED: ids, the CVE id, scope, expiry, KEV
 *            status and hasReason — never the reason), then the row.
 *   revoke   security:configure and the same reach; never a fresh
 *            confirmation; one conditional write and its audit row in one
 *            transaction (VULN_EXCEPTION_ENDED).
 *   list     security:view, the business, and the visibility rule.
 *   reconcile  from its own pass on the vulnerability sweep's cadence
 *            (VULN_FEED_SWEEP=off stops it): ends expired exceptions, those
 *            whose CVE entered the KEV catalogue unacknowledged, and
 *            one-computer exceptions whose evidence changed, each by a
 *            conditional write audited in the same transaction.
 *
 * Whether an exception holds is decided on every read: an expired or
 * out-of-date exception never holds, whether or not the pass has ended it.
 */
@Injectable()
export class VulnExceptionsService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('VulnExceptions');
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;
  private cursor = '';

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly groups: GroupMembershipService,
    private readonly assessor: VulnAssessService,
    private readonly feeds: VulnFeedService,
  ) {}

  onModuleInit() {
    if (!vulnFeedSweepEnabled(process.env)) return;
    const every = Math.max(2, Number(process.env.VULN_FEED_SWEEP_SECONDS) || 3600) * 1000;
    this.timer = setInterval(() => { void this.pass(); }, every);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  private async pass() {
    if (this.busy) return;
    this.busy = true;
    try { await this.reconcile(); } finally { this.busy = false; }
  }

  // ── Who may do what ───────────────────────────────────────────────────────

  private has(actor: ActorContext, cap: string): boolean {
    return actor.isPlatformAdmin || (actor.capabilities as string[]).includes(cap);
  }

  /** Whether the person reaches every computer of `customerId` with `cap` (§117's rule). */
  wholeCustomer(actor: ActorContext, customerId: string, cap: string): boolean {
    if (actor.isPlatformAdmin) return true;
    if (!this.has(actor, cap)) return false;
    if (actor.technician) {
      return actor.technician.businessId === customerId
        && actor.technician.sources.some((s) => s.endpointIds === null && (s.capabilities as string[]).includes(cap));
    }
    return actor.businessId === customerId && this.acl.isBusinessOwner(actor);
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
   * For each current exposure of these computers, the exception that holds
   * on it now (vuln-exceptions.ts), keyed by heldKey. `kev` is each CVE's
   * KEV status now.
   */
  async holdingFor(list: readonly Assessed[], kev: ReadonlyMap<string, KevStatus>, now = Date.now()): Promise<Map<string, HeldVulnException>> {
    const out = new Map<string, HeldVulnException>();
    const want: { a: Assessed; cve: string; source: VulnSource }[] = [];
    for (const a of list) {
      if (a.x.state === 'exposed') for (const c of a.x.cves) want.push({ a, cve: c.cve, source: 'windows_update' });
      if (a.b.state === 'matched') for (const c of a.b.cves) want.push({ a, cve: c.cve, source: 'build_match' });
    }
    if (!want.length) return out;
    const uniq = (xs: string[]) => [...new Set(xs)];
    const open = await this.prisma.vulnException.findMany({
      where: {
        endedAt: null, expiresAt: { gt: new Date(now) },
        customerId: { in: uniq(want.map((w) => w.a.d.customerId ?? '').filter(Boolean)) },
        cveId: { in: uniq(want.map((w) => w.cve)) },
      },
      take: OPEN_READ_MAX,
    });
    if (!open.length) return out;
    const groupIds = uniq(open.filter((e) => e.scopeKind === 'group' && e.groupId).map((e) => e.groupId!));
    const membership = groupIds.length ? await this.groups.snapshot(groupIds, uniq(want.map((w) => w.a.d.id))) : null;
    const all = open.map(facts);
    for (const w of want) {
      const ev = evidenceOf(w.a, w.cve, w.source, membership ? [...membership.groupsOf(w.a.d.id)] : []);
      if (!ev || ev === 'absent') continue;
      const e = pickVulnException(all, ev, kev.get(w.cve) ?? 'unknown', now);
      if (e) out.set(heldKey(w.a.d.id, w.cve, w.source), { id: e.id, scopeKind: e.scopeKind as ScopeKind, expiresAt: new Date(e.expiresAt).toISOString() });
    }
    return out;
  }

  // ── Create ────────────────────────────────────────────────────────────────

  async create(actor: ActorContext, raw: unknown, freshMethod: string | null, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const body = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
    const endpointId = typeof body.endpointId === 'string' && ID_RE.test(body.endpointId) ? body.endpointId : null;
    if (!endpointId) throw new NotFoundException('Computer not found');
    const cve = typeof body.cve === 'string' ? body.cve.trim().toUpperCase() : '';
    if (cve.length > 20 || !CVE_RE.test(cve)) throw new BadRequestException({ code: 'BAD_CVE', message: 'Not a CVE id (CVE-2024-21351).' });
    const source = (VULN_SOURCES as readonly unknown[]).includes(body.source ?? 'windows_update') ? ((body.source ?? 'windows_update') as VulnSource) : null;
    if (!source) throw new BadRequestException({ code: 'BAD_SOURCE', message: `source must be one of: ${VULN_SOURCES.join(', ')}.` });
    const scope = (SCOPE_KINDS as readonly unknown[]).includes(body.scope ?? 'endpoint') ? ((body.scope ?? 'endpoint') as ScopeKind) : null;
    if (!scope) throw new BadRequestException({ code: 'BAD_SCOPE', message: `scope must be one of: ${SCOPE_KINDS.join(', ')}.` });

    // Scope: the computer, as this person sees it with security:configure. Anything else is the same 404.
    const ep = await this.prisma.endpoint.findFirst({
      where: { AND: [this.acl.endpointVisibilityWhere(actor), this.acl.endpointRestrictionWhere(actor, CAP.SECURITY_CONFIGURE), { id: endpointId }] },
      select: VULN_DEVICE_SELECT,
    });
    if (!ep || !ep.customerId || !ep.tenantId) throw new NotFoundException('Computer not found');
    await this.acl.assertEndpointInScope(actor, ep.id, CAP.SECURITY_CONFIGURE);
    let groupId: string | null = null;
    if (scope !== 'endpoint') {
      if (!this.wholeCustomer(actor, ep.customerId, CAP.SECURITY_CONFIGURE)) {
        throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: 'An exception for a device group or a whole customer needs access to every device of the customer. Except this device only.' });
      }
      if (scope === 'group') {
        const g = await this.groups.groupForPolicy(ep.customerId, body.groupId);
        const m = await this.groups.snapshot([g.id], [ep.id]);
        if (!m.groupsOf(ep.id).has(g.id)) {
          throw new BadRequestException({ code: 'NOT_IN_GROUP', message: `This device is not in "${g.name}". Grant a group exception from an exposure on one of its devices.` });
        }
        groupId = g.id;
      }
    }

    // Validation.
    const reason = cleanReason(body.reason);
    if (!reason) throw new BadRequestException({ code: 'BAD_REASON', message: 'Say why this risk is acceptable: 3–500 characters, no control characters.' });
    const expires = expiryFor(body.expiresInDays ?? DEFAULT_EXPIRY_DAYS, now);
    if (expires === null) throw new BadRequestException({ code: 'BAD_EXPIRY', message: 'An exception expires after 1 to 365 whole days.' });
    const views = await this.feeds.views(now);
    const [a] = await this.assessor.assess([ep], views, now);
    const ev = evidenceOf(a, cve, source, []);
    if (!ev || ev === 'absent') {
      throw new ConflictException({
        code: 'NOT_EXPOSED_NOW',
        message: source === 'windows_update'
          ? 'Only a current exposure can be excepted: a fresh Windows Update scan of this device must name this CVE. An unknown device needs evidence first.'
          : 'Only a current build match can be excepted: the Security Update Guide feed must be current and this device\'s build must be missing the fix.',
      });
    }
    const kev = (await this.assessor.kevStatus([cve], views)).get(cve) ?? 'unknown';
    const acknowledged = body.acknowledgeKev === true;
    if (kevAckRequired(kev) && !acknowledged) {
      throw new ConflictException({
        code: 'KEV_ACK_REQUIRED',
        kev,
        message: kev === 'listed'
          ? 'This CVE is in the CISA Known Exploited Vulnerabilities catalogue: it is being exploited. Accepting its risk needs an explicit acknowledgement.'
          : 'Whether this CVE is known to be exploited cannot be told (the CISA KEV feed is off or not current). Accepting its risk needs an explicit acknowledgement that it may be.',
      });
    }
    const target = { customerId: ep.customerId, cveId: cve, source, scopeKind: scope, endpointId: scope === 'endpoint' ? ep.id : null, groupId };
    const existing = await this.prisma.vulnException.findFirst({ where: { ...target, endedAt: null } });
    if (existing && existing.expiresAt.getTime() > now) {
      throw new ConflictException({ code: 'EXCEPTION_EXISTS', message: `An exception for this CVE already holds here until ${existing.expiresAt.toISOString().slice(0, 10)}. End it first to grant another.` });
    }

    assertFresh(freshMethod, { action: 'vulnerability.exception', message: 'An exception marks a vulnerability as an accepted risk until it expires. It is still counted as exposed. Confirm it is you.' });

    if (existing) await this.end(existing, 'expired', null, now);
    const id = randomBytes(16).toString('hex');
    const expiresAt = new Date(expires);
    const kevAcknowledged = kevAckRequired(kev) ? true : acknowledged;
    await this.audit.logOrFail({
      action: 'VULN_EXCEPTION_GRANTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: ep.tenantId, customerId: ep.customerId,
      resource: 'vuln_exception', resourceId: id,
      meta: {
        exceptionId: id, cveId: cve, source, scope, endpointId: target.endpointId, groupId, grantedFromEndpointId: ep.id,
        expiresAt: expiresAt.toISOString(), kevAtGrant: kev, kevAcknowledged, hasReason: true,
        viaTechnicianAssignment: !!actor.technician,
      },
    });
    try {
      const row = await this.prisma.vulnException.create({
        data: { id, tenantId: ep.tenantId, ...target, fingerprint: ev.fingerprint, kevAtGrant: kev, kevAcknowledged, reason, expiresAt, createdById: actor.userId, createdAt: new Date(now) },
      });
      return this.view(row, now, { canRevoke: true });
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
        throw new ConflictException({ code: 'EXCEPTION_EXISTS', message: 'Another exception for this CVE and scope was granted at the same moment.' });
      }
      throw e;
    }
  }

  // ── End ───────────────────────────────────────────────────────────────────

  /** Move one open exception to ended, once, with its audit row in the same transaction. */
  private async end(e: VulnException, cause: VulnEndReason, by: ActorContext | null, now: number): Promise<boolean> {
    const at = new Date(now);
    return this.prisma.$transaction(async (tx) => {
      const u = await tx.vulnException.updateMany({ where: { id: e.id, endedAt: null }, data: { endedAt: at, endedById: by ? by.userId : null, endReason: cause } });
      if (!u.count) return false;
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'VULN_EXCEPTION_ENDED', actorId: by?.userId, actorIp: by?.ip, tenantId: e.tenantId, customerId: e.customerId,
          resource: 'vuln_exception', resourceId: e.id,
          meta: { exceptionId: e.id, cveId: e.cveId, source: e.source, scope: e.scopeKind, endpointId: e.endpointId, groupId: e.groupId, cause, expiresAt: e.expiresAt.toISOString() },
        }),
      });
      return true;
    });
  }

  /** End an exception early. security:configure and the reach to grant it; never a fresh confirmation. */
  async revoke(actor: ActorContext, id: string, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    if (!ID_RE.test(id)) throw new NotFoundException('Exception not found');
    const e = await this.prisma.vulnException.findUnique({ where: { id } });
    if (!e || !(await this.mayEnd(actor, e))) throw new NotFoundException('Exception not found');
    if (e.endedAt) throw new ConflictException({ code: 'EXCEPTION_ENDED', message: 'This exception has already ended.' });
    if (!(await this.end(e, 'revoked', actor, now))) throw new ConflictException({ code: 'EXCEPTION_ENDED', message: 'This exception was ended by someone else.' });
    const row = await this.prisma.vulnException.findUnique({ where: { id } });
    return this.view(row!, now, { canRevoke: false });
  }

  private async mayEnd(actor: ActorContext, e: VulnException): Promise<boolean> {
    if (!actor.isPlatformAdmin && e.customerId !== (actor.technician?.businessId ?? actor.businessId)) return false;
    if (e.scopeKind === 'endpoint') return !!e.endpointId && (await this.configurable(actor, [e.endpointId])).has(e.endpointId);
    return this.wholeCustomer(actor, e.customerId, CAP.SECURITY_CONFIGURE);
  }

  // ── The pass ──────────────────────────────────────────────────────────────

  /**
   * One bounded pass: end exceptions whose expiry has passed (`expired`);
   * those granted without a KEV acknowledgement whose CVE is now listed
   * (`kev_listed`, only while the KEV feed is fresh); then a batch of open
   * one-computer exceptions checked against their computer's current
   * evidence (`evidence_changed`; undecided evidence ends nothing). Never
   * throws into the caller.
   */
  async reconcile(now = Date.now()): Promise<{ expired: number; kevListed: number; changed: number }> {
    let expired = 0, kevListed = 0, changed = 0;
    try {
      const due = await this.prisma.vulnException.findMany({ where: { endedAt: null, expiresAt: { lte: new Date(now) } }, orderBy: { expiresAt: 'asc' }, take: RECONCILE_BATCH });
      for (const e of due) if (await this.end(e, 'expired', null, now)) expired++;
      const views = await this.feeds.views(now);
      const unacked = await this.prisma.vulnException.findMany({ where: { endedAt: null, kevAcknowledged: false }, orderBy: { id: 'asc' }, take: OPEN_READ_MAX });
      const kev = await this.assessor.kevStatus(unacked.map((e) => e.cveId), views);
      for (const e of unacked) {
        if (vulnEndingFor(facts(e), null, kev.get(e.cveId) ?? 'unknown', now) === 'kev_listed' && (await this.end(e, 'kev_listed', null, now))) kevListed++;
      }
      const batch = await this.prisma.vulnException.findMany({ where: { endedAt: null, scopeKind: 'endpoint', id: { gt: this.cursor } }, orderBy: { id: 'asc' }, take: RECONCILE_BATCH });
      this.cursor = batch.length === RECONCILE_BATCH ? batch[batch.length - 1].id : '';
      changed = await this.checkEvidence(batch, now);
      if (expired || kevListed || changed) this.logger.log(`vulnerability exceptions ended: ${expired} expired, ${kevListed} KEV listed, ${changed} evidence changed`);
    } catch (e) {
      this.logger.warn(`vulnerability exception pass failed: ${String(e)}`);
    }
    return { expired, kevListed, changed };
  }

  private async checkEvidence(open: VulnException[], now: number): Promise<number> {
    if (!open.length) return 0;
    const devices = await this.prisma.endpoint.findMany({ where: { id: { in: [...new Set(open.map((e) => e.endpointId!))] } }, select: VULN_DEVICE_SELECT });
    const views = await this.feeds.views(now);
    const assessed = new Map((await this.assessor.assess(devices, views, now)).map((a) => [a.d.id, a]));
    const kev = await this.assessor.kevStatus(open.map((e) => e.cveId), views);
    let n = 0;
    for (const e of open) {
      const a = assessed.get(e.endpointId!);
      // A computer that moved business, or was forgotten, ends nothing here: the exception simply no longer holds there.
      const current: VulnEvidence | 'absent' | null = a && a.d.customerId === e.customerId ? evidenceOf(a, e.cveId, e.source as VulnSource, []) : null;
      const cause = vulnEndingFor(facts(e), current, kev.get(e.cveId) ?? 'unknown', now);
      if (cause && (await this.end(e, cause, null, now))) n++;
    }
    return n;
  }

  // ── List ──────────────────────────────────────────────────────────────────

  private view(e: VulnException, now: number, extra: { canRevoke: boolean }) {
    return {
      id: e.id, cveId: e.cveId, source: e.source as VulnSource,
      scopeKind: e.scopeKind as ScopeKind, endpointId: e.endpointId, groupId: e.groupId, customerId: e.customerId,
      kevAtGrant: e.kevAtGrant as KevStatus, kevAcknowledged: e.kevAcknowledged,
      reason: e.reason, expiresAt: e.expiresAt.toISOString(), createdAt: e.createdAt.toISOString(), createdById: e.createdById,
      endedAt: e.endedAt ? e.endedAt.toISOString() : null, endReason: e.endReason as VulnEndReason | null,
      state: vulnExceptionState({ endedAt: e.endedAt ? e.endedAt.getTime() : null, expiresAt: e.expiresAt.getTime() }, now),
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
    const state = (typeof q.state === 'string' && q.state ? q.state : 'active') as (typeof VULN_LIST_STATES)[number];
    if (!(VULN_LIST_STATES as readonly string[]).includes(state)) throw new BadRequestException({ code: 'BAD_FILTER', message: `state must be one of: ${VULN_LIST_STATES.join(', ')}.` });
    const page = Number(q.page ?? 1);
    if (!Number.isInteger(page) || page < 1 || page > 10_000) throw new BadRequestException({ code: 'BAD_FILTER', message: 'page must be a whole number from 1 to 10000.' });

    const visibleEndpoints = { AND: [this.acl.endpointVisibilityWhere(actor, business), this.acl.endpointRestrictionWhere(actor, CAP.SECURITY_VIEW)] };
    const ids = (await this.prisma.endpoint.findMany({ where: visibleEndpoints, select: { id: true }, take: 50_000 })).map((x) => x.id);
    const wholeIds = actor.isPlatformAdmin ? null : (business && this.wholeCustomer(actor, business, CAP.SECURITY_VIEW) ? [business] : []);
    const where: Prisma.VulnExceptionWhereInput = {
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
      this.prisma.vulnException.count({ where }),
      this.prisma.vulnException.findMany({ where, orderBy: [{ endedAt: { sort: 'desc', nulls: 'first' } }, { expiresAt: 'asc' }, { id: 'asc' }], skip: (page - 1) * VULN_LIST_PAGE_SIZE, take: VULN_LIST_PAGE_SIZE }),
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
      state, page, pageSize: VULN_LIST_PAGE_SIZE, total,
      canConfigure: this.has(actor, CAP.SECURITY_CONFIGURE),
      exceptions: rows.map((r) => ({
        ...this.view(r, now, {
          canRevoke: !r.endedAt && (r.scopeKind === 'endpoint' ? canEp.has(r.endpointId ?? '') : this.wholeCustomer(actor, r.customerId, CAP.SECURITY_CONFIGURE)),
        }),
        target: r.scopeKind === 'endpoint' ? { kind: 'endpoint', id: r.endpointId, name: epName.get(r.endpointId ?? '') ?? 'A device no longer here' }
          : r.scopeKind === 'group' ? { kind: 'group', id: r.groupId, name: groupName.get(r.groupId ?? '') ?? 'A group no longer here' }
            : { kind: 'customer', id: r.customerId, name: custName.get(r.customerId) ?? '—' },
        customer: { id: r.customerId, name: custName.get(r.customerId) ?? '—' },
        createdBy: userName.get(r.createdById) ?? null,
        endedBy: r.endedById ? userName.get(r.endedById) ?? null : null,
      })),
    };
  }
}
