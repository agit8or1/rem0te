import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP, isOwnerRole } from '../rbac/capabilities';
import { SecurityService } from '../admin/security.service';
import { offSwitches } from '../admin/host-security/posture';
import { secretProblems } from '../config/secret-rules';
import { msaGrantsEnabled } from '../msa/msa-grants-flag';
import { assertFresh } from '../security-controls/review';
import { readVersion } from '../health/version';
import {
  IH_LIMITATIONS, IH_STALE_KEY_DAYS, IH_STATEMENT, IH_VERSION, checkById, cleanIhReason, databaseOf, evaluate, expiryDays, holds,
  maskEmail, maskText, observe, refuseException, summarize,
  type AccountFacts, type CheckResult, type EnvFacts, type Facts, type GrantFacts, type HeldExceptionView, type IhScope, type KeyFacts, type Read, type VersionFacts,
} from './installation-health';

const DAY = 86_400_000;
/** A person on an exception: their name, and their e-mail address masked. */
const personLabel = (u: { email: string; firstName: string | null; lastName: string | null }) => {
  const name = `${u.firstName ?? ''} ${u.lastName ?? ''}`.trim().slice(0, 80);
  return name ? `${name} (${maskEmail(u.email)})` : maskEmail(u.email);
};
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
/** How long one scope's facts are reused, and how many scopes are kept. */
export const IH_CACHE_TTL_MS = 60_000;
export const IH_CACHE_MAX = 256;
const DELEGATED = ['users:manage', 'security:configure', 'scripts:enable', 'patching:approve'];
const MFA = { some: { isActive: true, type: { in: ['TOTP', 'WEBAUTHN'] as Array<'TOTP' | 'WEBAUTHN'> } } };

export interface IhQuery { customerId: string | null; refresh: boolean }
export function parseIhQuery(q: Record<string, unknown>): IhQuery {
  const c = typeof q.customerId === 'string' && q.customerId.trim() ? q.customerId.trim() : null;
  if (c !== null && !ID_RE.test(c)) throw new BadRequestException({ code: 'BAD_ID', message: 'customerId is not an id.' });
  return { customerId: c, refresh: q.refresh === '1' };
}

interface Scope { kind: IhScope; customer: { id: string; name: string; tenantId: string } | null }

/**
 * Installation health (0.319, sec.installation-health, §331;
 * docs/installation-health.md). Read-only apart from its own audit rows and
 * exceptions; it changes no setting, host or device and has no outbound
 * call of any kind.
 *
 * Every read starts in scope(): security:view, then the role. A Platform
 * Admin reads the whole installation (host details included) or names one
 * business; a Business Owner reads their own business only, and naming
 * another is a 404. A Business User, a technician (whatever their grant
 * carries) and an API key are refused. The facts cache is keyed by the
 * scope it was authorized for, after authorization, and holds no actor.
 */
@Injectable()
export class InstallationHealthService {
  private readonly cache = new Map<string, { at: number; facts: Promise<Facts> }>();

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly server: SecurityService,
  ) {}

  // ── Who may read what ─────────────────────────────────────────────────────

  async scope(actor: ActorContext, customerId: string | null): Promise<Scope> {
    this.acl.assertCapability(actor, CAP.SECURITY_VIEW);
    if (actor.machine) throw new ForbiddenException({ code: 'NOT_AN_ADMINISTRATOR', message: 'An API key cannot read installation health.' });
    if (actor.technician) {
      throw new ForbiddenException({ code: 'NOT_AN_ADMINISTRATOR', message: 'Installation health is read by a Business Owner or a Platform Admin. A technician assignment does not reach it.' });
    }
    if (actor.isPlatformAdmin) {
      if (!customerId) return { kind: 'installation', customer: null };
      const c = await this.prisma.customer.findUnique({ where: { id: customerId }, select: { id: true, name: true, tenantId: true } });
      if (!c) throw new NotFoundException('Customer not found');
      return { kind: 'business', customer: c };
    }
    const own = actor.businessId;
    if (customerId && customerId !== actor.businessId) throw new NotFoundException('Customer not found');
    if (!own || !isOwnerRole(actor.roleType)) {
      throw new ForbiddenException({ code: 'NOT_AN_ADMINISTRATOR', message: 'Installation health is read by a Business Owner or a Platform Admin.' });
    }
    const c = await this.prisma.customer.findUnique({ where: { id: own }, select: { id: true, name: true, tenantId: true } });
    if (!c) throw new NotFoundException('Customer not found');
    return { kind: 'business', customer: c };
  }

  // ── Facts (cached per authorized scope) ───────────────────────────────────

  private factsOf(s: Scope, fresh: boolean): Promise<Facts> {
    const key = `${s.kind}:${s.customer?.id ?? '*'}`;
    const now = Date.now();
    const hit = this.cache.get(key);
    if (hit && !fresh && now - hit.at < IH_CACHE_TTL_MS) return hit.facts;
    const facts = this.gather(s).catch((e) => { if (this.cache.get(key)?.facts === facts) this.cache.delete(key); throw e; });
    this.cache.delete(key);
    this.cache.set(key, { at: now, facts });
    while (this.cache.size > IH_CACHE_MAX) this.cache.delete(this.cache.keys().next().value as string);
    return facts;
  }

  /** For the e2e and unit checks: the scope keys the cache holds now. */
  cacheKeys(): string[] { return [...this.cache.keys()]; }

  private async read<T>(fn: () => Promise<T>): Promise<Read<T>> {
    const at = new Date().toISOString();
    try { return { ok: true, v: await fn(), at }; } catch (e) { return { ok: false, why: maskText((e as Error).message || 'read failed').slice(0, 200), at }; }
  }

  private async gather(s: Scope): Promise<Facts> {
    const cid = s.customer?.id ?? null;
    const [accounts, grants, keys] = await Promise.all([
      this.read(() => this.accounts(cid)), this.read(() => this.grants(cid)), this.read(() => this.apiKeys(cid)),
    ]);
    if (s.kind === 'business') return { scope: 'business', accounts, grants, keys };
    const [env, version] = await Promise.all([this.read(async () => this.env()), this.read(() => this.version())]);
    return { scope: 'installation', accounts, grants, keys, env, version };
  }

  private async accounts(customerId: string | null): Promise<AccountFacts> {
    const active = { status: 'ACTIVE' as const };
    if (customerId) {
      const ms = await this.prisma.membership.findMany({
        where: { customerId, user: active },
        select: { capabilities: true, role: { select: { type: true } }, user: { select: { id: true, email: true, mfaMethods: { where: MFA.some, select: { id: true }, take: 1 } } } },
      });
      const users = new Map<string, { email: string; mfa: boolean; owner: boolean; delegated: boolean }>();
      for (const m of ms) {
        const prev = users.get(m.user.id);
        const owner = isOwnerRole(m.role?.type ?? null);
        users.set(m.user.id, {
          email: m.user.email, mfa: m.user.mfaMethods.length > 0, owner: (prev?.owner ?? false) || owner,
          delegated: (prev?.delegated ?? false) || (!owner && m.capabilities.some((c) => DELEGATED.includes(c))),
        });
      }
      const all = [...users.values()];
      return {
        active: all.length, withMfa: all.filter((u) => u.mfa).length,
        withoutMfaSample: all.filter((u) => !u.mfa).slice(0, 20).map((u) => maskEmail(u.email)),
        privileged: all.filter((u) => u.owner).map((u) => ({ kind: 'owner' as const, email: maskEmail(u.email), mfa: u.mfa })),
        delegatedAdmins: all.filter((u) => u.delegated && !u.owner).length,
      };
    }
    const [total, withMfa, without, platform, owners, delegated] = await Promise.all([
      this.prisma.user.count({ where: active }),
      this.prisma.user.count({ where: { ...active, mfaMethods: MFA } }),
      this.prisma.user.findMany({ where: { ...active, mfaMethods: { none: MFA.some } }, select: { email: true }, take: 20, orderBy: { createdAt: 'asc' } }),
      this.prisma.user.findMany({
        where: { ...active, OR: [{ isPlatformAdmin: true }, { breakGlass: true }, { platformPermissions: { isEmpty: false } }] },
        select: { email: true, isPlatformAdmin: true, breakGlass: true, mfaMethods: { where: MFA.some, select: { id: true }, take: 1 } },
      }),
      this.prisma.membership.findMany({ where: { user: active, role: { type: 'BUSINESS_OWNER' } }, select: { user: { select: { email: true, mfaMethods: { where: MFA.some, select: { id: true }, take: 1 } } } }, distinct: ['userId'] }),
      this.prisma.membership.findMany({ where: { user: active, role: { type: { not: 'BUSINESS_OWNER' } }, capabilities: { hasSome: DELEGATED } }, select: { userId: true }, distinct: ['userId'] }),
    ]);
    return {
      active: total, withMfa, withoutMfaSample: without.map((u) => maskEmail(u.email)),
      privileged: [
        ...platform.map((u) => ({ kind: (u.isPlatformAdmin ? 'platform_admin' : u.breakGlass ? 'break_glass' : 'platform_permissions') as AccountFacts['privileged'][number]['kind'], email: maskEmail(u.email), mfa: u.mfaMethods.length > 0 })),
        ...owners.map((m) => ({ kind: 'owner' as const, email: maskEmail(m.user.email), mfa: m.user.mfaMethods.length > 0 })),
      ],
      delegatedAdmins: delegated.length,
    };
  }

  private async grants(customerId: string | null): Promise<GrantFacts> {
    const now = new Date();
    const where: Prisma.TechnicianAssignmentWhereInput = { ...(customerId ? { customerId } : {}), OR: [{ expiresAt: null }, { expiresAt: { gt: now } }] };
    const rows = await this.prisma.technicianAssignment.findMany({ where, select: { approvalStatus: true, expiresAt: true, endpointIds: true } });
    const approved = rows.filter((r) => r.approvalStatus === 'APPROVED' || r.approvalStatus === 'NOT_REQUIRED');
    const standing = approved.filter((r) => r.expiresAt === null);
    return { approved: approved.length, standing: standing.length, standingWholeBusiness: standing.filter((r) => r.endpointIds.length === 0).length, pending: rows.filter((r) => r.approvalStatus === 'PENDING').length };
  }

  private async apiKeys(customerId: string | null): Promise<KeyFacts> {
    const now = Date.now();
    const keys = await this.prisma.apiKey.findMany({
      where: { ...(customerId ? { customerId } : {}), revokedAt: null, OR: [{ expiresAt: null }, { expiresAt: { gt: new Date(now) } }] },
      select: { createdAt: true, lastUsedAt: true, expiresAt: true },
    });
    return {
      active: keys.length, neverExpire: keys.filter((k) => !k.expiresAt).length,
      unused: keys.filter((k) => (k.lastUsedAt ?? k.createdAt).getTime() < now - IH_STALE_KEY_DAYS * DAY).length,
    };
  }

  /** Names and rules only: no value of any variable leaves this method. */
  private env(): EnvFacts {
    const e = process.env;
    const prev = (e.SESSION_RECORDING_KEY_PREVIOUS ?? '').split(',').filter((x) => x.trim()).length;
    const db = databaseOf(e.DATABASE_URL);
    return {
      secretProblems: secretProblems({
        JWT_SECRET: e.JWT_SECRET, LAUNCHER_TOKEN_SECRET: e.LAUNCHER_TOKEN_SECRET, ENCRYPTION_KEY: e.ENCRYPTION_KEY,
        HEALTH_TOKEN: e.HEALTH_TOKEN, AUDIT_EXPORT_TOKEN: e.AUDIT_EXPORT_TOKEN,
        SESSION_RECORDING_KEY: e.SESSION_RECORDING_KEY, SESSION_RECORDING_KEY_PREVIOUS: e.SESSION_RECORDING_KEY_PREVIOUS,
      }).length + (e.ENCRYPTION_KEY ? 0 : 1),
      nodeEnv: /^[a-z]{1,20}$/.test(e.NODE_ENV ?? '') ? e.NODE_ENV! : '(unset or unusual)',
      offSwitches: offSwitches(e).map((s) => s.name),
      msaGrants: msaGrantsEnabled(),
      recordingKey: !!e.SESSION_RECORDING_KEY, recordingDir: !!e.SESSION_RECORDING_DIR, recordingPreviousKeys: prev,
      database: db.database, sslmode: db.sslmode && /^[a-z-]{1,20}$/.test(db.sslmode) ? db.sslmode : db.sslmode ? '(unusual)' : null,
    };
  }

  private async version(): Promise<VersionFacts> {
    let codename: string | null = null;
    try {
      const f = process.env.VERSION_FILE ?? path.join(__dirname, '..', '..', '..', '..', '..', 'version.json');
      const c = (JSON.parse(fs.readFileSync(f, 'utf8')) as { codename?: unknown }).codename;
      codename = typeof c === 'string' && /^[A-Za-z0-9 -]{1,40}$/.test(c) ? c : null;
    } catch { /* unknown */ }
    let migration: string | null = null;
    try {
      const r = await this.prisma.$queryRaw<Array<{ migration_name: string }>>`SELECT migration_name FROM "_prisma_migrations" WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL ORDER BY migration_name DESC LIMIT 1`;
      migration = r[0]?.migration_name ?? null;
    } catch { /* unknown */ }
    return { version: readVersion(), codename, node: process.version, migration };
  }

  // ── Exceptions held ───────────────────────────────────────────────────────

  /** Open exceptions at the scope; one past its expiry is ended (expired) here, once, and audited. */
  private async held(s: Scope, now: number) {
    const cid = s.customer?.id ?? null;
    const rows = await this.prisma.installationHealthException.findMany({ where: { customerId: cid, endedAt: null } });
    const out = new Map<string, HeldExceptionView>();
    const live = [];
    for (const r of rows) {
      if (holds(r, now)) { live.push(r); continue; }
      const done = await this.prisma.installationHealthException.updateMany({ where: { id: r.id, endedAt: null }, data: { endedAt: new Date(now), endCause: 'expired' } });
      if (done.count) {
        await this.audit.log({
          action: 'INSTALLATION_HEALTH_EXCEPTION_ENDED', tenantId: s.customer?.tenantId, customerId: cid ?? undefined,
          resource: 'installation_health_exception', resourceId: r.id, meta: { checkId: r.checkId, cause: 'expired', scope: s.kind },
        });
      }
    }
    const people = await this.labels([...live.flatMap((r) => [r.ownerId, r.createdById])]);
    for (const r of live) {
      out.set(r.checkId, { id: r.id, reason: r.reason, owner: people.get(r.ownerId) ?? 'a removed account', expiresAt: r.expiresAt.toISOString(), grantedAt: r.createdAt.toISOString(), grantedBy: people.get(r.createdById) ?? 'a removed account' });
    }
    return out;
  }

  /** People shown on an exception: masked e-mail addresses. */
  private async labels(ids: string[]) {
    const uniq = [...new Set(ids)];
    if (!uniq.length) return new Map<string, string>();
    const us = await this.prisma.user.findMany({ where: { id: { in: uniq } }, select: { id: true, email: true, firstName: true, lastName: true } });
    return new Map(us.map((u) => [u.id, personLabel(u)]));
  }

  /** Who may be named the owner of an exception at the scope, for someone who may grant one. */
  private async ownerCandidates(actor: ActorContext, s: Scope) {
    if (!this.acl.can(actor, CAP.SECURITY_CONFIGURE) || (s.kind === 'installation' && !actor.isPlatformAdmin)) return [];
    const us = await this.prisma.user.findMany({
      // A business's owners, and the Platform Admin granting (never a list of Platform Admins shown to a business); the installation's Platform Admins.
      where: { status: 'ACTIVE', OR: s.customer
        ? [{ memberships: { some: { customerId: s.customer.id, role: { type: 'BUSINESS_OWNER' as const } } } }, ...(actor.isPlatformAdmin ? [{ id: actor.userId }] : [])]
        : [{ isPlatformAdmin: true }] },
      select: { id: true, email: true, firstName: true, lastName: true }, orderBy: { createdAt: 'asc' }, take: 100,
    });
    return us.map((u) => ({ id: u.id, label: personLabel(u), self: u.id === actor.userId }));
  }

  private async history(s: Scope) {
    const rows = await this.prisma.installationHealthException.findMany({ where: { customerId: s.customer?.id ?? null }, orderBy: { createdAt: 'desc' }, take: 200 });
    const people = await this.labels(rows.flatMap((r) => [r.ownerId, r.createdById, ...(r.endedById ? [r.endedById] : [])]));
    const who = (id: string | null) => (id ? people.get(id) ?? 'a removed account' : null);
    return rows.map((r) => ({
      id: r.id, checkId: r.checkId, reason: r.reason, owner: who(r.ownerId), grantedBy: who(r.createdById), grantedAt: r.createdAt.toISOString(),
      expiresAt: r.expiresAt.toISOString(), endedAt: r.endedAt?.toISOString() ?? null, endCause: r.endCause, endedBy: who(r.endedById),
    }));
  }

  // ── Host details (a Platform Admin's whole-installation view only) ────────

  private async host(fresh: boolean) {
    try {
      const p = await this.server.getPosture(fresh);
      return {
        source: 'Security → Server security', generatedAt: p.generatedAt, coverage: p.summary.coverage,
        checks: p.findings.map((f) => ({
          id: f.id, area: f.area, title: maskText(f.title), status: f.status, severity: f.severity, checkedAt: f.checkedAt,
          observed: maskText(f.evidence), steps: f.fix ? maskText(f.fix) : null,
          acceptance: f.acceptance ? { reason: maskText(f.acceptance.reason), owner: f.acceptance.acceptedBy ? maskEmail(f.acceptance.acceptedBy) : null, acceptedAt: f.acceptance.acceptedAt, expiresAt: f.acceptance.expiresAt } : null,
        })),
        error: null as string | null,
      };
    } catch (e) {
      return { source: 'Security → Server security', generatedAt: new Date().toISOString(), coverage: 0, checks: [], error: maskText((e as Error).message || 'unreadable').slice(0, 200) };
    }
  }

  // ── The view, the report and the export ───────────────────────────────────

  private async build(actor: ActorContext, q: IhQuery) {
    const s = await this.scope(actor, q.customerId);
    const now = Date.now();
    const facts = await this.factsOf(s, q.refresh);
    const held = await this.held(s, now);
    const checks: CheckResult[] = evaluate(facts, held);
    const host = s.kind === 'installation' ? await this.host(q.refresh) : null;
    return {
      s,
      body: {
        schema: 'rem0te.installation-health', schemaVersion: IH_VERSION, appVersion: readVersion(), generatedAt: new Date(now).toISOString(),
        scope: { kind: s.kind, customer: s.customer ? { id: s.customer.id, name: s.customer.name } : null },
        statement: IH_STATEMENT, summary: summarize(checks), checks,
        host: host ? { ...host, note: 'Host details are shown only to a Platform Admin. A host finding is accepted, with its own reason and expiry, on Security → Server security.' } : null,
        exceptions: await this.history(s),
        ownerCandidates: await this.ownerCandidates(actor, s),
        limitations: [...IH_LIMITATIONS, ...(s.kind === 'business' ? ['Server and host checks, and the whole installation\'s accounts, are shown only to a Platform Admin.'] : [])],
      },
    };
  }

  async view(actor: ActorContext, q: IhQuery) {
    const { s, body } = await this.build(actor, q);
    await this.audit.log({
      action: 'INSTALLATION_HEALTH_VIEWED', actorId: actor.userId, actorIp: actor.ip, tenantId: s.customer?.tenantId ?? actor.tenantId ?? undefined,
      customerId: s.customer?.id, resource: 'installation_health', resourceId: s.kind,
      meta: { scope: s.kind, refresh: q.refresh, host: s.kind === 'installation' },
    });
    return body;
  }

  /**
   * The machine-readable export (`json`) or the printable report's data
   * (`report`): the same redacted body, audited with logOrFail as
   * REPORT_EXPORTED before it leaves. The meta is the scope and counts only.
   */
  async export(actor: ActorContext, q: IhQuery, purpose: 'json' | 'report') {
    const { s, body } = await this.build(actor, { ...q, refresh: false });
    await this.audit.logOrFail({
      action: 'REPORT_EXPORTED', actorId: actor.userId, actorIp: actor.ip, tenantId: s.customer?.tenantId ?? actor.tenantId ?? undefined,
      customerId: s.customer?.id, resource: 'report', resourceId: purpose === 'json' ? 'installation-health' : 'installation-health-report',
      meta: { report: 'installation-health', format: purpose, scope: s.kind, rows: body.checks.length, hostRows: body.host?.checks.length ?? 0, exceptions: body.exceptions.length },
    });
    const day = body.generatedAt.slice(0, 10);
    // A report leaves the console: people are named by their masked address only, and no owner list goes with it.
    const { ownerCandidates: _candidates, ...rest } = body;
    const anon = (v: string | null) => (v === null ? null : v.replace(/^.* \(([^()]*\*\*\*[^()]*)\)$/, '$1'));
    return {
      body: {
        ...rest,
        checks: rest.checks.map((c) => (c.exception ? { ...c, exception: { ...c.exception, owner: anon(c.exception.owner)!, grantedBy: anon(c.exception.grantedBy)! } } : c)),
        exceptions: rest.exceptions.map((e) => ({ ...e, owner: anon(e.owner), grantedBy: anon(e.grantedBy), endedBy: anon(e.endedBy) })),
        exportedAt: new Date().toISOString(), redacted: true, purpose,
      },
      filename: `rem0te-installation-health-${s.kind}-${day}.json`,
    };
  }

  // ── Granting and ending an exception ──────────────────────────────────────

  async grant(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    const body = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
    const customerId = typeof body.customerId === 'string' && body.customerId ? body.customerId : null;
    if (customerId !== null && !ID_RE.test(customerId)) throw new NotFoundException('Customer not found');
    const s = await this.scope(actor, customerId);
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    if (s.kind === 'installation') this.acl.assertPlatformAdmin(actor);
    const checkId = typeof body.checkId === 'string' ? body.checkId : '';
    const def = checkById(checkId);
    const facts = await this.factsOf(s, false);
    const status = def && def.scopes.includes(s.kind) ? observe(def.id, facts).status : null;
    const why = refuseException(def, s.kind, status);
    if (why) throw new ForbiddenException({ code: 'NOT_EXCEPTABLE', message: why });
    const reason = cleanIhReason(body.reason);
    if (!reason) throw new BadRequestException({ code: 'BAD_REASON', message: 'Say why: 3–300 characters, no control characters.' });
    const days = expiryDays(body.expiresInDays);
    if (days === null) throw new BadRequestException({ code: 'BAD_EXPIRY', message: 'An exception expires after 1 to 365 whole days. There is no exception without an expiry.' });
    const ownerId = typeof body.ownerId === 'string' && ID_RE.test(body.ownerId) ? body.ownerId : null;
    if (!ownerId || !(await this.mayOwn(ownerId, s))) {
      throw new BadRequestException({ code: 'BAD_OWNER', message: s.kind === 'installation' ? 'The owner must be an active Platform Admin.' : 'The owner must be an active Business Owner of this business, or a Platform Admin.' });
    }
    const ask = 'An exception keeps a failing or unknown installation health check from reading as a warning until it expires. Confirm it is you.';
    if (s.kind === 'installation') assertFresh(freshMethod, { action: 'server.security', message: ask });
    else assertFresh(freshMethod, { action: 'security.exception', message: ask });
    const now = Date.now();
    await this.held(s, now); // ends an expired one first
    const open = await this.prisma.installationHealthException.findFirst({ where: { customerId: s.customer?.id ?? null, checkId: def!.id, endedAt: null } });
    if (open) throw new ConflictException({ code: 'EXCEPTION_EXISTS', message: `An exception for this check already holds until ${open.expiresAt.toISOString().slice(0, 10)}. End it first.` });
    const id = randomBytes(16).toString('hex');
    const createdAt = new Date(now);
    const expiresAt = new Date(now + days * DAY);
    await this.audit.logOrFail({
      action: 'INSTALLATION_HEALTH_EXCEPTION_GRANTED', actorId: actor.userId, actorIp: actor.ip, tenantId: s.customer?.tenantId ?? actor.tenantId ?? undefined,
      customerId: s.customer?.id, resource: 'installation_health_exception', resourceId: id,
      meta: { checkId: def!.id, scope: s.kind, status, days, ownerId },
    });
    try {
      await this.prisma.installationHealthException.create({ data: { id, customerId: s.customer?.id ?? null, checkId: def!.id, reason, ownerId, expiresAt, createdById: actor.userId, createdAt } });
    } catch (e) {
      if ((e as { code?: string }).code === 'P2002') throw new ConflictException({ code: 'EXCEPTION_EXISTS', message: 'An exception for this check was just granted. Reload.' });
      throw e;
    }
    return { id, checkId: def!.id, expiresAt: expiresAt.toISOString() };
  }

  private async mayOwn(userId: string, s: Scope): Promise<boolean> {
    const u = await this.prisma.user.findUnique({ where: { id: userId }, select: { status: true, isPlatformAdmin: true, memberships: { where: { customerId: s.customer?.id ?? '__none__' }, select: { role: { select: { type: true } } } } } });
    if (!u || u.status !== 'ACTIVE') return false;
    if (u.isPlatformAdmin) return true;
    return s.kind === 'business' && u.memberships.some((m) => isOwnerRole(m.role?.type ?? null));
  }

  async revoke(actor: ActorContext, id: string) {
    if (!ID_RE.test(id)) throw new NotFoundException('Exception not found');
    const row = await this.prisma.installationHealthException.findUnique({ where: { id } });
    if (!row) throw new NotFoundException('Exception not found');
    // The same scope rule as reading: another business's exception is a 404, an installation one is a Platform Admin's.
    if (!row.customerId && !actor.isPlatformAdmin) throw new NotFoundException('Exception not found');
    let s: Scope;
    try { s = await this.scope(actor, row.customerId); } catch (e) { throw e instanceof NotFoundException ? new NotFoundException('Exception not found') : e; }
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    if (row.endedAt) throw new ConflictException({ code: 'ALREADY_ENDED', message: 'This exception has already ended.' });
    const now = new Date();
    const done = await this.prisma.installationHealthException.updateMany({ where: { id, endedAt: null }, data: { endedAt: now, endedById: actor.userId, endCause: 'revoked' } });
    if (!done.count) throw new ConflictException({ code: 'ALREADY_ENDED', message: 'This exception has already ended.' });
    await this.audit.log({
      action: 'INSTALLATION_HEALTH_EXCEPTION_ENDED', actorId: actor.userId, actorIp: actor.ip, tenantId: s.customer?.tenantId ?? actor.tenantId ?? undefined,
      customerId: s.customer?.id, resource: 'installation_health_exception', resourceId: id, meta: { checkId: row.checkId, cause: 'revoked', scope: s.kind },
    });
    return { id, endedAt: now.toISOString() };
  }
}
