import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma, type SecurityPolicy, type SecurityPolicyAssignment } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { GroupMembershipService } from '../group-policy/membership.service';
import { controlById, effectiveAuthority, effectiveStatus } from './controls';
import { assessedPlatform } from './posix-facts';
import {
  ASSIGNMENT_SCOPES, AUTHORITY_SETTINGS, DEFAULT_AUTHORITY, DEVICE_COMPLIANCE, DEVICE_TYPES, OS_VALUES, POLICY_MODES, REVISION_PROBLEM_TEXT, REVISION_SCHEMA, SCOPE_WORDS, SETTING_VALUES,
  authorityCompliance, cleanName, cleanReason, controlCompliance, deviceCompliance, deviceTypeOf, digestOf, effectivePolicy, parseRevision, settableControls, settingsOfPolicy, tally,
  type AssignmentFacts, type AssignmentScope, type AuthorityJudgement, type DeviceCompliance, type DeviceFacts, type EffectivePolicy, type FindingFacts, type OsValue, type PolicyFacts,
  type RevisionDoc,
} from './policies';
import { POLICY_TEMPLATES } from './policy-templates';
import { SecurityComplianceService, ROLLUP_MAX_DEVICES, parseCenterQuery } from './security-compliance.service';
import { SecurityExceptionsService } from './security-exceptions.service';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
/** Open assignments read for one decision. Far above any real customer's. */
const ASSIGNMENT_READ_MAX = 5000;
/** Devices listed under one policy's compliance, worst first. */
export const POLICY_DEVICES_MAX = 200;

type Body = Record<string, unknown>;
const bodyOf = (raw: unknown): Body => (raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Body) : {});
const newId = () => randomBytes(16).toString('hex');

function revisionOrThrow(raw: unknown): RevisionDoc {
  const p = parseRevision(raw);
  if (!p.ok) {
    throw new BadRequestException({ code: 'BAD_REVISION', message: `${REVISION_PROBLEM_TEXT[p.problem]}${p.control ? ` (${p.control})` : ''}` });
  }
  return p.doc;
}
function reasonOrThrow(v: unknown): string {
  const r = cleanReason(v);
  if (!r) throw new BadRequestException({ code: 'BAD_REASON', message: 'Say why: 3–500 characters, no control characters.' });
  return r;
}

/**
 * Security policies in audit mode (0.127, sec.policy-engine, §120;
 * docs/security-policies.md). The only writer of SecurityPolicy,
 * SecurityPolicyRevision and SecurityPolicyAssignment.
 *
 *   create    security:configure, then the business (a Platform Admin may
 *             make a global policy; anyone else only in their own business,
 *             with whole-customer reach), then validation (the name, the
 *             revision through policies.ts parseRevision, the reason), then
 *             assertFresh naming `security.policy`, then logOrFail
 *             (SECURITY_POLICY_CREATED: ids, the digest and counts, never
 *             the reason), then the policy and its first revision.
 *   revise    the same order, SECURITY_POLICY_REVISED, one new revision.
 *   assign    the same order, the target checked inside the policy's
 *             business, SECURITY_POLICY_ASSIGNED, one assignment.
 *   unassign  security:configure and the same reach; never asks; one
 *             conditional write and its audit row in one transaction.
 *   reads     security:view, through the Center's scope() (§116): the
 *             business, then endpointVisibilityWhere AND a grant carrying
 *             security:view.
 *
 * The mode is always `audit` (policies.ts POLICY_MODES): no route takes or
 * sets another, and nothing here sends anything to a device. What a device
 * should have, and whether it has it, is decided by policies.ts (pure) on
 * every read.
 */
@Injectable()
export class SecurityPoliciesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly groups: GroupMembershipService,
    private readonly center: SecurityComplianceService,
    private readonly exceptions: SecurityExceptionsService,
  ) {}

  // ── Who may do what ───────────────────────────────────────────────────────

  /** A global policy is a Platform Admin's; a business's needs whole-customer reach with security:configure. */
  mayConfigure(actor: ActorContext, customerId: string | null): boolean {
    if (customerId === null) return actor.isPlatformAdmin;
    return this.exceptions.mayWiden(actor, customerId);
  }

  private ownBusiness(actor: ActorContext): string | null {
    return actor.technician?.businessId ?? actor.businessId ?? null;
  }

  /** The policies this reader may see: their business's and the global ones; a Platform Admin with no business, all. */
  private policyWhere(actor: ActorContext, business: string | null): Prisma.SecurityPolicyWhereInput {
    if (actor.isPlatformAdmin && !business) return {};
    return { OR: [{ customerId: business }, { customerId: null }] };
  }
  /** The assignments this reader may see: in their business, or global (no business). */
  private assignmentWhere(actor: ActorContext, business: string | null): Prisma.SecurityPolicyAssignmentWhereInput {
    if (actor.isPlatformAdmin && !business) return {};
    return { OR: [{ customerId: business }, { customerId: null }] };
  }

  /** A policy by id, as the configuring person reaches it: another business's is a 404, not their own reach a 403. */
  private async policyToConfigure(actor: ActorContext, id: string): Promise<SecurityPolicy> {
    if (!ID_RE.test(id)) throw new NotFoundException('Policy not found');
    const p = await this.prisma.securityPolicy.findUnique({ where: { id } });
    if (!p) throw new NotFoundException('Policy not found');
    if (!actor.isPlatformAdmin && p.customerId !== null && p.customerId !== this.ownBusiness(actor)) throw new NotFoundException('Policy not found');
    if (!this.mayConfigure(actor, p.customerId)) {
      throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: p.customerId === null ? 'Only a Platform Admin changes a global policy.' : 'Changing a security policy needs access to every device of the customer.' });
    }
    return p;
  }

  private async latest(policyIds: string[]) {
    if (!policyIds.length) return new Map<string, { id: string; number: number; digest: string; document: Prisma.JsonValue; reason: string; createdAt: Date; createdById: string }>();
    const rows = await this.prisma.securityPolicyRevision.findMany({
      where: { policyId: { in: policyIds } }, orderBy: [{ policyId: 'asc' }, { number: 'desc' }],
      distinct: ['policyId'],
      select: { id: true, policyId: true, number: true, digest: true, document: true, reason: true, createdAt: true, createdById: true },
    });
    return new Map(rows.map((r) => [r.policyId, r]));
  }

  // ── Create, revise ────────────────────────────────────────────────────────

  async create(actor: ActorContext, raw: unknown, freshMethod: string | null) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const body = bodyOf(raw);
    // The business: a Platform Admin names one or none (global); anyone else only their own.
    const asked = body.customerId === undefined || body.customerId === null || body.customerId === '' ? null : body.customerId;
    if (asked !== null && (typeof asked !== 'string' || !ID_RE.test(asked))) throw new NotFoundException('Customer not found');
    const own = this.ownBusiness(actor);
    if (!actor.isPlatformAdmin && asked !== null && asked !== own) throw new NotFoundException('Customer not found');
    const customerId = actor.isPlatformAdmin ? (asked as string | null) : own;
    if (!actor.isPlatformAdmin && !customerId) throw new ForbiddenException({ code: 'NO_BUSINESS', message: 'A security policy belongs to a customer.' });
    if (!this.mayConfigure(actor, customerId)) {
      throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: 'Creating a security policy needs access to every device of the customer.' });
    }
    const customer = customerId ? await this.prisma.customer.findUnique({ where: { id: customerId }, select: { id: true, tenantId: true } }) : null;
    if (customerId && !customer) throw new NotFoundException('Customer not found');

    // Validation. The mode is audit; nothing else can be asked for (owner decision D3).
    if (body.mode !== undefined && body.mode !== 'audit') {
      throw new BadRequestException({ code: 'MODE_NOT_AVAILABLE', message: 'Security policies run in audit mode only: they report, and change nothing on a device. Enforcement is not available.' });
    }
    const name = cleanName(body.name);
    if (!name) throw new BadRequestException({ code: 'BAD_NAME', message: 'A policy name is 3–80 characters on one line.' });
    const doc = revisionOrThrow(body.document);
    const reason = reasonOrThrow(body.reason);
    const taken = await this.prisma.securityPolicy.findFirst({ where: { customerId, name: { equals: name, mode: 'insensitive' } }, select: { id: true } });
    if (taken) throw new ConflictException({ code: 'POLICY_NAME_TAKEN', message: `There is already a policy called "${name}" here.` });

    assertFresh(freshMethod, { action: 'security.policy', message: 'A security policy decides what every device it is assigned to is judged against. Confirm it is you.' });

    const policyId = newId(), revisionId = newId();
    const digest = digestOf(doc);
    await this.audit.logOrFail({
      action: 'SECURITY_POLICY_CREATED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: customer?.tenantId ?? undefined, customerId: customerId ?? undefined,
      resource: 'security_policy', resourceId: policyId,
      meta: { policyId, revisionId, revision: 1, digest, settings: doc.settings.length, global: customerId === null, mode: 'audit', hasReason: true },
    });
    try {
      await this.prisma.$transaction([
        this.prisma.securityPolicy.create({ data: { id: policyId, tenantId: customer?.tenantId ?? null, customerId, name, mode: 'audit', createdById: actor.userId } }),
        this.prisma.securityPolicyRevision.create({ data: { id: revisionId, policyId, number: 1, document: doc as unknown as Prisma.InputJsonValue, digest, reason, createdById: actor.userId } }),
      ]);
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
        throw new ConflictException({ code: 'POLICY_NAME_TAKEN', message: `There is already a policy called "${name}" here.` });
      }
      throw e;
    }
    return this.get(actor, policyId);
  }

  async revise(actor: ActorContext, id: string, raw: unknown, freshMethod: string | null) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const p = await this.policyToConfigure(actor, id);
    const body = bodyOf(raw);
    const doc = revisionOrThrow(body.document);
    const reason = reasonOrThrow(body.reason);
    const prev = (await this.latest([p.id])).get(p.id);
    const digest = digestOf(doc);
    if (prev && prev.digest === digest) throw new ConflictException({ code: 'REVISION_UNCHANGED', message: 'This revision says exactly what the current one says.' });

    assertFresh(freshMethod, { action: 'security.policy', message: 'A new revision changes what every device the policy is assigned to is judged against. Confirm it is you.' });

    const revisionId = newId();
    const number = (prev?.number ?? 0) + 1;
    await this.audit.logOrFail({
      action: 'SECURITY_POLICY_REVISED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: p.tenantId ?? undefined, customerId: p.customerId ?? undefined,
      resource: 'security_policy', resourceId: p.id,
      meta: { policyId: p.id, revisionId, revision: number, digest, previousDigest: prev?.digest ?? null, settings: doc.settings.length, hasReason: true },
    });
    try {
      await this.prisma.securityPolicyRevision.create({ data: { id: revisionId, policyId: p.id, number, document: doc as unknown as Prisma.InputJsonValue, digest, reason, createdById: actor.userId } });
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
        throw new ConflictException({ code: 'REVISION_RACE', message: 'Someone saved another revision at the same moment. Reload and try again.' });
      }
      throw e;
    }
    return this.get(actor, p.id);
  }

  // ── Assign, unassign ──────────────────────────────────────────────────────

  async assign(actor: ActorContext, id: string, raw: unknown, freshMethod: string | null) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const p = await this.policyToConfigure(actor, id);
    const body = bodyOf(raw);
    const kind = (ASSIGNMENT_SCOPES as readonly unknown[]).includes(body.scope) ? (body.scope as AssignmentScope) : null;
    if (!kind) throw new BadRequestException({ code: 'BAD_SCOPE', message: `scope must be one of: ${ASSIGNMENT_SCOPES.join(', ')}.` });
    if (body.exclude !== undefined && typeof body.exclude !== 'boolean') throw new BadRequestException({ code: 'BAD_EXCLUDE', message: 'exclude is true or false.' });
    const exclude = body.exclude === true;

    // The business the assignment is in: a business's policy only in its own; a global policy anywhere (a Platform Admin's).
    let customerId: string | null;
    if (p.customerId) {
      if (kind === 'global') throw new BadRequestException({ code: 'BAD_SCOPE', message: 'A customer\'s policy is assigned inside that customer. Only a global policy is assigned to every device.' });
      if (body.customerId !== undefined && body.customerId !== null && body.customerId !== p.customerId) throw new NotFoundException('Customer not found');
      customerId = p.customerId;
    } else if (kind === 'global') {
      customerId = null;
    } else {
      const c = body.customerId === undefined || body.customerId === null || body.customerId === '' ? null : body.customerId;
      if (c !== null && (typeof c !== 'string' || !ID_RE.test(c))) throw new NotFoundException('Customer not found');
      if (c === null && kind !== 'os' && kind !== 'deviceType') throw new BadRequestException({ code: 'CUSTOMER_REQUIRED', message: 'Name the customer this assignment is in.' });
      customerId = c as string | null;
    }
    if (!this.mayConfigure(actor, customerId)) {
      throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: 'Assigning a security policy needs access to every device of the customer.' });
    }
    const customer = customerId ? await this.prisma.customer.findUnique({ where: { id: customerId }, select: { id: true, tenantId: true } }) : null;
    if (customerId && !customer) throw new NotFoundException('Customer not found');

    // The target, inside that business.
    const target = { siteId: null as string | null, groupId: null as string | null, endpointId: null as string | null, value: null as string | null };
    const idIn = (v: unknown, what: string) => { if (typeof v !== 'string' || !ID_RE.test(v)) throw new NotFoundException(`${what} not found`); return v; };
    if (kind === 'site') {
      const siteId = idIn(body.siteId, 'Site');
      if (!(await this.prisma.site.findFirst({ where: { id: siteId, customerId: customerId! }, select: { id: true } }))) throw new NotFoundException('Site not found');
      target.siteId = siteId;
    } else if (kind === 'group') {
      target.groupId = (await this.groups.groupForPolicy(customerId!, body.groupId)).id;
    } else if (kind === 'endpoint') {
      const endpointId = idIn(body.endpointId, 'Device');
      const ep = await this.prisma.endpoint.findFirst({
        where: { AND: [this.acl.endpointVisibilityWhere(actor, customerId), this.acl.endpointRestrictionWhere(actor, CAP.SECURITY_CONFIGURE), { id: endpointId, customerId: customerId! }] },
        select: { id: true },
      });
      if (!ep) throw new NotFoundException('Device not found');
      target.endpointId = ep.id;
    } else if (kind === 'os') {
      if (!(OS_VALUES as readonly unknown[]).includes(body.value)) throw new BadRequestException({ code: 'BAD_VALUE', message: `value must be one of: ${OS_VALUES.join(', ')}.` });
      target.value = body.value as string;
    } else if (kind === 'deviceType') {
      if (!(DEVICE_TYPES as readonly unknown[]).includes(body.value)) throw new BadRequestException({ code: 'BAD_VALUE', message: `value must be one of: ${DEVICE_TYPES.join(', ')}.` });
      target.value = body.value as string;
    }
    const existing = await this.prisma.securityPolicyAssignment.findFirst({ where: { policyId: p.id, scopeKind: kind, customerId, ...target, endedAt: null }, select: { id: true, exclude: true } });
    if (existing) throw new ConflictException({ code: 'ASSIGNMENT_EXISTS', message: existing.exclude ? 'This policy is already excluded here. Remove the exclusion first.' : 'This policy is already assigned here. Remove that assignment first.' });

    assertFresh(freshMethod, { action: 'security.policy', message: exclude ? 'An exclusion changes which devices this security policy judges. Confirm it is you.' : 'An assignment decides which devices this security policy judges. Confirm it is you.' });

    const assignmentId = newId();
    await this.audit.logOrFail({
      action: 'SECURITY_POLICY_ASSIGNED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: customer?.tenantId ?? undefined, customerId: customerId ?? undefined,
      resource: 'security_policy', resourceId: p.id,
      meta: { policyId: p.id, assignmentId, scope: kind, ...target, exclude },
    });
    try {
      await this.prisma.securityPolicyAssignment.create({
        data: { id: assignmentId, policyId: p.id, tenantId: customer?.tenantId ?? null, customerId, scopeKind: kind, ...target, exclude, createdById: actor.userId },
      });
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
        throw new ConflictException({ code: 'ASSIGNMENT_EXISTS', message: 'This policy was assigned here at the same moment.' });
      }
      throw e;
    }
    return this.get(actor, p.id);
  }

  /** End one assignment. security:configure and the same reach; never a fresh confirmation. */
  async unassign(actor: ActorContext, assignmentId: string) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    if (!ID_RE.test(assignmentId)) throw new NotFoundException('Assignment not found');
    const a = await this.prisma.securityPolicyAssignment.findUnique({ where: { id: assignmentId }, include: { policy: { select: { id: true, customerId: true } } } });
    if (!a) throw new NotFoundException('Assignment not found');
    if (!actor.isPlatformAdmin && a.customerId !== this.ownBusiness(actor)) throw new NotFoundException('Assignment not found');
    if (!this.mayConfigure(actor, a.customerId)) throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: 'Removing an assignment needs access to every device of the customer.' });
    if (a.endedAt) throw new ConflictException({ code: 'ASSIGNMENT_ENDED', message: 'This assignment has already been removed.' });
    if (!(await this.end(a, actor))) throw new ConflictException({ code: 'ASSIGNMENT_ENDED', message: 'This assignment was removed by someone else.' });
    return this.get(actor, a.policyId);
  }

  private async end(a: SecurityPolicyAssignment, by: ActorContext): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      const u = await tx.securityPolicyAssignment.updateMany({ where: { id: a.id, endedAt: null }, data: { endedAt: new Date(), endedById: by.userId } });
      if (!u.count) return false;
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'SECURITY_POLICY_UNASSIGNED', actorId: by.userId, actorIp: by.ip, tenantId: a.tenantId ?? undefined, customerId: a.customerId ?? undefined,
          resource: 'security_policy', resourceId: a.policyId,
          meta: { policyId: a.policyId, assignmentId: a.id, scope: a.scopeKind, siteId: a.siteId, groupId: a.groupId, endpointId: a.endpointId, value: a.value, exclude: a.exclude },
        }),
      });
      return true;
    });
  }

  // ── Reads ─────────────────────────────────────────────────────────────────

  /** The settable controls, the templates and the closed lists the editor offers. */
  catalog() {
    return {
      modes: POLICY_MODES, scopes: ASSIGNMENT_SCOPES, osValues: OS_VALUES, deviceTypes: DEVICE_TYPES, settingValues: SETTING_VALUES, schema: REVISION_SCHEMA,
      // 0.128 (§121): who manages each control, as a policy may say, and how the device is read for it.
      authoritySettings: AUTHORITY_SETTINGS, defaultAuthority: DEFAULT_AUTHORITY,
      controls: settableControls().map((c) => ({
        id: c.id, platform: c.platform, category: c.category, severity: c.severity, critical: c.critical, title: c.title, why: c.why,
        authorityDetected: !!c.authority && c.authority.sources.length > 0, authorityUndetectable: c.authority?.undetectable ?? null,
      })),
      templates: POLICY_TEMPLATES.map((t) => ({ ...t, settings: [...t.settings] })),
    };
  }

  private async names(ids: { users?: string[]; customers?: string[]; sites?: string[]; groups?: string[]; endpoints?: string[] }, visible: Prisma.EndpointWhereInput) {
    const u = [...new Set(ids.users ?? [])], c = [...new Set(ids.customers ?? [])], s = [...new Set(ids.sites ?? [])], g = [...new Set(ids.groups ?? [])], e = [...new Set(ids.endpoints ?? [])];
    const [users, custs, sites, groups, eps] = await Promise.all([
      u.length ? this.prisma.user.findMany({ where: { id: { in: u } }, select: { id: true, email: true, firstName: true, lastName: true } }) : [],
      c.length ? this.prisma.customer.findMany({ where: { id: { in: c } }, select: { id: true, name: true } }) : [],
      s.length ? this.prisma.site.findMany({ where: { id: { in: s } }, select: { id: true, name: true } }) : [],
      g.length ? this.prisma.endpointGroup.findMany({ where: { id: { in: g } }, select: { id: true, name: true } }) : [],
      // A device's name only when this reader can see it with security:view.
      e.length ? this.prisma.endpoint.findMany({ where: { AND: [visible, { id: { in: e } }] }, select: { id: true, name: true, hostname: true } }) : [],
    ]);
    return {
      user: new Map(users.map((x) => [x.id, [x.firstName, x.lastName].filter(Boolean).join(' ') || x.email])),
      customer: new Map(custs.map((x) => [x.id, x.name])),
      site: new Map(sites.map((x) => [x.id, x.name])),
      group: new Map(groups.map((x) => [x.id, x.name])),
      endpoint: new Map(eps.map((x) => [x.id, x.hostname || x.name])),
    };
  }

  private targetName(a: Pick<SecurityPolicyAssignment, 'scopeKind' | 'customerId' | 'siteId' | 'groupId' | 'endpointId' | 'value'>, n: Awaited<ReturnType<SecurityPoliciesService['names']>>): string {
    const inCustomer = a.customerId ? ` in ${n.customer.get(a.customerId) ?? 'a customer'}` : ' in every customer';
    switch (a.scopeKind) {
      case 'global': return 'Every device';
      case 'customer': return n.customer.get(a.customerId ?? '') ?? 'A customer';
      case 'site': return `Site ${n.site.get(a.siteId ?? '') ?? '(removed)'}`;
      case 'group': return `Group ${n.group.get(a.groupId ?? '') ?? '(removed)'}`;
      case 'endpoint': return n.endpoint.get(a.endpointId ?? '') ?? 'A device you cannot see';
      case 'os': return `${OS_LABEL[a.value ?? ''] ?? a.value} devices${inCustomer}`;
      case 'deviceType': return `${TYPE_LABEL[a.value ?? ''] ?? a.value} devices${inCustomer}`;
      default: return a.scopeKind;
    }
  }

  /** The policies this reader may see (their business's and the global ones), each with its latest revision and open assignments counted. */
  async list(actor: ActorContext, q: Record<string, unknown>) {
    const s = await this.center.scope(actor, parseCenterQuery(q));
    const business = s.customer?.id ?? null;
    const policies = await this.prisma.securityPolicy.findMany({ where: this.policyWhere(actor, business), orderBy: [{ name: 'asc' }, { id: 'asc' }], take: 500 });
    const ids = policies.map((p) => p.id);
    const [latest, counts] = await Promise.all([
      this.latest(ids),
      ids.length
        ? this.prisma.securityPolicyAssignment.groupBy({ by: ['policyId', 'exclude'], where: { AND: [{ policyId: { in: ids }, endedAt: null }, this.assignmentWhere(actor, business)] }, _count: { _all: true } })
        : Promise.resolve([] as { policyId: string; exclude: boolean; _count: { _all: number } }[]),
    ]);
    const n = await this.names({ customers: policies.map((p) => p.customerId).filter((x): x is string => !!x) }, s.where);
    return {
      customer: s.customer,
      canCreate: this.mayConfigure(actor, business ?? (actor.isPlatformAdmin ? null : this.ownBusiness(actor))),
      canCreateGlobal: actor.isPlatformAdmin,
      policies: policies.map((p) => {
        const r = latest.get(p.id);
        const doc = r ? parseRevision(r.document) : null;
        return {
          id: p.id, name: p.name, mode: p.mode, global: p.customerId === null,
          customer: p.customerId ? { id: p.customerId, name: n.customer.get(p.customerId) ?? '—' } : null,
          revision: r?.number ?? 0, digest: r?.digest ?? null, updatedAt: (r?.createdAt ?? p.createdAt).toISOString(),
          settings: doc?.ok ? doc.doc.settings.length : 0,
          assignments: counts.filter((c) => c.policyId === p.id && !c.exclude).reduce((a, c) => a + c._count._all, 0),
          exclusions: counts.filter((c) => c.policyId === p.id && c.exclude).reduce((a, c) => a + c._count._all, 0),
          canConfigure: this.mayConfigure(actor, p.customerId),
        };
      }),
    };
  }

  /** One policy: every revision (newest first), the latest document, and its assignments this reader may see. */
  async get(actor: ActorContext, id: string) {
    const s = await this.center.scope(actor, { customerId: null, siteId: null });
    if (!ID_RE.test(id)) throw new NotFoundException('Policy not found');
    const business = actor.isPlatformAdmin ? null : this.ownBusiness(actor);
    const p = await this.prisma.securityPolicy.findFirst({ where: { AND: [{ id }, this.policyWhere(actor, business)] } });
    if (!p) throw new NotFoundException('Policy not found');
    const [revisions, assignments] = await Promise.all([
      this.prisma.securityPolicyRevision.findMany({ where: { policyId: p.id }, orderBy: { number: 'desc' }, take: 200 }),
      this.prisma.securityPolicyAssignment.findMany({ where: { AND: [{ policyId: p.id }, this.assignmentWhere(actor, business)] }, orderBy: [{ endedAt: { sort: 'desc', nulls: 'first' } }, { createdAt: 'asc' }], take: 500 }),
    ]);
    const n = await this.names({
      users: [...revisions.map((r) => r.createdById), ...assignments.flatMap((a) => [a.createdById, a.endedById ?? ''])].filter(Boolean),
      customers: [p.customerId, ...assignments.map((a) => a.customerId)].filter((x): x is string => !!x),
      sites: assignments.map((a) => a.siteId).filter((x): x is string => !!x),
      groups: assignments.map((a) => a.groupId).filter((x): x is string => !!x),
      endpoints: assignments.map((a) => a.endpointId).filter((x): x is string => !!x),
    }, s.where);
    const current = revisions[0];
    const doc = current ? parseRevision(current.document) : null;
    const canConfigure = this.mayConfigure(actor, p.customerId);
    return {
      id: p.id, name: p.name, mode: p.mode, global: p.customerId === null,
      customer: p.customerId ? { id: p.customerId, name: n.customer.get(p.customerId) ?? '—' } : null,
      createdAt: p.createdAt.toISOString(), canConfigure,
      current: current && doc?.ok ? {
        number: current.number, digest: current.digest, document: doc.doc,
        settings: doc.doc.settings.map((x) => { const c = controlById(x.control)!; return { ...x, authority: x.authority ?? DEFAULT_AUTHORITY, title: c.title, platform: c.platform, category: c.category, severity: c.severity }; }),
      } : null,
      revisions: revisions.map((r) => ({ number: r.number, digest: r.digest, reason: r.reason, createdAt: r.createdAt.toISOString(), createdBy: n.user.get(r.createdById) ?? null })),
      assignments: assignments.map((a) => ({
        id: a.id, scopeKind: a.scopeKind, exclude: a.exclude, customerId: a.customerId, siteId: a.siteId, groupId: a.groupId, endpointId: a.endpointId, value: a.value,
        target: this.targetName(a, n),
        createdAt: a.createdAt.toISOString(), createdBy: n.user.get(a.createdById) ?? null,
        endedAt: a.endedAt ? a.endedAt.toISOString() : null, endedBy: a.endedById ? n.user.get(a.endedById) ?? null : null,
        canRemove: !a.endedAt && canConfigure && this.mayConfigure(actor, a.customerId),
      })),
    };
  }

  /** One revision as a JSON document to save and import elsewhere (as a new revision, through the same checks). */
  async exportRevision(actor: ActorContext, id: string, number: string) {
    const p = await this.get(actor, id);
    const n = Number(number);
    if (!Number.isInteger(n) || n < 1) throw new NotFoundException('Revision not found');
    const r = await this.prisma.securityPolicyRevision.findUnique({ where: { policyId_number: { policyId: p.id, number: n } } });
    const doc = r ? parseRevision(r.document) : null;
    if (!r || !doc?.ok) throw new NotFoundException('Revision not found');
    return { format: 'rem0te-security-policy', schema: REVISION_SCHEMA, policy: p.name, revision: r.number, digest: r.digest, document: doc.doc };
  }

  // ── Effective policy and compliance ───────────────────────────────────────

  /** The open assignments and latest revisions that could reach computers of these businesses. */
  private async policyFacts(customerIds: string[]) {
    const assignments = await this.prisma.securityPolicyAssignment.findMany({
      where: { endedAt: null, OR: [{ customerId: { in: customerIds } }, { customerId: null }] },
      take: ASSIGNMENT_READ_MAX,
    });
    const policyIds = [...new Set(assignments.map((a) => a.policyId))];
    const [rows, latest] = await Promise.all([
      policyIds.length ? this.prisma.securityPolicy.findMany({ where: { id: { in: policyIds } }, select: { id: true, name: true, customerId: true } }) : [],
      this.latest(policyIds),
    ]);
    const policies: PolicyFacts[] = [];
    for (const p of rows) {
      const r = latest.get(p.id);
      const doc = r ? parseRevision(r.document) : null;
      // A revision that no longer parses (a control left the catalog) contributes nothing, rather than part of itself.
      if (r && doc?.ok) policies.push({ id: p.id, name: p.name, customerId: p.customerId, revision: r.number, digest: r.digest, settings: doc.doc.settings });
    }
    const facts: AssignmentFacts[] = assignments.map((a) => ({ id: a.id, policyId: a.policyId, scopeKind: a.scopeKind, customerId: a.customerId, siteId: a.siteId, groupId: a.groupId, endpointId: a.endpointId, value: a.value, exclude: a.exclude }));
    return { policies, assignments: facts, groupIds: [...new Set(assignments.map((a) => a.groupId).filter((x): x is string => !!x))] };
  }

  /** Findings of these computers for these controls, with whether an exception holds on each current failure. */
  private async findingFacts(endpointIds: string[], controlIds: string[], now: number) {
    const out = new Map<string, FindingFacts>();
    if (!endpointIds.length || !controlIds.length) return out;
    const rows = await this.prisma.endpointSecurityFinding.findMany({
      where: { endpointId: { in: endpointIds }, controlId: { in: controlIds } },
      select: { id: true, endpointId: true, customerId: true, controlId: true, status: true, fingerprint: true, checkedAt: true, authority: true, authorityCheckedAt: true },
    });
    const fails = rows.filter((r) => { const c = controlById(r.controlId); return !!c && effectiveStatus(c, r.status, r.checkedAt, now) === 'fail'; });
    const held = await this.exceptions.holdingFor(fails, now);
    for (const r of rows) {
      const c = controlById(r.controlId);
      out.set(`${r.endpointId}|${r.controlId}`, {
        status: r.status, checkedAt: r.checkedAt.getTime(), excepted: held.has(r.id),
        // 0.128: who manages it, as it reads now (stale is unknown).
        authority: c ? effectiveAuthority(c, r.authority, r.authorityCheckedAt, now) : 'unknown',
      });
    }
    return out;
  }

  /**
   * 0.128 (§121): each control of an effective policy judged on one device,
   * with the policy's authority setting applied (policies.ts
   * authorityCompliance): the compliance, who manages it and any conflict
   * with another authority, flagged and never fought.
   */
  private judgeControls(deviceId: string, os: OsValue | null, eff: EffectivePolicy, findings: Map<string, FindingFacts>, now: number): Map<string, AuthorityJudgement> {
    return new Map(eff.settings.map((x) => {
      const f = findings.get(`${deviceId}|${x.controlId}`) ?? null;
      return [x.controlId, authorityCompliance(controlCompliance(x, f, os, now), x, f?.authority ?? null)];
    }));
  }

  /** 0.128: each device's newest drift row with a change (one per device and policy), for "changed from … on …". */
  private async lastChanges(endpointIds: string[], policyIds: string[]) {
    const out = new Map<string, { from: string; to: string; at: string }>();
    if (!endpointIds.length || !policyIds.length) return out;
    const rows = await this.prisma.securityPolicyDrift.findMany({
      where: { endpointId: { in: endpointIds }, policyId: { in: policyIds }, fromState: { not: null } },
      orderBy: [{ endpointId: 'asc' }, { policyId: 'asc' }, { at: 'desc' }], distinct: ['endpointId', 'policyId'],
      select: { endpointId: true, policyId: true, fromState: true, toState: true, at: true },
    });
    for (const r of rows) out.set(`${r.endpointId}|${r.policyId}`, { from: r.fromState!, to: r.toState, at: r.at.toISOString() });
    return out;
  }

  /**
   * 0.128 (sec.policy-drift, §121): each policy's state on one computer now,
   * for SecurityPolicyDriftService, the one writer of drift rows. No reader:
   * it is called only by the score sweep, and returns nothing to anyone. A
   * pooled computer (no business) has none.
   */
  async policyStates(endpointId: string, now = Date.now()): Promise<{ tenantId: string; customerId: string; states: Map<string, { state: DeviceCompliance; revision: number }> } | null> {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { id: true, tenantId: true, customerId: true, siteId: true, platform: true, deviceClass: true } });
    if (!ep?.tenantId || !ep.customerId) return null;
    const { policies, assignments, groupIds } = await this.policyFacts([ep.customerId]);
    const membership = groupIds.length ? await this.groups.snapshot(groupIds, [ep.id]) : null;
    const device = this.deviceFactsOf(ep, membership ? membership.groupsOf(ep.id) : new Set());
    const eff = effectivePolicy(device, policies, assignments);
    const findings = await this.findingFacts([ep.id], eff.settings.map((x) => x.controlId), now);
    const per = this.judgeControls(ep.id, device.os, eff, findings, now);
    const states = new Map(eff.policies.map((p) => [p.id, { state: deviceCompliance(settingsOfPolicy(eff, p.id).map((x) => per.get(x.controlId)!.compliance)), revision: p.revision }]));
    return { tenantId: ep.tenantId, customerId: ep.customerId, states };
  }

  private deviceFactsOf(e: { id: string; customerId: string | null; siteId: string | null; platform: string | null; deviceClass: string }, groupIds: ReadonlySet<string>): DeviceFacts {
    return { id: e.id, customerId: e.customerId, siteId: e.siteId, groupIds, os: assessedPlatform(e.platform) as OsValue | null, deviceType: deviceTypeOf(e.deviceClass) };
  }

  /** The effective policy on one device, with each control's compliance and the reason. security:view, through the Center's scope. */
  async effective(actor: ActorContext, endpointId: string, now = Date.now()) {
    const s = await this.center.scope(actor, { customerId: null, siteId: null });
    if (!ID_RE.test(endpointId)) throw new NotFoundException('Device not found');
    const ep = await this.prisma.endpoint.findFirst({
      where: { AND: [s.where, { id: endpointId }] },
      select: { id: true, name: true, hostname: true, customerId: true, siteId: true, platform: true, deviceClass: true },
    });
    if (!ep || !ep.customerId) throw new NotFoundException('Device not found');
    const { policies, assignments, groupIds } = await this.policyFacts([ep.customerId]);
    const membership = groupIds.length ? await this.groups.snapshot(groupIds, [ep.id]) : null;
    const device = this.deviceFactsOf(ep, membership ? membership.groupsOf(ep.id) : new Set());
    const eff = effectivePolicy(device, policies, assignments);
    const findings = await this.findingFacts([ep.id], eff.settings.map((x) => x.controlId), now);
    const per = this.judgeControls(ep.id, device.os, eff, findings, now);
    const settings = eff.settings.map((x) => {
      const c = controlById(x.controlId)!;
      const j = per.get(x.controlId)!;
      return {
        controlId: x.controlId, title: c.title, platform: c.platform, category: c.category, severity: c.severity,
        state: x.state, value: x.value, reason: x.reason,
        compliance: j.compliance,
        // 0.128 (§121): the policy's authority setting, who manages it on the device, and a conflict flagged (never fought).
        authoritySetting: x.authority, authority: j.authority, external: j.external, authorityConflict: j.conflict,
        candidates: x.candidates.map((k) => ({ policyId: k.policyId, policyName: k.policyName, revision: k.revision, assignmentId: k.assignmentId, scopeKind: k.scopeKind, scope: SCOPE_WORDS[k.scopeKind], value: k.value, authority: k.authority, outcome: k.outcome })),
      };
    });
    const changes = await this.lastChanges([ep.id], eff.policies.map((p) => p.id));
    return {
      device: { id: ep.id, name: ep.hostname || ep.name, os: device.os, deviceType: device.deviceType },
      state: deviceCompliance(settings.map((x) => x.compliance)),
      policies: eff.policies.map((p) => ({
        ...p, state: deviceCompliance(settingsOfPolicy(eff, p.id).map((x) => settings.find((y) => y.controlId === x.controlId)!.compliance)),
        // 0.128 (§121): the last change of this policy's state here (history only).
        lastChange: changes.get(`${ep.id}|${p.id}`) ?? null,
      })),
      ignored: settings.filter((x) => x.compliance === 'external_ignored').length,
      authorityConflicts: settings.filter((x) => x.authorityConflict).length,
      excluded: eff.excluded.map((x) => ({ ...x, scope: SCOPE_WORDS[x.scopeKind] })),
      otherPlatform: eff.otherPlatform,
      settings,
      mode: 'audit' as const,
    };
  }

  /**
   * Per policy, how many devices in this view are compliant, not compliant,
   * unknown, excepted, in conflict or have nothing required of them by it,
   * and the same for every policy together. With `policyId`, also that
   * policy's devices, worst first (at most 200).
   */
  async compliance(actor: ActorContext, q: Record<string, unknown>, now = Date.now()) {
    const s = await this.center.scope(actor, parseCenterQuery(q));
    const policyId = typeof q.policyId === 'string' && q.policyId ? q.policyId : null;
    if (policyId !== null && !ID_RE.test(policyId)) throw new BadRequestException({ code: 'BAD_ID', message: 'policyId is not an id.' });
    const devices = await this.prisma.endpoint.findMany({
      where: s.where, select: { id: true, name: true, hostname: true, customerId: true, siteId: true, platform: true, deviceClass: true },
      orderBy: { id: 'asc' }, take: ROLLUP_MAX_DEVICES + 1,
    });
    if (devices.length > ROLLUP_MAX_DEVICES) throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `More than ${ROLLUP_MAX_DEVICES} devices in this view. Pick a customer.` });
    const business = s.customer?.id ?? null;
    const visiblePolicies = await this.prisma.securityPolicy.findMany({ where: this.policyWhere(actor, business), select: { id: true, name: true, customerId: true }, orderBy: [{ name: 'asc' }, { id: 'asc' }], take: 500 });
    const visibleIds = new Set(visiblePolicies.map((p) => p.id));
    if (policyId && !visibleIds.has(policyId)) throw new NotFoundException('Policy not found');

    const customerIds = [...new Set(devices.map((d) => d.customerId).filter((x): x is string => !!x))];
    const { policies, assignments, groupIds } = await this.policyFacts(customerIds);
    const membership = groupIds.length ? await this.groups.snapshot(groupIds, devices.map((d) => d.id)) : null;
    const effs = devices.map((d) => {
      const device = this.deviceFactsOf(d, membership ? membership.groupsOf(d.id) : new Set());
      return { d, device, eff: effectivePolicy(device, policies, assignments) };
    });
    const controlIds = [...new Set(effs.flatMap((x) => x.eff.settings.map((y) => y.controlId)))];
    const findings = await this.findingFacts(devices.map((d) => d.id), controlIds, now);
    const judged = effs.map(({ d, device, eff }) => {
      const per = this.judgeControls(d.id, device.os, eff, findings, now);
      const byPolicy = new Map<string, DeviceCompliance>(eff.policies.map((p) => [p.id, deviceCompliance(settingsOfPolicy(eff, p.id).map((x) => per.get(x.controlId)!.compliance))]));
      // 0.128: per policy, controls left out because another authority manages them, and conflicts with another authority (counted apart).
      const apart = new Map(eff.policies.map((p) => {
        const js = settingsOfPolicy(eff, p.id).map((x) => per.get(x.controlId)!);
        return [p.id, { ignored: js.filter((j) => j.compliance === 'external_ignored').length, conflicts: js.filter((j) => j.conflict).length }];
      }));
      // A policy every setting of which a more specific one overrode here still covers the device: nothing of it is required here.
      return { d, overall: deviceCompliance([...per.values()].map((j) => j.compliance)), byPolicy, apart, covered: eff.policies.length > 0 };
    });
    const rank = (x: DeviceCompliance) => DEVICE_COMPLIANCE.indexOf(x);
    const out = {
      customer: s.customer, site: s.site, devices: devices.length, mode: 'audit' as const,
      overall: tally(judged.filter((j) => j.covered).map((j) => j.overall)),
      uncovered: judged.filter((j) => !j.covered).length,
      policies: visiblePolicies.map((p) => {
        const on = judged.filter((j) => j.byPolicy.has(p.id));
        return {
          id: p.id, name: p.name, global: p.customerId === null, devices: tally(on.map((j) => j.byPolicy.get(p.id)!)),
          // 0.128: devices with a control left out for another authority, and with a conflict with one. Never counted as compliant.
          externalIgnored: on.filter((j) => (j.apart.get(p.id)?.ignored ?? 0) > 0).length,
          authorityConflicts: on.filter((j) => (j.apart.get(p.id)?.conflicts ?? 0) > 0).length,
        };
      }),
      policyDevices: null as null | { id: string; name: string; state: DeviceCompliance; ignored: number; authorityConflicts: number; lastChange: { from: string; to: string; at: string } | null }[],
    };
    if (policyId) {
      const rows = judged.filter((j) => j.byPolicy.has(policyId))
        .map((j) => ({ id: j.d.id, name: j.d.hostname || j.d.name, state: j.byPolicy.get(policyId)!, ignored: j.apart.get(policyId)?.ignored ?? 0, authorityConflicts: j.apart.get(policyId)?.conflicts ?? 0 }))
        .sort((a, b) => rank(a.state) - rank(b.state) || a.name.localeCompare(b.name)).slice(0, POLICY_DEVICES_MAX);
      const changes = await this.lastChanges(rows.map((r) => r.id), [policyId]);
      out.policyDevices = rows.map((r) => ({ ...r, lastChange: changes.get(`${r.id}|${policyId}`) ?? null }));
    }
    return out;
  }
}

const OS_LABEL: Record<string, string> = { windows: 'Windows', macos: 'macOS', linux: 'Linux' };
const TYPE_LABEL: Record<string, string> = {
  workstation: 'Workstation', server: 'Server', domain_controller: 'Domain controller', hypervisor: 'Hypervisor', backup_server: 'Backup server', rmm_host: 'RMM host',
};
