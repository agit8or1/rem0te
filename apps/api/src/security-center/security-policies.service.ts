import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma, type SecurityPolicy, type SecurityPolicyAssignment } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { GroupMembershipService } from '../group-policy/membership.service';
import { controlById, detectAuthority, effectiveAuthority, effectiveStatus } from './controls';
import { assessedPlatform } from './posix-facts';
import {
  ASSIGNMENT_SCOPES, AUTHORITY_SETTINGS, STORAGE_CHOICE, STORAGE_CHOICE_MODE, DEFAULT_AUTHORITY, DEVICE_COMPLIANCE, DEVICE_TYPES, OS_VALUES, POLICY_MODES, REVISION_PROBLEM_TEXT, REVISION_SCHEMA, SCOPE_WORDS, SETTING_VALUES,
  assignmentApplies, authorityCompliance, cleanName, cleanReason, controlCompliance, deviceCompliance, deviceTypeOf, digestOf, effectivePolicy, parseRevision, settableControls, settingsOfPolicy, tally,
  type AssignmentFacts, type AssignmentScope, type AuthorityJudgement, type DeviceCompliance, type DeviceFacts, type EffectivePolicy, type FindingFacts, type OsValue, type PolicyFacts,
  type RevisionDoc,
} from './policies';
import { POLICY_TEMPLATES } from './policy-templates';
import { Schedule, scheduleInstant } from '../common/schedule';
import { PHASE_WORDS, SCHEDULE_PROBLEM_TEXT, assignmentPhase, assignmentsInForce, checkSchedule, scheduleDue, type ScheduledFacts } from './policy-schedule';
import { NO_SIGNALS, signalNote, withSignals, type Signals } from './authority-signals';
import { readManagementSignals } from './management-signals';
import { SecurityComplianceService, ROLLUP_MAX_DEVICES, parseCenterQuery } from './security-compliance.service';
import { SecurityExceptionsService } from './security-exceptions.service';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
/** Open assignments read for one decision. Far above any real customer's. */
const ASSIGNMENT_READ_MAX = 5000;
/** Devices listed under one policy's compliance, worst first. */
export const POLICY_DEVICES_MAX = 200;
/** 0.142: scheduled starts and expiries the sweep records in one pass, each. */
export const SCHEDULE_PASS_MAX = 500;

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
/** 0.142: a schedule field, `{ local, timeZone }` (common/schedule.ts), or absent. */
function instantOrThrow(v: unknown, field: string): number | null {
  if (v === undefined || v === null || v === '') return null;
  const p = Schedule.safeParse(v);
  if (!p.success) throw new BadRequestException({ code: 'BAD_SCHEDULE', message: `${field} is { local: "YYYY-MM-DDTHH:MM", timeZone } or absent.` });
  return scheduleInstant(p.data).getTime();
}
/** 0.142: an assignment row's schedule facts, as epoch milliseconds. */
const scheduled = (a: { startsAt: Date | null; endsAt: Date | null; endedAt: Date | null; endReason: string | null }): ScheduledFacts => ({
  startsAt: a.startsAt ? a.startsAt.getTime() : null, endsAt: a.endsAt ? a.endsAt.getTime() : null, endedAt: a.endedAt ? a.endedAt.getTime() : null, endReason: a.endReason,
});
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
    // 0.142 (sec.policy-schedule): an optional start and end, bounded (policy-schedule.ts checkSchedule; 0131 CHECKs the same).
    const now = Date.now();
    const sched = checkSchedule({ startsAt: instantOrThrow(body.startsAt, 'startsAt'), endsAt: instantOrThrow(body.endsAt, 'endsAt') }, now);
    if (!sched.ok) throw new BadRequestException({ code: 'BAD_SCHEDULE', message: SCHEDULE_PROBLEM_TEXT[sched.problem] });
    const schedule = { startsAt: sched.startsAt === null ? null : new Date(sched.startsAt), endsAt: sched.endsAt === null ? null : new Date(sched.endsAt) };
    const existing = await this.prisma.securityPolicyAssignment.findFirst({ where: { policyId: p.id, scopeKind: kind, customerId, ...target, endedAt: null }, select: { id: true, exclude: true } });
    if (existing) throw new ConflictException({ code: 'ASSIGNMENT_EXISTS', message: existing.exclude ? 'This policy is already excluded here. Remove the exclusion first.' : 'This policy is already assigned here. Remove that assignment first.' });

    assertFresh(freshMethod, { action: 'security.policy', message: exclude ? 'An exclusion changes which devices this security policy judges. Confirm it is you.' : 'An assignment decides which devices this security policy judges. Confirm it is you.' });

    const assignmentId = newId();
    await this.audit.logOrFail({
      action: 'SECURITY_POLICY_ASSIGNED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: customer?.tenantId ?? undefined, customerId: customerId ?? undefined,
      resource: 'security_policy', resourceId: p.id,
      meta: { policyId: p.id, assignmentId, scope: kind, ...target, exclude, startsAt: schedule.startsAt?.toISOString() ?? null, endsAt: schedule.endsAt?.toISOString() ?? null },
    });
    try {
      await this.prisma.securityPolicyAssignment.create({
        data: {
          id: assignmentId, policyId: p.id, tenantId: customer?.tenantId ?? null, customerId, scopeKind: kind, ...target, exclude, createdById: actor.userId,
          // 0.142: createdAt is the same moment the schedule was checked against; an unscheduled assignment started then.
          createdAt: new Date(now), ...schedule, startedAt: schedule.startsAt ? null : new Date(now),
        },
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
    if (a.endedAt) throw new ConflictException({ code: 'ASSIGNMENT_ENDED', message: a.endReason === 'expired' ? 'This assignment has already expired.' : 'This assignment has already been removed.' });
    if (assignmentPhase(scheduled(a), Date.now()) === 'expired') throw new ConflictException({ code: 'ASSIGNMENT_ENDED', message: 'This assignment has already expired.' });
    if (!(await this.end(a, actor))) throw new ConflictException({ code: 'ASSIGNMENT_ENDED', message: 'This assignment was removed by someone else.' });
    return this.get(actor, a.policyId);
  }

  private async end(a: SecurityPolicyAssignment, by: ActorContext): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      const u = await tx.securityPolicyAssignment.updateMany({ where: { id: a.id, endedAt: null }, data: { endedAt: new Date(), endedById: by.userId, endReason: 'removed' } });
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

  // ── The schedule (0.142, sec.policy-schedule, §134) ──────────────────────

  /**
   * One pass of the schedule sweep (SecurityPolicyScheduleService, the only
   * caller): record the start of every scheduled assignment whose start has
   * come, then end every open one whose end has come (`expired`, at its
   * `endsAt`, by nobody). Each is one conditional write with its audit row
   * in the same transaction, so two sweepers never record a change twice.
   * Whether an assignment counts is decided from its dates on every read
   * (policy-schedule.ts inForce); this records what happened, as history.
   */
  async applySchedule(now = Date.now()): Promise<{ started: number; expired: number }> {
    const at = new Date(now);
    const sel = { id: true, policyId: true, tenantId: true, customerId: true, scopeKind: true, siteId: true, groupId: true, endpointId: true, value: true, exclude: true, startsAt: true, endsAt: true, startedAt: true, endedAt: true, endReason: true } as const;
    const due = [
      ...await this.prisma.securityPolicyAssignment.findMany({ where: { endedAt: null, startedAt: null, startsAt: { lte: at } }, select: sel, orderBy: { startsAt: 'asc' }, take: SCHEDULE_PASS_MAX }),
      ...await this.prisma.securityPolicyAssignment.findMany({ where: { endedAt: null, endsAt: { lte: at } }, select: sel, orderBy: { endsAt: 'asc' }, take: SCHEDULE_PASS_MAX }),
    ];
    let started = 0, expired = 0;
    const done = new Set<string>();
    for (const a of due) {
      // Starts first, then expiries; one assignment is moved once a pass.
      if (done.has(a.id)) continue;
      const step = scheduleDue({ ...scheduled(a), startedAt: a.startedAt ? a.startedAt.getTime() : null }, now);
      if (!step) continue;
      done.add(a.id);
      if (await this.transition(a, step)) { if (step === 'start') started++; else expired++; }
    }
    return { started, expired };
  }

  /** The one write of a scheduled change: conditional on the state read, with its audit row in the same transaction. */
  private async transition(a: Pick<SecurityPolicyAssignment, 'id' | 'policyId' | 'tenantId' | 'customerId' | 'scopeKind' | 'siteId' | 'groupId' | 'endpointId' | 'value' | 'exclude' | 'startsAt' | 'endsAt'>, step: 'start' | 'expire'): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      const args: Prisma.SecurityPolicyAssignmentUpdateManyArgs = step === 'start'
        ? { where: { id: a.id, endedAt: null, startedAt: null, startsAt: a.startsAt! }, data: { startedAt: a.startsAt! } }
        : { where: { id: a.id, endedAt: null, endsAt: a.endsAt! }, data: { endedAt: a.endsAt!, endReason: 'expired' } };
      const u = await tx.securityPolicyAssignment.updateMany(args);
      if (!u.count) return false;
      await tx.activityLog.create({
        data: this.audit.entry({
          action: step === 'start' ? 'SECURITY_POLICY_ASSIGNMENT_STARTED' : 'SECURITY_POLICY_ASSIGNMENT_EXPIRED',
          tenantId: a.tenantId ?? undefined, customerId: a.customerId ?? undefined, resource: 'security_policy', resourceId: a.policyId,
          meta: { policyId: a.policyId, assignmentId: a.id, scope: a.scopeKind, siteId: a.siteId, groupId: a.groupId, endpointId: a.endpointId, value: a.value, exclude: a.exclude, at: (step === 'start' ? a.startsAt! : a.endsAt!).toISOString() },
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
    const now = Date.now();
    const [latest, open] = await Promise.all([
      this.latest(ids),
      ids.length
        ? this.prisma.securityPolicyAssignment.findMany({ where: { AND: [{ policyId: { in: ids }, endedAt: null }, this.assignmentWhere(actor, business)] }, select: { policyId: true, exclude: true, startsAt: true, endsAt: true, endedAt: true, endReason: true }, take: ASSIGNMENT_READ_MAX })
        : Promise.resolve([] as { policyId: string; exclude: boolean; startsAt: Date | null; endsAt: Date | null; endedAt: Date | null; endReason: string | null }[]),
    ]);
    // 0.142: counted by phase as read now; an expired one the sweep has not ended yet counts for nothing.
    const phased = open.map((a) => ({ policyId: a.policyId, exclude: a.exclude, phase: assignmentPhase(scheduled(a), now) }));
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
          assignments: phased.filter((c) => c.policyId === p.id && !c.exclude && c.phase === 'active').length,
          exclusions: phased.filter((c) => c.policyId === p.id && c.exclude && c.phase === 'active').length,
          scheduled: phased.filter((c) => c.policyId === p.id && c.phase === 'scheduled').length,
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
    const now = Date.now();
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
        // 0.142 (sec.policy-schedule): the schedule, when it took effect, why it ended, and its phase as read now.
        startsAt: a.startsAt ? a.startsAt.toISOString() : null, endsAt: a.endsAt ? a.endsAt.toISOString() : null,
        startedAt: a.startedAt ? a.startedAt.toISOString() : null, endReason: a.endReason,
        phase: assignmentPhase(scheduled(a), now), phaseText: PHASE_WORDS[assignmentPhase(scheduled(a), now)],
        canRemove: !a.endedAt && assignmentPhase(scheduled(a), now) !== 'expired' && canConfigure && this.mayConfigure(actor, a.customerId),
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
  private async policyFacts(customerIds: string[], now: number) {
    const open = await this.prisma.securityPolicyAssignment.findMany({
      where: { endedAt: null, OR: [{ customerId: { in: customerIds } }, { customerId: null }] },
      take: ASSIGNMENT_READ_MAX,
    });
    // 0.142 (sec.policy-schedule): only those in force now, from their dates (never waiting on the sweep).
    const withFacts = open.map((a) => ({ a, ...scheduled(a) }));
    const assignments = assignmentsInForce(withFacts, now).map((x) => x.a);
    const upcoming = withFacts.filter((x) => assignmentPhase(x, now) === 'scheduled').map((x) => x.a);
    const policyIds = [...new Set([...assignments, ...upcoming].map((a) => a.policyId))];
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
    const toFacts = (a: SecurityPolicyAssignment): AssignmentFacts => ({ id: a.id, policyId: a.policyId, scopeKind: a.scopeKind, customerId: a.customerId, siteId: a.siteId, groupId: a.groupId, endpointId: a.endpointId, value: a.value, exclude: a.exclude });
    const facts = assignments.map(toFacts);
    return {
      policies, assignments: facts,
      // 0.142: when each assignment in force ends, and those not in force yet, for the effective view.
      endsAt: new Map(assignments.map((a) => [a.id, a.endsAt ? a.endsAt.toISOString() : null])),
      upcoming: upcoming.map((a) => ({ facts: toFacts(a), startsAt: a.startsAt!.toISOString(), endsAt: a.endsAt ? a.endsAt.toISOString() : null })),
      groupIds: [...new Set([...assignments, ...upcoming].map((a) => a.groupId).filter((x): x is string => !!x))],
    };
  }

  /** Findings of these computers for these controls, with whether an exception holds on each current failure. */
  private async findingFacts(endpointIds: string[], controlIds: string[], now: number, signals: Map<string, Signals>) {
    const out = new Map<string, FindingFacts>();
    if (!endpointIds.length || !controlIds.length) return out;
    const rows = await this.prisma.endpointSecurityFinding.findMany({
      where: { endpointId: { in: endpointIds }, controlId: { in: controlIds } },
      select: { id: true, endpointId: true, customerId: true, controlId: true, status: true, fingerprint: true, checkedAt: true, authority: true, authorityCheckedAt: true },
    });
    const fails = rows.filter((r) => { const c = controlById(r.controlId); return !!c && effectiveStatus(c, r.status, r.checkedAt, now) === 'fail'; });
    const held = await this.exceptions.holdingFor(fails, now);
    // 0.267 (§270): a policy-only control (removable storage's modes) is judged here, from each device's newest
    // completed security_baseline, and never stored. No baseline is no finding: unknown, never compliant.
    const policyOnly = controlIds.map((id) => controlById(id)).filter((c): c is NonNullable<typeof c> => !!c?.policyOnly);
    if (policyOnly.length) {
      const runs = await this.prisma.diagnosticRun.findMany({
        where: { endpointId: { in: endpointIds }, key: 'security_baseline', status: 'COMPLETED', completedAt: { not: null } },
        orderBy: [{ endpointId: 'asc' }, { completedAt: 'desc' }], distinct: ['endpointId'], select: { endpointId: true, result: true, completedAt: true },
      });
      for (const run of runs) {
        for (const c of policyOnly) {
          const j = c.judge(run.result, run.completedAt!.toISOString());
          const authority = c.authority ? detectAuthority(c.authority, run.result) : (j.managedBy ?? 'unknown');
          out.set(`${run.endpointId}|${c.id}`, { status: j.status, checkedAt: run.completedAt!.getTime(), excepted: false, authority: withSignals(authority, signals.get(run.endpointId) ?? NO_SIGNALS) });
        }
      }
    }
    for (const r of rows) {
      const c = controlById(r.controlId);
      out.set(`${r.endpointId}|${r.controlId}`, {
        status: r.status, checkedAt: r.checkedAt.getTime(), excepted: held.has(r.id),
        // 0.128: who manages it, as it reads now (stale is unknown); 0.142: none on a device an MDM or ConfigMgr manages is unknown (authority-signals.ts).
        authority: c ? withSignals(effectiveAuthority(c, r.authority, r.authorityCheckedAt, now), signals.get(r.endpointId) ?? NO_SIGNALS) : 'unknown',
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
    const { policies, assignments, groupIds } = await this.policyFacts([ep.customerId], now);
    const membership = groupIds.length ? await this.groups.snapshot(groupIds, [ep.id]) : null;
    const device = this.deviceFactsOf(ep, membership ? membership.groupsOf(ep.id) : new Set());
    const eff = effectivePolicy(device, policies, assignments);
    const findings = await this.findingFacts([ep.id], eff.settings.map((x) => x.controlId), now, await readManagementSignals(this.prisma, [ep.id], now));
    const per = this.judgeControls(ep.id, device.os, eff, findings, now);
    const states = new Map(eff.policies.map((p) => [p.id, { state: deviceCompliance(settingsOfPolicy(eff, p.id).map((x) => per.get(x.controlId)!.compliance)), revision: p.revision }]));
    return { tenantId: ep.tenantId, customerId: ep.customerId, states };
  }

  /**
   * 0.267 (sec.removable-storage, §270): the removable-storage mode the
   * effective security policy requires on one device, and its compliance
   * now; null when no policy here names one, and a conflict said as one.
   * No reader check here: the caller (RemovableStorageService) has scoped the
   * device and decides who may see it. Nothing is applied: a person asks for
   * the mode through windows.storage.removable, as a plan.
   */
  async storageRequirement(endpointId: string, now = Date.now()): Promise<{ state: 'set' | 'conflict'; mode: 'block' | 'read_only' | 'allow' | null; controlId: string | null; policy: { id: string; name: string } | null; compliance: string; reason: string } | null> {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { id: true, tenantId: true, customerId: true, siteId: true, platform: true, deviceClass: true } });
    if (!ep?.customerId) return null;
    const { policies, assignments, groupIds } = await this.policyFacts([ep.customerId], now);
    const membership = groupIds.length ? await this.groups.snapshot(groupIds, [ep.id]) : null;
    const device = this.deviceFactsOf(ep, membership ? membership.groupsOf(ep.id) : new Set());
    const eff = effectivePolicy(device, policies, assignments);
    const named = eff.settings.filter((x) => (STORAGE_CHOICE as readonly string[]).includes(x.controlId) && (x.state === 'conflict' || x.value === 'required'));
    if (!named.length) return null;
    const conflict = named.find((x) => x.state === 'conflict');
    if (conflict) return { state: 'conflict', mode: null, controlId: null, policy: null, compliance: 'conflict', reason: conflict.reason };
    const x = named[0];
    const findings = await this.findingFacts([ep.id], [x.controlId], now, await readManagementSignals(this.prisma, [ep.id], now));
    const j = this.judgeControls(ep.id, device.os, { ...eff, settings: [x] }, findings, now).get(x.controlId)!;
    const won = x.candidates.find((c) => c.outcome === 'won')!;
    return { state: 'set', mode: STORAGE_CHOICE_MODE[x.controlId as (typeof STORAGE_CHOICE)[number]], controlId: x.controlId, policy: { id: won.policyId, name: won.policyName }, compliance: j.compliance, reason: x.reason };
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
    const { policies, assignments, groupIds, endsAt, upcoming } = await this.policyFacts([ep.customerId], now);
    const membership = groupIds.length ? await this.groups.snapshot(groupIds, [ep.id]) : null;
    const device = this.deviceFactsOf(ep, membership ? membership.groupsOf(ep.id) : new Set());
    const eff = effectivePolicy(device, policies, assignments);
    const signals = (await readManagementSignals(this.prisma, [ep.id], now)).get(ep.id) ?? NO_SIGNALS;
    const findings = await this.findingFacts([ep.id], eff.settings.map((x) => x.controlId), now, new Map([[ep.id, signals]]));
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
        candidates: x.candidates.map((k) => ({ policyId: k.policyId, policyName: k.policyName, revision: k.revision, assignmentId: k.assignmentId, scopeKind: k.scopeKind, scope: SCOPE_WORDS[k.scopeKind], value: k.value, authority: k.authority, outcome: k.outcome, endsAt: endsAt.get(k.assignmentId) ?? null })),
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
      // 0.142 (sec.policy-schedule): assignments that will reach this device once their start comes.
      upcoming: upcoming.filter((u) => assignmentApplies(u.facts, device)).map((u) => ({
        assignmentId: u.facts.id, policyId: u.facts.policyId, policyName: policies.find((p) => p.id === u.facts.policyId)?.name ?? '—',
        scopeKind: u.facts.scopeKind, scope: SCOPE_WORDS[u.facts.scopeKind as AssignmentScope], exclude: u.facts.exclude, startsAt: u.startsAt, endsAt: u.endsAt,
      })),
      // 0.142 (sec.policy-authority): the device's management signals, and why a setting with no listed location reads as not known.
      managementSignals: { known: signals.known, signals: signals.signals, scannedAt: signals.scannedAt === null ? null : new Date(signals.scannedAt).toISOString(), note: signalNote(signals) },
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
    const { policies, assignments, groupIds } = await this.policyFacts(customerIds, now);
    const membership = groupIds.length ? await this.groups.snapshot(groupIds, devices.map((d) => d.id)) : null;
    const effs = devices.map((d) => {
      const device = this.deviceFactsOf(d, membership ? membership.groupsOf(d.id) : new Set());
      return { d, device, eff: effectivePolicy(device, policies, assignments) };
    });
    const controlIds = [...new Set(effs.flatMap((x) => x.eff.settings.map((y) => y.controlId)))];
    const findings = await this.findingFacts(devices.map((d) => d.id), controlIds, now, await readManagementSignals(this.prisma, devices.map((d) => d.id), now));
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

  // ── Rollouts (0.170, sec.policy-rollout, §160) ────────────────────────────
  // Read-only helpers for SecurityPolicyRolloutsService, which previews,
  // approves and applies a change. Nothing here writes.

  /** A policy as the configuring person reaches it (another business's is a 404, too little reach a 403). */
  configurable(actor: ActorContext, id: string): Promise<SecurityPolicy> {
    return this.policyToConfigure(actor, id);
  }

  /** One policy's latest revision, or null. */
  async latestOf(policyId: string) {
    return (await this.latest([policyId])).get(policyId) ?? null;
  }

  /**
   * Each device's overall compliance across every policy that covers it
   * (null: none does), now and under each variant of the policies and
   * assignments in force: index 0 is now, index i the i-th variant. A
   * variant is a pure function of the facts read now; `ensurePolicyId`
   * makes sure that policy's latest revision is among them even when nothing
   * assigns it yet. Reads only, through the same rules compliance() judges
   * by.
   */
  async simulate(
    devices: { id: string; customerId: string | null; siteId: string | null; platform: string | null; deviceClass: string }[],
    variants: ((facts: { policies: PolicyFacts[]; assignments: AssignmentFacts[] }) => { policies: PolicyFacts[]; assignments: AssignmentFacts[] })[],
    now: number,
    ensurePolicyId?: string,
  ): Promise<Map<string, (DeviceCompliance | null)[]>> {
    const customerIds = [...new Set(devices.map((d) => d.customerId).filter((x): x is string => !!x))];
    const base = await this.policyFacts(customerIds, now);
    const policies = [...base.policies];
    if (ensurePolicyId && !policies.some((p) => p.id === ensurePolicyId)) {
      const [row, r] = await Promise.all([
        this.prisma.securityPolicy.findUnique({ where: { id: ensurePolicyId }, select: { id: true, name: true, customerId: true } }),
        this.latestOf(ensurePolicyId),
      ]);
      const doc = r ? parseRevision(r.document) : null;
      if (row && r && doc?.ok) policies.push({ id: row.id, name: row.name, customerId: row.customerId, revision: r.number, digest: r.digest, settings: doc.doc.settings });
    }
    const sets = [{ policies, assignments: base.assignments }, ...variants.map((v) => v({ policies: [...policies], assignments: [...base.assignments] }))];
    const groupIds = [...new Set([...base.groupIds, ...sets.flatMap((x) => x.assignments.map((a) => a.groupId).filter((g): g is string => !!g))])];
    const membership = groupIds.length ? await this.groups.snapshot(groupIds, devices.map((d) => d.id)) : null;
    const facts = devices.map((d) => this.deviceFactsOf(d, membership ? membership.groupsOf(d.id) : new Set()));
    const effs = sets.map((x) => facts.map((f) => effectivePolicy(f, x.policies, x.assignments)));
    const controlIds = [...new Set(effs.flat().flatMap((e) => e.settings.map((y) => y.controlId)))];
    const ids = devices.map((d) => d.id);
    const findings = await this.findingFacts(ids, controlIds, now, await readManagementSignals(this.prisma, ids, now));
    const out = new Map<string, (DeviceCompliance | null)[]>();
    facts.forEach((f, i) => {
      out.set(f.id, effs.map((e) => {
        const eff = e[i];
        if (!eff.policies.length) return null;
        return deviceCompliance([...this.judgeControls(f.id, f.os, eff, findings, now).values()].map((j) => j.compliance));
      }));
    });
    return out;
  }
}

const OS_LABEL: Record<string, string> = { windows: 'Windows', macos: 'macOS', linux: 'Linux' };
const TYPE_LABEL: Record<string, string> = {
  workstation: 'Workstation', server: 'Server', domain_controller: 'Domain controller', hypervisor: 'Hypervisor', backup_server: 'Backup server', rmm_host: 'RMM host',
};
