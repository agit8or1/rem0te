import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma, type SecurityPolicy, type SecurityPolicyRollout } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { assertFresh } from '../security-controls/review';
import { GroupMembershipService } from '../group-policy/membership.service';
import { Schedule, scheduleInstant } from '../common/schedule';
import {
  ASSIGNMENT_SCOPES, DEVICE_TYPES, OS_VALUES, REVISION_PROBLEM_TEXT, digestOf, parseRevision,
  type AssignmentFacts, type AssignmentScope, type PolicyFacts, type RevisionDoc,
} from './policies';
import { SCHEDULE_PROBLEM_TEXT, assignmentPhase, checkSchedule } from './policy-schedule';
import {
  APPROVAL_WORDS, APPROVE_PROBLEM_TEXT, CHANGE_WORDS, DIFF_CHANGES, ROLLOUT_MAX_DEVICES, ROLLOUT_PENDING_MS, STATE_WORDS, VERDICT_WORDS,
  approvalNeeded, approveProblem, coverageWords, decodePrediction, diffOf, encodePrediction, rolloutReason, verdictOf, verifySummary,
  type Coverage, type DiffRow, type RolloutState, type StoredPrediction, type VerifyRow,
} from './policy-rollout';
import { SecurityPoliciesService } from './security-policies.service';
import { SecurityComplianceService } from './security-compliance.service';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const newId = () => randomBytes(16).toString('hex');
/** Rollouts listed for one policy, newest first. */
export const ROLLOUT_LIST_MAX = 50;
/** Scopes a staged rollout may widen to from its pilot group: wider than one group, inside one customer. */
const STAGEABLE: readonly AssignmentScope[] = ['customer', 'site', 'os', 'deviceType'];

type Body = Record<string, unknown>;
const bodyOf = (raw: unknown): Body => (raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Body) : {});

/** A revision change: the document, and the revision or rollout it puts back, if any. */
interface RevisionChange { kind: 'revision'; document: RevisionDoc; digest: string; toRevision: number | null; rollbackOf: string | null }
/** An assignment change, as it will be written: the target inside one business, and its schedule. */
interface AssignmentChange {
  kind: 'assignment'; scopeKind: AssignmentScope; exclude: boolean; customerId: string | null; tenantId: string | null;
  siteId: string | null; groupId: string | null; endpointId: string | null; value: string | null;
  startsAt: string | null; endsAt: string | null; pilotGroupId: string | null;
}
type Change = RevisionChange | AssignmentChange;
type DeviceRow = { id: string; name: string; hostname: string | null; customerId: string | null; siteId: string | null; platform: string | null; deviceClass: string };

/** 0.142's schedule field, `{ local, timeZone }`, as epoch milliseconds, or null. */
function instantOrThrow(v: unknown, field: string): number | null {
  if (v === undefined || v === null || v === '') return null;
  const p = Schedule.safeParse(v);
  if (!p.success) throw new BadRequestException({ code: 'BAD_SCHEDULE', message: `${field} is { local: "YYYY-MM-DDTHH:MM", timeZone } or absent.` });
  return scheduleInstant(p.data).getTime();
}

/**
 * Security policy rollouts in audit mode (0.170, sec.policy-rollout, §160;
 * docs/security-policies.md). The reviewed way to change a policy: a
 * preview of the change's effect on compliance, a second person's approval
 * when the change reaches more than one device, an optional pilot group
 * first, predicted against observed after the next assessment, and a
 * rollback. The only writer of SecurityPolicyRollout; it also writes the
 * revision or assignment a rollout applies, and ends the assignments a
 * rollout added, in the same transaction as the rollout's own row and its
 * audit entries.
 *
 *   preview   security:configure and the policy's reach (the policy's own
 *             rule), the change validated, then reads only. Writes nothing.
 *   propose   the same, the reason, the prediction stored, then assertFresh
 *             naming `security.policy`, then one transaction: the rollout
 *             and SECURITY_POLICY_ROLLOUT_PROPOSED; when no second person is
 *             needed (one device), also applied there.
 *   approve   a different person (APPROVE_SAME_PERSON; 0151 CHECKs it),
 *             still pending, not expired, the policy's revision unchanged,
 *             then assertFresh naming `security.policy`, then one
 *             transaction: the conditional claim, the write and the audit.
 *   decline   never asks: the proposer withdraws, anyone else rejects.
 *   widen     a staged assignment from its pilot group to its target,
 *             optionally scheduled (§134); assertFresh `security.policy`.
 *   rollback  an assignment rollout's assignments ended; never asks, as
 *             removing an assignment never does. A revision rollout is
 *             rolled back by proposing its previous revision (`rollbackOf`).
 *   reads     security:view, through the Center's scope().
 *
 * **Audit only.** Nothing here sends anything to a device: approval and
 * rollout are audit trails, never enforcement (owner decision D3,
 * `sec.enforcement`). No audit row carries the reason or a name.
 */
@Injectable()
export class SecurityPolicyRolloutsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly groups: GroupMembershipService,
    private readonly policies: SecurityPoliciesService,
    private readonly center: SecurityComplianceService,
  ) {}

  private ownBusiness(actor: ActorContext): string | null {
    return actor.technician?.businessId ?? actor.businessId ?? null;
  }

  // ── The change ────────────────────────────────────────────────────────────

  private async parseChange(actor: ActorContext, p: SecurityPolicy, raw: unknown, now: number): Promise<Change> {
    const body = bodyOf(raw);
    if (body.kind === 'revision') return this.parseRevisionChange(p, body);
    if (body.kind === 'assignment') return this.parseAssignmentChange(actor, p, body, now);
    throw new BadRequestException({ code: 'BAD_CHANGE', message: 'change.kind is revision or assignment.' });
  }

  private async parseRevisionChange(p: SecurityPolicy, body: Body): Promise<RevisionChange> {
    const current = await this.policies.latestOf(p.id);
    let rollbackOf: string | null = null;
    let toRevision: number | null = null;
    let raw: unknown = body.document;
    if (body.rollbackOf !== undefined && body.rollbackOf !== null) {
      // Putting back the revision an applied revision rollout replaced.
      if (typeof body.rollbackOf !== 'string' || !ID_RE.test(body.rollbackOf)) throw new NotFoundException('Rollout not found');
      const r = await this.prisma.securityPolicyRollout.findFirst({ where: { id: body.rollbackOf, policyId: p.id } });
      if (!r) throw new NotFoundException('Rollout not found');
      if (r.kind !== 'revision' || r.state !== 'applied' || r.revisionNumber === null) {
        throw new ConflictException({ code: 'NOT_ROLLBACKABLE', message: 'Only an applied revision rollout is rolled back by putting its previous revision back.' });
      }
      if (current?.number !== r.revisionNumber) {
        throw new ConflictException({ code: 'NOT_CURRENT', message: 'A later revision has replaced this rollout\'s. Roll back to a revision from the history instead.' });
      }
      rollbackOf = r.id;
      toRevision = r.baseRevision;
    } else if (body.toRevision !== undefined && body.toRevision !== null) {
      toRevision = Number(body.toRevision);
      if (!Number.isInteger(toRevision) || toRevision < 1) throw new NotFoundException('Revision not found');
    }
    if (toRevision !== null) {
      const old = await this.prisma.securityPolicyRevision.findUnique({ where: { policyId_number: { policyId: p.id, number: toRevision } } });
      if (!old) throw new NotFoundException('Revision not found');
      raw = old.document;
    }
    const parsed = parseRevision(raw);
    if (!parsed.ok) {
      throw new BadRequestException({ code: 'BAD_REVISION', message: `${REVISION_PROBLEM_TEXT[parsed.problem]}${parsed.control ? ` (${parsed.control})` : ''}` });
    }
    const digest = digestOf(parsed.doc);
    if (current && current.digest === digest) throw new ConflictException({ code: 'REVISION_UNCHANGED', message: 'This revision says exactly what the current one says.' });
    return { kind: 'revision', document: parsed.doc, digest, toRevision, rollbackOf };
  }

  private async parseAssignmentChange(actor: ActorContext, p: SecurityPolicy, body: Body, now: number): Promise<AssignmentChange> {
    const kind = (ASSIGNMENT_SCOPES as readonly unknown[]).includes(body.scope) ? (body.scope as AssignmentScope) : null;
    if (!kind) throw new BadRequestException({ code: 'BAD_SCOPE', message: `scope must be one of: ${ASSIGNMENT_SCOPES.join(', ')}.` });
    if (body.exclude !== undefined && typeof body.exclude !== 'boolean') throw new BadRequestException({ code: 'BAD_EXCLUDE', message: 'exclude is true or false.' });
    const exclude = body.exclude === true;
    // The business, as SecurityPoliciesService.assign decides it.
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
    if (!this.policies.mayConfigure(actor, customerId)) {
      throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: 'Rolling out a security policy needs access to every device of the customer.' });
    }
    const customer = customerId ? await this.prisma.customer.findUnique({ where: { id: customerId }, select: { id: true, tenantId: true } }) : null;
    if (customerId && !customer) throw new NotFoundException('Customer not found');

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

    // A pilot group first (staged rollout): a group of the same customer, then the target once someone widens it.
    let pilotGroupId: string | null = null;
    if (body.pilotGroupId !== undefined && body.pilotGroupId !== null && body.pilotGroupId !== '') {
      if (exclude || !customerId || !STAGEABLE.includes(kind)) {
        throw new BadRequestException({ code: 'NOT_STAGEABLE', message: 'A pilot group stages an assignment to a whole customer, site, operating system or device type inside one customer. An exclusion is not staged.' });
      }
      pilotGroupId = (await this.groups.groupForPolicy(customerId, body.pilotGroupId)).id;
    }
    // The schedule (§134). A staged rollout takes its dates when it is widened, not now.
    const startsAt = instantOrThrow(body.startsAt, 'startsAt'), endsAt = instantOrThrow(body.endsAt, 'endsAt');
    if (pilotGroupId && (startsAt !== null || endsAt !== null)) {
      throw new BadRequestException({ code: 'BAD_SCHEDULE', message: 'A staged rollout starts its pilot now; schedule the wider assignment when you widen it.' });
    }
    const sched = checkSchedule({ startsAt, endsAt }, now);
    if (!sched.ok) throw new BadRequestException({ code: 'BAD_SCHEDULE', message: SCHEDULE_PROBLEM_TEXT[sched.problem] });
    await this.assertNotAssigned(p.id, kind, customerId, target);
    if (pilotGroupId) await this.assertNotAssigned(p.id, 'group', customerId, { siteId: null, groupId: pilotGroupId, endpointId: null, value: null });
    return {
      kind: 'assignment', scopeKind: kind, exclude, customerId, tenantId: customer?.tenantId ?? null, ...target,
      startsAt: sched.startsAt === null ? null : new Date(sched.startsAt).toISOString(), endsAt: sched.endsAt === null ? null : new Date(sched.endsAt).toISOString(), pilotGroupId,
    };
  }

  private async assertNotAssigned(policyId: string, scopeKind: string, customerId: string | null, target: { siteId: string | null; groupId: string | null; endpointId: string | null; value: string | null }) {
    const existing = await this.prisma.securityPolicyAssignment.findFirst({ where: { policyId, scopeKind, customerId, ...target, endedAt: null }, select: { id: true, exclude: true } });
    if (existing) throw new ConflictException({ code: 'ASSIGNMENT_EXISTS', message: existing.exclude ? 'This policy is already excluded here. Remove the exclusion first.' : 'This policy is already assigned here. Remove that assignment first.' });
  }

  /** The assignment facts a change adds, for the simulation (never written from here). */
  private factsOf(p: SecurityPolicy, c: AssignmentChange, stage: 'pilot' | 'full'): AssignmentFacts {
    return stage === 'pilot'
      ? { id: `preview-pilot-${p.id}`, policyId: p.id, scopeKind: 'group', customerId: c.customerId, siteId: null, groupId: c.pilotGroupId, endpointId: null, value: null, exclude: false }
      : { id: `preview-${p.id}`, policyId: p.id, scopeKind: c.scopeKind, customerId: c.customerId, siteId: c.siteId, groupId: c.groupId, endpointId: c.endpointId, value: c.value, exclude: c.exclude };
  }

  // ── The prediction ────────────────────────────────────────────────────────

  /** The devices a change can reach, in this person's view: the policy's (or the assignment's) customer, or every device for a global change. */
  private async devicesFor(actor: ActorContext, p: SecurityPolicy, c: Change): Promise<DeviceRow[]> {
    const customerId = p.customerId ?? (c.kind === 'assignment' ? c.customerId : null);
    const s = await this.center.scope(actor, { customerId, siteId: null });
    const rows = await this.prisma.endpoint.findMany({
      where: s.where, select: { id: true, name: true, hostname: true, customerId: true, siteId: true, platform: true, deviceClass: true },
      orderBy: { id: 'asc' }, take: ROLLOUT_MAX_DEVICES + 1,
    });
    if (rows.length > ROLLOUT_MAX_DEVICES) {
      throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `This change reaches more than ${ROLLOUT_MAX_DEVICES} devices, too many to preview. Assign it to a narrower scope (a customer, a site or a group).` });
    }
    return rows;
  }

  /** Now against the change (and, for a staged rollout, against its pilot first), per device. Reads only. */
  private async predict(actor: ActorContext, p: SecurityPolicy, c: Change, now: number): Promise<{ devices: DeviceRow[]; full: DiffRow[]; pilot: DiffRow[] | null }> {
    const devices = await this.devicesFor(actor, p, c);
    type Facts = { policies: PolicyFacts[]; assignments: AssignmentFacts[] };
    const variants: ((f: Facts) => Facts)[] = [];
    if (c.kind === 'revision') {
      variants.push((f) => ({ ...f, policies: f.policies.map((x) => (x.id === p.id ? { ...x, revision: x.revision + 1, digest: c.digest, settings: c.document.settings } : x)) }));
    } else {
      // A scheduled assignment is previewed as it will judge once it starts.
      variants.push((f) => ({ ...f, assignments: [...f.assignments, this.factsOf(p, c, 'full')] }));
      if (c.pilotGroupId) variants.push((f) => ({ ...f, assignments: [...f.assignments, this.factsOf(p, c, 'pilot')] }));
    }
    const states = await this.policies.simulate(devices, variants, now, p.id);
    const rows = (i: number): DiffRow[] => devices.map((d) => { const s = states.get(d.id)!; return { id: d.id, before: s[0], after: s[i] }; });
    return { devices, full: rows(1), pilot: c.kind === 'assignment' && c.pilotGroupId ? rows(2) : null };
  }

  /** A diff for an answer: counts, and the changed devices named (only those this reader can see, which are all of them here). */
  private diffView(rows: DiffRow[], devices: Map<string, string>) {
    const d = diffOf(rows);
    return {
      devices: d.devices, counts: d.counts, more: d.more,
      changes: DIFF_CHANGES.filter((c) => c !== 'unchanged').map((c) => ({ change: c, words: CHANGE_WORDS[c], count: d.counts[c] })),
      changed: d.changed.map((r) => ({ id: r.id, name: devices.get(r.id) ?? 'A device', before: r.before, after: r.after, beforeWords: coverageWords(r.before), afterWords: coverageWords(r.after), change: r.change, words: CHANGE_WORDS[r.change] })),
    };
  }

  private async openAssignments(policyId: string, now: number) {
    const open = await this.prisma.securityPolicyAssignment.findMany({ where: { policyId, endedAt: null }, select: { scopeKind: true, startsAt: true, endsAt: true, endedAt: true, endReason: true }, take: 5000 });
    return open.filter((a) => assignmentPhase({ startsAt: a.startsAt?.getTime() ?? null, endsAt: a.endsAt?.getTime() ?? null, endedAt: null, endReason: null }, now) !== 'expired');
  }

  private changeView(c: Change) {
    if (c.kind === 'revision') return { kind: c.kind, digest: c.digest, settings: c.document.settings.length, toRevision: c.toRevision, rollbackOf: c.rollbackOf };
    return { kind: c.kind, scopeKind: c.scopeKind, exclude: c.exclude, customerId: c.customerId, siteId: c.siteId, groupId: c.groupId, endpointId: c.endpointId, value: c.value, startsAt: c.startsAt, endsAt: c.endsAt, pilotGroupId: c.pilotGroupId };
  }

  // ── Preview, propose ──────────────────────────────────────────────────────

  /** The effect of a change on compliance, before anything is saved. Writes nothing and records nothing. */
  async preview(actor: ActorContext, raw: unknown, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const body = bodyOf(raw);
    const p = await this.policies.configurable(actor, typeof body.policyId === 'string' ? body.policyId : '');
    const c = await this.parseChange(actor, p, body.change, now);
    const need = approvalNeeded({ kind: c.kind, scopeKind: c.kind === 'assignment' ? c.scopeKind : null, pilot: c.kind === 'assignment' && !!c.pilotGroupId, openAssignments: await this.openAssignments(p.id, now) });
    const pr = await this.predict(actor, p, c, now);
    const names = new Map(pr.devices.map((d) => [d.id, d.hostname || d.name]));
    return {
      policyId: p.id, mode: 'audit' as const, at: new Date(now).toISOString(), change: this.changeView(c),
      approval: { needed: need.needed, why: need.why, words: APPROVAL_WORDS[need.why] },
      scheduledNote: c.kind === 'assignment' && c.startsAt ? 'This assignment is scheduled: the preview shows how devices will be judged once it starts, on today\'s evidence.' : null,
      full: this.diffView(pr.full, names),
      pilot: pr.pilot ? this.diffView(pr.pilot, names) : null,
    };
  }

  /**
   * Propose a change. The prediction is stored with it. A change that
   * reaches at most one device is applied at once; anything wider waits for
   * a second person.
   */
  async propose(actor: ActorContext, raw: unknown, freshMethod: string | null, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const body = bodyOf(raw);
    const p = await this.policies.configurable(actor, typeof body.policyId === 'string' ? body.policyId : '');
    const c = await this.parseChange(actor, p, body.change, now);
    const reason = rolloutReason(body.reason);
    if (!reason) throw new BadRequestException({ code: 'BAD_REASON', message: 'Say why: 3–500 characters, no control characters.' });
    const current = await this.policies.latestOf(p.id);
    const need = approvalNeeded({ kind: c.kind, scopeKind: c.kind === 'assignment' ? c.scopeKind : null, pilot: c.kind === 'assignment' && !!c.pilotGroupId, openAssignments: await this.openAssignments(p.id, now) });
    const pr = await this.predict(actor, p, c, now);
    const prediction = { full: encodePrediction(pr.full, now), ...(pr.pilot ? { pilot: encodePrediction(pr.pilot, now) } : {}) };
    const counts = diffOf(pr.full).counts;

    assertFresh(freshMethod, { action: 'security.policy', message: 'A rollout changes what the devices it reaches are judged against. Confirm it is you.' });

    const id = newId();
    const tenantId = p.tenantId ?? (c.kind === 'assignment' ? c.tenantId : null);
    await this.prisma.$transaction(async (tx) => {
      await tx.securityPolicyRollout.create({
        data: {
          id, policyId: p.id, tenantId, customerId: p.customerId ?? (c.kind === 'assignment' ? c.customerId : null),
          kind: c.kind, change: this.stored(c) as Prisma.InputJsonValue, pilotGroupId: c.kind === 'assignment' ? c.pilotGroupId : null,
          rollbackOfId: c.kind === 'revision' ? c.rollbackOf : null,
          reason, baseRevision: current?.number ?? 0, baseDigest: current?.digest ?? null,
          prediction: prediction as unknown as Prisma.InputJsonValue, needsApproval: need.needed, state: 'pending_approval',
          proposedById: actor.userId, proposedAt: new Date(now), expiresAt: new Date(now + ROLLOUT_PENDING_MS),
        },
      });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'SECURITY_POLICY_ROLLOUT_PROPOSED', actorId: actor.userId, actorIp: actor.ip, tenantId: tenantId ?? undefined, customerId: p.customerId ?? (c.kind === 'assignment' ? c.customerId ?? undefined : undefined),
          resource: 'security_policy', resourceId: p.id,
          meta: { policyId: p.id, rolloutId: id, kind: c.kind, needsApproval: need.needed, staged: c.kind === 'assignment' && !!c.pilotGroupId, devices: pr.full.length, predicted: counts, hasReason: true },
        }),
      });
      if (!need.needed) await this.applyTx(tx, id, p, c, actor, now, null);
    });
    return this.get(actor, id);
  }

  private stored(c: Change) {
    if (c.kind === 'revision') return { kind: c.kind, document: c.document, digest: c.digest, toRevision: c.toRevision, rollbackOf: c.rollbackOf };
    return { ...c };
  }
  private changeOf(r: SecurityPolicyRollout): Change {
    const c = r.change as Record<string, unknown>;
    if (r.kind === 'revision') {
      const doc = parseRevision(c.document);
      if (!doc.ok) throw new ConflictException({ code: 'ROLLOUT_UNREADABLE', message: 'This rollout\'s revision no longer parses (a control left the catalog). Decline it.' });
      return { kind: 'revision', document: doc.doc, digest: String(c.digest), toRevision: typeof c.toRevision === 'number' ? c.toRevision : null, rollbackOf: typeof c.rollbackOf === 'string' ? c.rollbackOf : null };
    }
    return c as unknown as AssignmentChange;
  }

  /**
   * Apply a proposed (or just approved) change, inside the caller's
   * transaction: the one conditional move from pending, then the revision or
   * the (pilot) assignment, each with its own audit entry naming the rollout.
   */
  private async applyTx(tx: Prisma.TransactionClient, id: string, p: SecurityPolicy, c: Change, actor: ActorContext, now: number, approvedBy: string | null) {
    const at = new Date(now);
    const audit = (action: Parameters<AuditService['entry']>[0]['action'], meta: Record<string, unknown>) => tx.activityLog.create({
      data: this.audit.entry({ action, actorId: actor.userId, actorIp: actor.ip, tenantId: p.tenantId ?? (c.kind === 'assignment' ? c.tenantId ?? undefined : undefined), customerId: p.customerId ?? (c.kind === 'assignment' ? c.customerId ?? undefined : undefined), resource: 'security_policy', resourceId: p.id, meta }),
    });
    const r = await tx.securityPolicyRollout.findUniqueOrThrow({ where: { id } });
    if (c.kind === 'revision') {
      const prev = await this.policies.latestOf(p.id);
      const number = (prev?.number ?? 0) + 1;
      const revisionId = newId();
      const u = await tx.securityPolicyRollout.updateMany({
        where: { id, state: 'pending_approval' },
        data: { state: 'applied', appliedAt: at, revisionNumber: number, ...(approvedBy ? { decidedById: approvedBy, decidedAt: at } : {}) },
      });
      if (!u.count) throw new ConflictException({ code: 'ROLLOUT_CHANGED', message: 'Someone else decided this rollout at the same moment.' });
      await tx.securityPolicyRevision.create({ data: { id: revisionId, policyId: p.id, number, document: c.document as unknown as Prisma.InputJsonValue, digest: c.digest, reason: r.reason, createdById: r.proposedById } });
      await audit('SECURITY_POLICY_REVISED', { policyId: p.id, revisionId, revision: number, digest: c.digest, previousDigest: prev?.digest ?? null, settings: c.document.settings.length, rolloutId: id, hasReason: true });
      if (c.rollbackOf) {
        // The rollout this one puts back is now rolled back (history only: its revision stays in the list).
        const rb = await tx.securityPolicyRollout.updateMany({ where: { id: c.rollbackOf, policyId: p.id, kind: 'revision', state: 'applied' }, data: { state: 'rolled_back', rolledBackAt: at, rolledBackById: actor.userId } });
        if (rb.count) await audit('SECURITY_POLICY_ROLLOUT_ROLLED_BACK', { policyId: p.id, rolloutId: c.rollbackOf, by: 'revision', byRolloutId: id });
      }
      return;
    }
    // An assignment: the pilot group first when staged, else the target itself.
    const staged = !!c.pilotGroupId;
    if (!staged) {
      // The schedule again at approval: a start that has passed while it waited is refused, never moved (§134).
      const sched = checkSchedule({ startsAt: c.startsAt ? Date.parse(c.startsAt) : null, endsAt: c.endsAt ? Date.parse(c.endsAt) : null }, now);
      if (!sched.ok) throw new BadRequestException({ code: 'BAD_SCHEDULE', message: `${SCHEDULE_PROBLEM_TEXT[sched.problem]} Decline this rollout and propose it again.` });
    }
    const startsAt = staged || !c.startsAt ? null : new Date(c.startsAt);
    const endsAt = staged || !c.endsAt ? null : new Date(c.endsAt);
    const assignmentId = newId();
    const u = await tx.securityPolicyRollout.updateMany({
      where: { id, state: 'pending_approval' },
      data: { state: 'applied', appliedAt: at, stage: staged ? 'pilot' : null, ...(staged ? { pilotAssignmentId: assignmentId } : { assignmentId }), ...(approvedBy ? { decidedById: approvedBy, decidedAt: at } : {}) },
    });
    if (!u.count) throw new ConflictException({ code: 'ROLLOUT_CHANGED', message: 'Someone else decided this rollout at the same moment.' });
    const target = staged
      ? { scopeKind: 'group', siteId: null, groupId: c.pilotGroupId, endpointId: null, value: null, exclude: false }
      : { scopeKind: c.scopeKind, siteId: c.siteId, groupId: c.groupId, endpointId: c.endpointId, value: c.value, exclude: c.exclude };
    await this.createAssignment(tx, { id: assignmentId, policyId: p.id, tenantId: c.tenantId, customerId: c.customerId, ...target, createdById: r.proposedById, at, startsAt, endsAt });
    await audit('SECURITY_POLICY_ASSIGNED', { policyId: p.id, assignmentId, scope: target.scopeKind, siteId: target.siteId, groupId: target.groupId, endpointId: target.endpointId, value: target.value, exclude: target.exclude, startsAt: startsAt?.toISOString() ?? null, endsAt: endsAt?.toISOString() ?? null, rolloutId: id, stage: staged ? 'pilot' : null });
  }

  private async createAssignment(tx: Prisma.TransactionClient, a: { id: string; policyId: string; tenantId: string | null; customerId: string | null; scopeKind: string; siteId: string | null; groupId: string | null; endpointId: string | null; value: string | null; exclude: boolean; createdById: string; at: Date; startsAt: Date | null; endsAt: Date | null }) {
    try {
      await tx.securityPolicyAssignment.create({
        data: {
          id: a.id, policyId: a.policyId, tenantId: a.tenantId, customerId: a.customerId, scopeKind: a.scopeKind, siteId: a.siteId, groupId: a.groupId, endpointId: a.endpointId, value: a.value,
          exclude: a.exclude, createdById: a.createdById, createdAt: a.at, startsAt: a.startsAt, endsAt: a.endsAt, startedAt: a.startsAt ? null : a.at,
        },
      });
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'ASSIGNMENT_EXISTS', message: 'This policy was assigned here at the same moment.' });
      throw e;
    }
  }

  // ── Approve, decline ──────────────────────────────────────────────────────

  private async rolloutToConfigure(actor: ActorContext, id: string): Promise<{ r: SecurityPolicyRollout; p: SecurityPolicy }> {
    if (!ID_RE.test(id)) throw new NotFoundException('Rollout not found');
    const r = await this.prisma.securityPolicyRollout.findUnique({ where: { id } });
    if (!r) throw new NotFoundException('Rollout not found');
    if (!actor.isPlatformAdmin && r.customerId !== null && r.customerId !== this.ownBusiness(actor)) throw new NotFoundException('Rollout not found');
    const p = await this.policies.configurable(actor, r.policyId);
    if (!this.policies.mayConfigure(actor, r.customerId)) throw new ForbiddenException({ code: 'SCOPE_TOO_WIDE', message: 'Deciding this rollout needs access to every device of the customer.' });
    return { r, p };
  }

  /** A second person approves a pending rollout, and it is applied. */
  async approve(actor: ActorContext, id: string, freshMethod: string | null, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const { r, p } = await this.rolloutToConfigure(actor, id);
    const current = await this.policies.latestOf(p.id);
    const problem = approveProblem({ state: r.state, expiresAt: r.expiresAt.getTime(), proposedById: r.proposedById, baseRevision: r.baseRevision }, { actorId: actor.userId, currentRevision: current?.number ?? 0, now });
    if (problem) {
      const status = problem === 'same_person' ? ForbiddenException : ConflictException;
      throw new status({ code: `APPROVE_${problem.toUpperCase()}`, message: APPROVE_PROBLEM_TEXT[problem] });
    }
    const c = this.changeOf(r);
    if (c.kind === 'assignment') {
      await this.assertNotAssigned(p.id, c.pilotGroupId ? 'group' : c.scopeKind, c.customerId, c.pilotGroupId ? { siteId: null, groupId: c.pilotGroupId, endpointId: null, value: null } : { siteId: c.siteId, groupId: c.groupId, endpointId: c.endpointId, value: c.value });
    }

    assertFresh(freshMethod, { action: 'security.policy', message: 'Approving a rollout changes what the devices it reaches are judged against. Confirm it is you.' });

    await this.prisma.$transaction(async (tx) => {
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'SECURITY_POLICY_ROLLOUT_APPROVED', actorId: actor.userId, actorIp: actor.ip, tenantId: r.tenantId ?? undefined, customerId: r.customerId ?? undefined,
          resource: 'security_policy', resourceId: p.id, meta: { policyId: p.id, rolloutId: r.id, kind: r.kind, proposedById: r.proposedById },
        }),
      });
      await this.applyTx(tx, r.id, p, c, actor, now, actor.userId);
    });
    return this.get(actor, r.id);
  }

  /** Withdraw (the proposer) or reject (anyone else with the reach) a pending rollout. Never asks; nothing was written, nothing is. */
  async decline(actor: ActorContext, id: string, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const { r, p } = await this.rolloutToConfigure(actor, id);
    if (r.state !== 'pending_approval') throw new ConflictException({ code: 'NOT_PENDING', message: 'This rollout is not waiting for approval.' });
    const state: RolloutState = r.proposedById === actor.userId ? 'cancelled' : 'rejected';
    const at = new Date(now);
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.securityPolicyRollout.updateMany({ where: { id: r.id, state: 'pending_approval' }, data: { state, decidedById: actor.userId, decidedAt: at } });
      if (!u.count) throw new ConflictException({ code: 'ROLLOUT_CHANGED', message: 'Someone else decided this rollout at the same moment.' });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'SECURITY_POLICY_ROLLOUT_DECLINED', actorId: actor.userId, actorIp: actor.ip, tenantId: r.tenantId ?? undefined, customerId: r.customerId ?? undefined,
          resource: 'security_policy', resourceId: p.id, meta: { policyId: p.id, rolloutId: r.id, kind: r.kind, outcome: state },
        }),
      });
    });
    return this.get(actor, r.id);
  }

  // ── Widen, roll back ──────────────────────────────────────────────────────

  /** A staged rollout from its pilot group to its target, optionally scheduled (§134). The pilot assignment ends in the same transaction. */
  async widen(actor: ActorContext, id: string, raw: unknown, freshMethod: string | null, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const { r, p } = await this.rolloutToConfigure(actor, id);
    if (r.kind !== 'assignment' || r.state !== 'applied' || r.stage !== 'pilot') throw new ConflictException({ code: 'NOT_AT_PILOT', message: 'Only a staged rollout still at its pilot group is widened.' });
    const c = this.changeOf(r) as AssignmentChange;
    const body = bodyOf(raw);
    const sched = checkSchedule({ startsAt: instantOrThrow(body.startsAt, 'startsAt'), endsAt: instantOrThrow(body.endsAt, 'endsAt') }, now);
    if (!sched.ok) throw new BadRequestException({ code: 'BAD_SCHEDULE', message: SCHEDULE_PROBLEM_TEXT[sched.problem] });
    await this.assertNotAssigned(p.id, c.scopeKind, c.customerId, { siteId: c.siteId, groupId: c.groupId, endpointId: c.endpointId, value: c.value });

    assertFresh(freshMethod, { action: 'security.policy', message: 'Widening a rollout changes what every device of its target is judged against. Confirm it is you.' });

    const at = new Date(now), assignmentId = newId();
    const startsAt = sched.startsAt === null ? null : new Date(sched.startsAt), endsAt = sched.endsAt === null ? null : new Date(sched.endsAt);
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.securityPolicyRollout.updateMany({ where: { id: r.id, state: 'applied', stage: 'pilot' }, data: { stage: 'full', widenedAt: at, widenedById: actor.userId, assignmentId } });
      if (!u.count) throw new ConflictException({ code: 'ROLLOUT_CHANGED', message: 'Someone else changed this rollout at the same moment.' });
      await this.createAssignment(tx, { id: assignmentId, policyId: p.id, tenantId: c.tenantId, customerId: c.customerId, scopeKind: c.scopeKind, siteId: c.siteId, groupId: c.groupId, endpointId: c.endpointId, value: c.value, exclude: false, createdById: actor.userId, at, startsAt, endsAt });
      const entry = (action: Parameters<AuditService['entry']>[0]['action'], meta: Record<string, unknown>) => tx.activityLog.create({
        data: this.audit.entry({ action, actorId: actor.userId, actorIp: actor.ip, tenantId: r.tenantId ?? undefined, customerId: r.customerId ?? undefined, resource: 'security_policy', resourceId: p.id, meta }),
      });
      await entry('SECURITY_POLICY_ASSIGNED', { policyId: p.id, assignmentId, scope: c.scopeKind, siteId: c.siteId, groupId: c.groupId, endpointId: c.endpointId, value: c.value, exclude: false, startsAt: startsAt?.toISOString() ?? null, endsAt: endsAt?.toISOString() ?? null, rolloutId: r.id, stage: 'full' });
      if (r.pilotAssignmentId) {
        const e = await tx.securityPolicyAssignment.updateMany({ where: { id: r.pilotAssignmentId, endedAt: null }, data: { endedAt: at, endedById: actor.userId, endReason: 'removed' } });
        if (e.count) await entry('SECURITY_POLICY_UNASSIGNED', { policyId: p.id, assignmentId: r.pilotAssignmentId, scope: 'group', groupId: r.pilotGroupId, exclude: false, rolloutId: r.id });
      }
      await entry('SECURITY_POLICY_ROLLOUT_WIDENED', { policyId: p.id, rolloutId: r.id, assignmentId, scope: c.scopeKind, startsAt: startsAt?.toISOString() ?? null, endsAt: endsAt?.toISOString() ?? null });
    });
    return this.get(actor, r.id);
  }

  /** Roll an assignment rollout back: end what it added. Never asks, as removing an assignment never does. */
  async rollback(actor: ActorContext, id: string, now = Date.now()) {
    this.acl.assertCapability(actor, CAP.SECURITY_CONFIGURE);
    const { r, p } = await this.rolloutToConfigure(actor, id);
    if (r.state !== 'applied') throw new ConflictException({ code: 'NOT_APPLIED', message: 'Only an applied rollout is rolled back.' });
    if (r.kind === 'revision') {
      throw new ConflictException({ code: 'ROLLBACK_IS_A_REVISION', message: 'A revision is rolled back by putting the previous revision back: propose it (rollbackOf), with its own preview and approval.' });
    }
    const at = new Date(now);
    const ids = [r.pilotAssignmentId, r.assignmentId].filter((x): x is string => !!x);
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.securityPolicyRollout.updateMany({ where: { id: r.id, state: 'applied' }, data: { state: 'rolled_back', rolledBackAt: at, rolledBackById: actor.userId } });
      if (!u.count) throw new ConflictException({ code: 'ROLLOUT_CHANGED', message: 'Someone else changed this rollout at the same moment.' });
      const entry = (action: Parameters<AuditService['entry']>[0]['action'], meta: Record<string, unknown>) => tx.activityLog.create({
        data: this.audit.entry({ action, actorId: actor.userId, actorIp: actor.ip, tenantId: r.tenantId ?? undefined, customerId: r.customerId ?? undefined, resource: 'security_policy', resourceId: p.id, meta }),
      });
      let ended = 0;
      for (const aid of ids) {
        const e = await tx.securityPolicyAssignment.updateMany({ where: { id: aid, endedAt: null }, data: { endedAt: at, endedById: actor.userId, endReason: 'removed' } });
        if (e.count) { ended++; await entry('SECURITY_POLICY_UNASSIGNED', { policyId: p.id, assignmentId: aid, rolloutId: r.id }); }
      }
      await entry('SECURITY_POLICY_ROLLOUT_ROLLED_BACK', { policyId: p.id, rolloutId: r.id, by: 'assignments_ended', ended });
    });
    return this.get(actor, r.id);
  }

  // ── Reads ─────────────────────────────────────────────────────────────────

  /** The rollouts this reader may see: of policies in their business, or global ones. */
  private visibleWhere(actor: ActorContext): Prisma.SecurityPolicyRolloutWhereInput {
    if (actor.isPlatformAdmin) return {};
    const own = this.ownBusiness(actor);
    return { OR: [{ customerId: own }, { customerId: null }] };
  }

  private async userNames(ids: (string | null)[]) {
    const u = [...new Set(ids.filter((x): x is string => !!x))];
    const rows = u.length ? await this.prisma.user.findMany({ where: { id: { in: u } }, select: { id: true, email: true, firstName: true, lastName: true } }) : [];
    return new Map(rows.map((x) => [x.id, [x.firstName, x.lastName].filter(Boolean).join(' ') || x.email]));
  }

  private summary(r: SecurityPolicyRollout, names: Map<string, string>, now: number) {
    const pred = (r.prediction ?? {}) as { full?: StoredPrediction };
    const full = decodePrediction(pred.full);
    const counts = full ? diffOf(full.rows).counts : null;
    const expired = r.state === 'pending_approval' && now > r.expiresAt.getTime();
    return {
      id: r.id, policyId: r.policyId, kind: r.kind, state: r.state, stateWords: expired ? 'Waiting for approval (expired: decline it)' : STATE_WORDS[r.state as RolloutState] ?? r.state,
      expired, stage: r.stage, needsApproval: r.needsApproval, change: this.changeView(this.changeOfLoose(r)), pilotGroupId: r.pilotGroupId, rollbackOfId: r.rollbackOfId,
      baseRevision: r.baseRevision, revisionNumber: r.revisionNumber, assignmentId: r.assignmentId, pilotAssignmentId: r.pilotAssignmentId,
      proposedAt: r.proposedAt.toISOString(), proposedBy: names.get(r.proposedById) ?? null, proposedByMe: false, expiresAt: r.expiresAt.toISOString(),
      decidedAt: r.decidedAt?.toISOString() ?? null, decidedBy: r.decidedById ? names.get(r.decidedById) ?? null : null,
      appliedAt: r.appliedAt?.toISOString() ?? null, widenedAt: r.widenedAt?.toISOString() ?? null, rolledBackAt: r.rolledBackAt?.toISOString() ?? null,
      rolledBackBy: r.rolledBackById ? names.get(r.rolledBackById) ?? null : null,
      predicted: counts, predictedAt: full ? new Date(full.at).toISOString() : null, devices: full?.rows.length ?? 0,
    };
  }
  /** A stored change for display only: a revision that no longer parses is still listed. */
  private changeOfLoose(r: SecurityPolicyRollout): Change {
    try { return this.changeOf(r); } catch { const c = r.change as Record<string, unknown>; return { kind: 'revision', document: { schema: 1, settings: [] } as unknown as RevisionDoc, digest: String(c.digest ?? ''), toRevision: null, rollbackOf: null }; }
  }

  /** One policy's rollouts, newest first. security:view, through the Center's scope. */
  async list(actor: ActorContext, q: Record<string, unknown>, now = Date.now()) {
    await this.center.scope(actor, { customerId: null, siteId: null });
    const policyId = typeof q.policyId === 'string' ? q.policyId : '';
    if (!ID_RE.test(policyId)) throw new BadRequestException({ code: 'BAD_ID', message: 'policyId is not an id.' });
    await this.policies.get(actor, policyId);
    const rows = await this.prisma.securityPolicyRollout.findMany({ where: { AND: [{ policyId }, this.visibleWhere(actor)] }, orderBy: { proposedAt: 'desc' }, take: ROLLOUT_LIST_MAX });
    const names = await this.userNames(rows.flatMap((r) => [r.proposedById, r.decidedById, r.rolledBackById]));
    return { mode: 'audit' as const, rollouts: rows.map((r) => ({ ...this.summary(r, names, now), proposedByMe: r.proposedById === actor.userId })) };
  }

  /**
   * One rollout: what it changes, who proposed and decided it, its stored
   * prediction and, once applied, predicted against observed per device
   * (verdictOf: a device not assessed since the change is awaiting
   * assessment, never "as predicted").
   */
  async get(actor: ActorContext, id: string, now = Date.now()) {
    const s = await this.center.scope(actor, { customerId: null, siteId: null });
    if (!ID_RE.test(id)) throw new NotFoundException('Rollout not found');
    const r = await this.prisma.securityPolicyRollout.findFirst({ where: { AND: [{ id }, this.visibleWhere(actor)] } });
    if (!r) throw new NotFoundException('Rollout not found');
    const policy = await this.policies.get(actor, r.policyId);
    const names = await this.userNames([r.proposedById, r.decidedById, r.rolledBackById, r.widenedById]);
    const pred = (r.prediction ?? {}) as { full?: StoredPrediction; pilot?: StoredPrediction };
    const full = decodePrediction(pred.full), pilot = decodePrediction(pred.pilot);
    const ids = full?.rows.map((x) => x.id) ?? [];
    const devices = ids.length ? await this.prisma.endpoint.findMany({ where: { AND: [s.where, { id: { in: ids } }] }, select: { id: true, name: true, hostname: true, customerId: true, siteId: true, platform: true, deviceClass: true } }) : [];
    const deviceNames = new Map(devices.map((d) => [d.id, d.hostname || d.name]));
    const out = {
      ...this.summary(r, names, now), proposedByMe: r.proposedById === actor.userId, mode: 'audit' as const,
      policy: { id: policy.id, name: policy.name, canConfigure: policy.canConfigure, currentRevision: policy.current?.number ?? 0 },
      widenedBy: r.widenedById ? names.get(r.widenedById) ?? null : null,
      canApprove: policy.canConfigure && r.state === 'pending_approval' && r.proposedById !== actor.userId && now <= r.expiresAt.getTime(),
      canDecline: policy.canConfigure && r.state === 'pending_approval',
      canWiden: policy.canConfigure && r.state === 'applied' && r.stage === 'pilot',
      canRollback: policy.canConfigure && r.state === 'applied',
      prediction: {
        full: full ? this.diffView(full.rows.filter((x) => deviceNames.has(x.id)), deviceNames) : null,
        pilot: pilot ? this.diffView(pilot.rows.filter((x) => deviceNames.has(x.id)), deviceNames) : null,
        hidden: ids.length - devices.length,
      },
      verification: null as null | Awaited<ReturnType<SecurityPolicyRolloutsService['verify']>>,
      enforcement: 'Enforcement is not available. Rolling out a policy changes only what devices are judged against; when enforcement is built it goes through the signed approval path.',
    };
    if (r.appliedAt && (r.state === 'applied' || r.state === 'rolled_back')) {
      const stagePred = r.stage === 'pilot' ? pilot : full;
      const since = r.stage === 'full' && r.widenedAt ? r.widenedAt : r.appliedAt;
      // Only the devices this reader can see: a device out of view is counted in prediction.hidden, never listed by id.
      if (stagePred) out.verification = await this.verify(r, stagePred.rows.filter((x) => deviceNames.has(x.id)), devices, since, deviceNames, now);
    }
    return out;
  }

  /** Predicted against observed now, per device in view. Reads only. */
  private async verify(r: SecurityPolicyRollout, predicted: DiffRow[], devices: DeviceRow[], since: Date, names: Map<string, string>, now: number) {
    const observed = await this.policies.simulate(devices, [], now);
    // The controls the policy names now: a device is assessed again when any of their findings is newer than the change.
    const latest = await this.policies.latestOf(r.policyId);
    const doc = latest ? parseRevision(latest.document) : null;
    const controls = doc?.ok ? doc.doc.settings.map((x) => x.control) : [];
    const fresh = devices.length && controls.length ? await this.prisma.endpointSecurityFinding.groupBy({
      by: ['endpointId'], where: { endpointId: { in: devices.map((d) => d.id) }, controlId: { in: controls }, checkedAt: { gt: since } }, _max: { checkedAt: true },
    }) : [];
    const assessed = new Set(fresh.map((x) => x.endpointId));
    const rows: (VerifyRow & { name: string; checkedSince: boolean })[] = predicted.map((x) => {
      const now0 = observed.get(x.id);
      const obs: Coverage | 'not_visible' = now0 === undefined ? 'not_visible' : now0[0];
      return { id: x.id, name: names.get(x.id) ?? 'A device', before: x.before, predicted: x.after, observed: obs, verdict: verdictOf(x.after, obs, assessed.has(x.id)), checkedSince: assessed.has(x.id) };
    });
    const sum = verifySummary(rows);
    const order = ['differs', 'awaiting_assessment', 'as_predicted', 'not_visible'];
    const interesting = rows.filter((x) => x.before !== x.predicted || x.verdict === 'differs').sort((a, b) => order.indexOf(a.verdict) - order.indexOf(b.verdict) || a.name.localeCompare(b.name));
    return {
      since: since.toISOString(), checkedAt: new Date(now).toISOString(), summary: sum,
      words: Object.fromEntries(Object.entries(VERDICT_WORDS)),
      devices: interesting.slice(0, 200).map((x) => ({
        id: x.id, name: x.name, before: x.before, predicted: x.predicted, observed: x.observed === 'not_visible' ? null : x.observed, verdict: x.verdict, verdictWords: VERDICT_WORDS[x.verdict],
        beforeWords: coverageWords(x.before), predictedWords: coverageWords(x.predicted), observedWords: x.observed === 'not_visible' ? 'Not in your view' : coverageWords(x.observed),
      })),
      more: interesting.length > 200,
    };
  }
}

