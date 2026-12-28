import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, OnModuleInit } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { PatchPolicyService } from '../patching/policies.service';
import { LinuxUpdatesService } from '../linux-updates/linux-updates.service';
import { LinuxRingsService } from '../linux-updates/linux-rings.service';
import { readRules } from '../linux-updates/linux-updates';
import { validTimezone } from '../actions/patch-policy';
import { randomBytes } from 'node:crypto';
import { SignerClient } from '../actions/signer.client';
import { LINUX_SCHEDULE_DOC_SCHEMA, MAX_SCHEDULE_ZONES, LinuxScheduleDoc, linuxScheduleCoverage, linuxScheduleDigest, validateLinuxScheduleDoc, type LinuxScheduleBinding } from '../actions/linux-schedule-doc';
import { pveFactsByDevice } from './pve-targets';
import {
  ASSIGN_MODES, LINUX_SCHEDULE_TEMPLATES, LinuxSchedule, OPEN_RUN, PHASES, PHASE_WORD, TARGET_KINDS,
  ACTION_FOR, admitAcrossPolicies, bandwidthWords, describeWindow, effectiveAssignment, holdsFor, inZone, mayRetry, nextRun, occurrencesFrom, openSegment, readSchedule, segmentsOf, step, zoneFor,
  type AssignmentLike, type BlackoutLike, type DeviceFacts, type PveFacts, type Phase, type RunLike, type RunStatus, type Span, type TargetKind,
} from './schedule';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const TAG_RE = /^[^\p{Cc}\p{Cf}\u2028\u2029]{1,64}$/u;
const NAME_RE = /^[^\p{Cc}\p{Cf}\u2028\u2029]{1,100}$/u;
/** Bounds on one sweep pass. */
const MAX_POLICIES = 500;
const MAX_DEVICES_PER_CUSTOMER = 2000;
const MAX_CALENDAR_ENTRIES = 500;


/**
 * What the sweep hands a phase's dispatcher: the computer, the window it may
 * run in (`notAfter` is the segment's end: a plan must not be valid past it)
 * and, for download and install, the policy's bandwidth limit (the batch 11
 * contract's `bandwidthKBps`).
 */
export interface LinuxDispatchRequest {
  phase: Phase;
  runId: string;
  tenantId: string | null;
  customerId: string;
  endpointId: string;
  policyId: string;
  policyRevision: number;
  windowKey: string;
  window: Span;
  notAfter: Date;
  attempt: number;
  catchUp: boolean;
  bandwidthKBps: number | null;
  /** 0.304: the zone this device's windows were read in (the signed schedule must name it). */
  zone: string;
}
export type { LinuxScheduleBinding };
/** ok with a jobId: the plan was requested and is followed by its job. ok without one: nothing was needed (said in `message`). */
export interface LinuxDispatchResult { ok: boolean; code: string; message: string; jobId?: string | null; retryable?: boolean }
/**
 * Filled in by the release that brings the action (part D: scan, download,
 * install; part F: reboot) with `LinuxMaintenanceService.registerDispatcher`.
 * It creates the plan through the same request path a person's request uses
 * (signer, approvals, blackouts, containment all apply); this service only
 * decides *when*. Until one is registered, a due run is recorded
 * `unavailable` and nothing is sent.
 */
export type LinuxPhaseDispatcher = (req: LinuxDispatchRequest) => Promise<LinuxDispatchResult>;

const TERMINAL_FAIL = ['FAILED', 'REJECTED', 'CANCELED', 'EXPIRED', 'REFUSED_BY_ENDPOINT', 'NOT_EXECUTED'];

const PolicyBody = z.object({ businessId: z.string().regex(ID_RE), name: z.string().trim().regex(NAME_RE), schedule: LinuxSchedule }).strict();
const UpdateBody = z.object({ name: z.string().trim().regex(NAME_RE), schedule: LinuxSchedule, revision: z.number().int().min(1) }).strict();
const DeleteBody = z.object({ revision: z.number().int().min(1) }).strict();
const TzBody = z.object({ businessId: z.string().regex(ID_RE), timezone: z.union([z.string().min(1).max(64), z.null()]) }).strict();
const AssignBody = z.object({
  businessId: z.string().regex(ID_RE),
  targetKind: z.enum(TARGET_KINDS),
  targetId: z.string().min(1).max(64),
  mode: z.enum(ASSIGN_MODES),
  policyId: z.string().regex(ID_RE).nullable(),
  priority: z.number().int().min(1).max(999).nullable(),
}).strict();

const zodWhy = (e: z.ZodError) => e.issues.slice(0, 3).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ').slice(0, 400);
const clip = (s: string, n = 300) => s.replace(/[\p{Cc}\p{Cf}]/gu, ' ').slice(0, n);

/**
 * Linux maintenance schedules (0.260, §262). The only writer of
 * LinuxMaintenancePolicy, LinuxMaintenanceAssignment, LinuxMaintenanceRun
 * and Customer.timezone.
 *
 * Reading (policies, a device's effective schedule, the calendar) needs
 * computers:view inside the customer; a device is read through
 * assertEndpointInScope. Writing needs the same approver reach as the Linux
 * approval rules (LinuxUpdatesService.approverRefusal): a schedule decides
 * when approved updates install and when computers restart. Every write is
 * audited in its own transaction, with before and after.
 *
 * `tick` is called by the patch policy sweep (no timer here).
 */
@Injectable()
export class LinuxMaintenanceService implements OnModuleInit {
  private readonly logger = new Logger('LinuxMaintenance');
  private readonly dispatchers = new Map<Phase, LinuxPhaseDispatcher>();
  private ticking = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly policies: PatchPolicyService,
    private readonly linuxUpdates: LinuxUpdatesService,
    private readonly rings: LinuxRingsService,
    private readonly signer: SignerClient,
  ) {}

  onModuleInit() { this.policies.attachLinuxMaintenance({ tick: (now) => this.tick(now) }); }

  /** A package-action release registers what each phase runs. One dispatcher per phase. */
  registerDispatcher(phase: Phase, fn: LinuxPhaseDispatcher) {
    if (this.dispatchers.has(phase)) throw new Error(`a dispatcher for ${phase} is already registered`);
    this.dispatchers.set(phase, fn);
  }
  /** Which phases have something to run in this build. */
  dispatchable(): Record<Phase, boolean> { return Object.fromEntries(PHASES.map((p) => [p, this.dispatchers.has(p)])) as Record<Phase, boolean>; }

  templates() { return LINUX_SCHEDULE_TEMPLATES.map((t) => ({ id: t.id, name: t.name, description: t.description, schedule: t.schedule })); }

  // ── Who ───────────────────────────────────────────────────────────────────

  private async customer(actor: ActorContext, businessId: unknown) {
    if (typeof businessId !== 'string' || !ID_RE.test(businessId)) throw new NotFoundException('Customer not found');
    await this.acl.assertBusinessInScope(actor, businessId);
    const b = await this.prisma.customer.findUnique({ where: { id: businessId }, select: { id: true, tenantId: true, name: true, timezone: true, isActive: true, isArchived: true } });
    if (!b || !b.isActive || b.isArchived) throw new NotFoundException('Customer not found');
    if (!this.acl.can(actor, CAP.COMPUTERS_VIEW)) throw new ForbiddenException({ code: 'NO_CAPABILITY', message: 'You need View devices.' });
    return b;
  }

  /** Why this person may not change this customer's maintenance schedules, or null. The Linux approvers. */
  private async editRefusal(actor: ActorContext, customerId: string): Promise<string | null> {
    const rs = await this.prisma.linuxApprovalRuleSet.findUnique({ where: { customerId }, select: { rules: true } });
    return this.linuxUpdates.approverRefusal(actor, customerId, rs ? readRules(rs.rules) : null);
  }
  private async assertEdit(actor: ActorContext, customerId: string) {
    const why = await this.editRefusal(actor, customerId);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why.replace('approve Linux updates and change these rules', 'change Linux maintenance schedules') });
  }

  // ── Policies ──────────────────────────────────────────────────────────────

  async list(actor: ActorContext, businessId: unknown) {
    const b = await this.customer(actor, businessId);
    const [pols, asg] = await Promise.all([
      this.prisma.linuxMaintenancePolicy.findMany({ where: { customerId: b.id }, orderBy: { name: 'asc' }, take: 200 }),
      this.prisma.linuxMaintenanceAssignment.findMany({ where: { customerId: b.id }, orderBy: { createdAt: 'asc' }, take: 2000 }),
    ]);
    const names = await this.targetNames(b.id, asg);
    const why = await this.editRefusal(actor, b.id);
    // 0.304: each policy's standing on the approval signer (a waiting one is asked again, bounded).
    const signerOf = new Map<string, Awaited<ReturnType<LinuxMaintenanceService['signerView']>>>();
    for (const p of pols) signerOf.set(p.id, await this.signerView(p, new Date()));
    // What an assignment may name: this customer's sites and groups, and the Linux devices (and their tags) this person sees.
    const [sites, groups, linux, pve] = await Promise.all([
      this.prisma.site.findMany({ where: { customerId: b.id }, select: { id: true, name: true, timezone: true }, orderBy: { name: 'asc' }, take: 500 }),
      this.prisma.endpointGroup.findMany({ where: { customerId: b.id }, select: { id: true, name: true }, orderBy: { name: 'asc' }, take: 500 }),
      this.prisma.endpoint.findMany({
        where: { AND: [this.acl.endpointVisibilityWhere(actor, b.id), { customerId: b.id, status: { not: 'ARCHIVED' }, platform: { equals: 'Linux', mode: 'insensitive' } }] },
        select: { id: true, name: true, hostname: true, tags: { select: { tag: true } } }, orderBy: { name: 'asc' }, take: 2000,
      }),
      this.pveTargets(b.id),
    ]);
    return {
      targets: {
        sites: sites.map((x) => ({ id: x.id, name: x.name, timezone: x.timezone })), groups,
        devices: linux.map((e) => ({ id: e.id, name: e.hostname ?? e.name })),
        tags: [...new Set(linux.flatMap((e) => e.tags.map((t) => t.tag)))].sort().slice(0, 500),
        // 0.306 (pm.linux-schedule-proxmox-targets): empty, and so not drawn, for a customer with no Proxmox VE.
        ...pve,
      },
      businessId: b.id, timezone: b.timezone, mayEdit: !why, why,
      dispatchable: this.dispatchable(),
      policies: pols.map((p) => {
        const s = readSchedule(p.schedule);
        return {
          id: p.id, name: p.name, revision: p.revision, schedule: s, unreadable: !s, updatedAt: p.updatedAt.toISOString(),
          words: s ? Object.fromEntries(PHASES.map((ph) => [ph, describeWindow(s[ph])])) : null,
          assignments: asg.filter((a) => a.policyId === p.id).length,
          signer: signerOf.get(p.id) ?? null,
        };
      }),
      assignments: asg.map((a) => ({ id: a.id, targetKind: a.targetKind, targetId: a.targetId, target: names.get(`${a.targetKind}:${a.targetId}`) ?? null, mode: a.mode, policyId: a.policyId, priority: a.priority })),
      templates: this.templates(),
    };
  }

  /** 0.306: the customer's Proxmox VE clusters, nodes and containers an assignment may name (bounded). */
  private async pveTargets(customerId: string) {
    const [clusters, nodes, cts] = await Promise.all([
      this.prisma.pveCluster.findMany({ where: { customerId }, select: { id: true, name: true }, orderBy: { name: 'asc' }, take: 200 }),
      this.prisma.pveNode.findMany({ where: { customerId }, select: { id: true, name: true, cluster: { select: { name: true } } }, orderBy: { name: 'asc' }, take: 500 }),
      this.prisma.pveGuest.findMany({ where: { customerId, kind: 'lxc', retiredAt: null, template: false }, select: { id: true, vmid: true, name: true, cluster: { select: { name: true } } }, orderBy: { vmid: 'asc' }, take: 2000 }),
    ]);
    return {
      clusters: clusters.map((c) => ({ id: c.id, name: c.name })),
      nodes: nodes.map((n) => ({ id: n.id, name: `${n.cluster.name} / ${n.name}` })),
      containers: cts.map((g) => ({ id: g.id, name: `${g.cluster.name} / CT ${g.vmid} ${g.name}` })),
    };
  }

  private async targetNames(customerId: string, asg: { targetKind: string; targetId: string }[]): Promise<Map<string, string>> {
    const ids = (k: string) => asg.filter((a) => a.targetKind === k).map((a) => a.targetId);
    const [sites, groups, eps, cust] = await Promise.all([
      ids('site').length ? this.prisma.site.findMany({ where: { id: { in: ids('site') }, customerId }, select: { id: true, name: true } }) : [],
      ids('group').length ? this.prisma.endpointGroup.findMany({ where: { id: { in: ids('group') }, customerId }, select: { id: true, name: true } }) : [],
      ids('endpoint').length ? this.prisma.endpoint.findMany({ where: { id: { in: ids('endpoint') }, customerId }, select: { id: true, name: true, hostname: true } }) : [],
      this.prisma.customer.findUnique({ where: { id: customerId }, select: { name: true } }),
    ]);
    const m = new Map<string, string>();
    for (const s of sites) m.set(`site:${s.id}`, s.name);
    for (const g of groups) m.set(`group:${g.id}`, g.name);
    for (const e of eps) m.set(`endpoint:${e.id}`, e.hostname ?? e.name);
    for (const a of asg) if (a.targetKind === 'tag') m.set(`tag:${a.targetId}`, a.targetId);
    if (cust) m.set(`customer:${customerId}`, cust.name);
    if (asg.some((a) => a.targetKind === 'cluster' || a.targetKind === 'node' || a.targetKind === 'container')) {
      const pve = await this.pveTargets(customerId);
      for (const c of pve.clusters) m.set(`cluster:${c.id}`, c.name);
      for (const n of pve.nodes) m.set(`node:${n.id}`, n.name);
      for (const g of pve.containers) m.set(`container:${g.id}`, g.name);
    }
    return m;
  }

  async create(actor: ActorContext, raw: unknown) {
    const p = PolicyBody.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'BAD_SCHEDULE', message: zodWhy(p.error) });
    const b = await this.customer(actor, p.data.businessId);
    await this.assertEdit(actor, b.id);
    const row = await this.prisma.$transaction(async (tx) => {
      const r = await tx.linuxMaintenancePolicy.create({ data: { tenantId: b.tenantId, customerId: b.id, name: p.data.name, schedule: p.data.schedule, createdById: actor.userId, updatedById: actor.userId } });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'LINUX_MAINTENANCE_POLICY_CREATED', actorId: actor.userId, actorIp: actor.ip, tenantId: b.tenantId, customerId: b.id,
        resource: 'linux_maintenance_policy', resourceId: r.id, meta: { name: r.name, after: p.data.schedule, viaTechnicianAssignment: !!actor.technician },
      }) });
      return r;
    }).catch((e) => this.conflict(e, 'NAME_TAKEN', 'A maintenance policy of that name exists for this customer.'));
    return { id: row.id };
  }

  private async policyOf(actor: ActorContext, id: string) {
    if (!ID_RE.test(id)) throw new NotFoundException('Maintenance policy not found');
    const r = await this.prisma.linuxMaintenancePolicy.findUnique({ where: { id } });
    if (!r) throw new NotFoundException('Maintenance policy not found');
    await this.customer(actor, r.customerId).catch(() => { throw new NotFoundException('Maintenance policy not found'); });
    return r;
  }

  async update(actor: ActorContext, id: string, raw: unknown) {
    const cur = await this.policyOf(actor, id);
    const p = UpdateBody.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'BAD_SCHEDULE', message: zodWhy(p.error) });
    await this.assertEdit(actor, cur.customerId);
    if (p.data.revision !== cur.revision) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'Someone changed this policy since you opened it. Reload and try again.' });
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.linuxMaintenancePolicy.updateMany({ where: { id, revision: cur.revision }, data: { name: p.data.name, schedule: p.data.schedule, revision: cur.revision + 1, updatedById: actor.userId, updatedAt: new Date() } });
      if (!u.count) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'Someone changed this policy at the same moment. Reload and try again.' });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'LINUX_MAINTENANCE_POLICY_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: cur.tenantId ?? undefined, customerId: cur.customerId,
        resource: 'linux_maintenance_policy', resourceId: id,
        meta: { name: { before: cur.name, after: p.data.name }, before: cur.schedule, after: p.data.schedule, revision: cur.revision + 1, viaTechnicianAssignment: !!actor.technician },
      }) });
    }).catch((e) => this.conflict(e, 'NAME_TAKEN', 'A maintenance policy of that name exists for this customer.'));
    // 0.304: a signed schedule no longer describes what runs: revoked, and the new revision proposed.
    const signer = await this.afterChange(actor, id);
    return { id, revision: cur.revision + 1, signer };
  }

  /** Delete a policy: its assignments go with it (each named in the audit row), and its run records. */
  async remove(actor: ActorContext, id: string, raw: unknown) {
    const cur = await this.policyOf(actor, id);
    const p = DeleteBody.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'BAD_REQUEST', message: zodWhy(p.error) });
    await this.assertEdit(actor, cur.customerId);
    if (p.data.revision !== cur.revision) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'Someone changed this policy since you opened it. Reload and try again.' });
    await this.prisma.$transaction(async (tx) => {
      const asg = await tx.linuxMaintenanceAssignment.findMany({ where: { policyId: id }, select: { targetKind: true, targetId: true } });
      const d = await tx.linuxMaintenancePolicy.deleteMany({ where: { id, revision: cur.revision } });
      if (!d.count) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'Someone changed this policy at the same moment. Reload and try again.' });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'LINUX_MAINTENANCE_POLICY_DELETED', actorId: actor.userId, actorIp: actor.ip, tenantId: cur.tenantId ?? undefined, customerId: cur.customerId,
        resource: 'linux_maintenance_policy', resourceId: id, meta: { name: cur.name, before: cur.schedule, assignmentsRemoved: asg, viaTechnicianAssignment: !!actor.technician },
      }) });
    });
    // 0.304: its signed schedule, if any, is revoked on the signer too.
    await this.afterChange(actor, id, { signerScheduleId: cur.signerScheduleId });
    return { deleted: true };
  }

  async setTimezone(actor: ActorContext, raw: unknown) {
    const p = TzBody.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'BAD_TIMEZONE', message: zodWhy(p.error) });
    if (p.data.timezone !== null && !validTimezone(p.data.timezone)) throw new BadRequestException({ code: 'BAD_TIMEZONE', message: 'Not a time zone this server knows (an IANA name, e.g. America/New_York).' });
    const b = await this.customer(actor, p.data.businessId);
    await this.assertEdit(actor, b.id);
    await this.prisma.$transaction(async (tx) => {
      await tx.customer.update({ where: { id: b.id }, data: { timezone: p.data.timezone } });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'LINUX_MAINTENANCE_TIMEZONE_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: b.tenantId, customerId: b.id,
        resource: 'customer', resourceId: b.id, meta: { before: b.timezone, after: p.data.timezone },
      }) });
    });
    return { timezone: p.data.timezone };
  }

  // ── Assignments ───────────────────────────────────────────────────────────

  /** Assign (or exclude) one target; an existing assignment of the same target is replaced, audited with both. */
  async assign(actor: ActorContext, raw: unknown) {
    const p = AssignBody.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'BAD_ASSIGNMENT', message: zodWhy(p.error) });
    const v = p.data;
    const b = await this.customer(actor, v.businessId);
    await this.assertEdit(actor, b.id);
    if ((v.mode === 'assign') !== !!v.policyId) throw new BadRequestException({ code: 'BAD_ASSIGNMENT', message: 'An assignment names a policy; an exclusion names none.' });
    if ((v.targetKind === 'group' || v.targetKind === 'tag') !== (v.priority !== null)) throw new BadRequestException({ code: 'BAD_ASSIGNMENT', message: 'A group or tag assignment has a priority (1 first); others have none.' });
    if (v.policyId && !(await this.prisma.linuxMaintenancePolicy.findFirst({ where: { id: v.policyId, customerId: b.id }, select: { id: true } }))) throw new NotFoundException('Maintenance policy not found');
    await this.assertTarget(actor, b.id, v.targetKind, v.targetId);
    const before = await this.prisma.linuxMaintenanceAssignment.findUnique({ where: { customerId_targetKind_targetId: { customerId: b.id, targetKind: v.targetKind, targetId: v.targetId } } });
    const row = await this.prisma.$transaction(async (tx) => {
      if (before) await tx.linuxMaintenanceAssignment.delete({ where: { id: before.id } });
      const r = await tx.linuxMaintenanceAssignment.create({ data: { tenantId: b.tenantId, customerId: b.id, policyId: v.policyId, targetKind: v.targetKind, targetId: v.targetId, mode: v.mode, priority: v.priority, createdById: actor.userId } });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'LINUX_MAINTENANCE_ASSIGNED', actorId: actor.userId, actorIp: actor.ip, tenantId: b.tenantId, customerId: b.id,
        resource: 'linux_maintenance_assignment', resourceId: r.id,
        meta: { targetKind: v.targetKind, targetId: v.targetId, mode: v.mode, policyId: v.policyId, priority: v.priority, before: before ? { mode: before.mode, policyId: before.policyId, priority: before.priority } : null },
      }) });
      return r;
    }).catch((e) => this.conflict(e, 'PRIORITY_TAKEN', `Another ${v.targetKind} assignment of this customer has priority ${v.priority}. Choose another.`));
    return { id: row.id };
  }

  /** The target must be this customer's own, and visible to this person. A device must be a Linux one. */
  private async assertTarget(actor: ActorContext, customerId: string, kind: TargetKind, id: string) {
    const nf = () => new NotFoundException({ code: 'TARGET_NOT_FOUND', message: 'Not found in this customer.' });
    switch (kind) {
      case 'customer': if (id !== customerId) throw nf(); return;
      case 'site': if (!ID_RE.test(id) || !(await this.prisma.site.findFirst({ where: { id, customerId }, select: { id: true } }))) throw nf(); return;
      case 'group': if (!ID_RE.test(id) || !(await this.prisma.endpointGroup.findFirst({ where: { id, customerId }, select: { id: true } }))) throw nf(); return;
      case 'tag': if (!TAG_RE.test(id) || id.trim() !== id) throw new BadRequestException({ code: 'BAD_ASSIGNMENT', message: 'A tag is 1 to 64 printable characters.' }); return;
      // 0.306 (pm.linux-schedule-proxmox-targets): this customer's discovered cluster, node or container.
      case 'cluster': if (!ID_RE.test(id) || !(await this.prisma.pveCluster.findFirst({ where: { id, customerId }, select: { id: true } }))) throw nf(); return;
      case 'node': if (!ID_RE.test(id) || !(await this.prisma.pveNode.findFirst({ where: { id, customerId }, select: { id: true } }))) throw nf(); return;
      case 'container': {
        if (!ID_RE.test(id)) throw nf();
        const g = await this.prisma.pveGuest.findFirst({ where: { id, customerId }, select: { kind: true, retiredAt: true, template: true } });
        if (!g) throw nf();
        if (g.kind !== 'lxc') throw new BadRequestException({ code: 'NOT_A_CONTAINER', message: 'A container assignment names a container (a VM follows its cluster or node, or its own device).' });
        if (g.retiredAt || g.template) throw new ConflictException({ code: 'CONTAINER_NOT_SCHEDULABLE', message: g.retiredAt ? 'This container identity was retired; assign the current one.' : 'A template is never patched.' });
        return;
      }
      case 'endpoint': {
        if (!ID_RE.test(id)) throw nf();
        await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_VIEW).catch(() => { throw nf(); });
        const e = await this.prisma.endpoint.findFirst({ where: { id, customerId }, select: { platform: true } });
        if (!e) throw nf();
        if (!/^linux$/i.test(e.platform ?? '')) throw new BadRequestException({ code: 'NOT_LINUX', message: 'Maintenance policies schedule Linux devices only.' });
        return;
      }
    }
  }

  async unassign(actor: ActorContext, id: string) {
    if (!ID_RE.test(id)) throw new NotFoundException('Assignment not found');
    const a = await this.prisma.linuxMaintenanceAssignment.findUnique({ where: { id } });
    if (!a) throw new NotFoundException('Assignment not found');
    await this.customer(actor, a.customerId).catch(() => { throw new NotFoundException('Assignment not found'); });
    await this.assertEdit(actor, a.customerId);
    await this.prisma.$transaction(async (tx) => {
      const d = await tx.linuxMaintenanceAssignment.deleteMany({ where: { id } });
      if (!d.count) throw new NotFoundException('Assignment not found');
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'LINUX_MAINTENANCE_UNASSIGNED', actorId: actor.userId, actorIp: actor.ip, tenantId: a.tenantId ?? undefined, customerId: a.customerId,
        resource: 'linux_maintenance_assignment', resourceId: id, meta: { targetKind: a.targetKind, targetId: a.targetId, mode: a.mode, policyId: a.policyId, priority: a.priority },
      }) });
    });
    return { deleted: true };
  }

  private conflict(e: unknown, code: string, message: string): never {
    if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code, message });
    throw e;
  }

  // ── The approval signer (0.304, pm.linux-schedule-signer-window) ─────────
  //
  // A schedule is signed into a document the approval signer holds
  // (actions/linux-schedule-doc.ts) when someone who may edit it sends it,
  // and again after every change (a change revokes the signed one first:
  // nothing edited is ever covered by an older approval). A plan the sweep
  // asks for is bound to it only while the signer says ACTIVE and the
  // schedule and zones are exactly what was signed; otherwise it is the
  // portal's hold, as before 0.304, and its reason says so. A policy from
  // before 0.304 has no record: unsigned, never trusted by default.

  /** The zones a schedule's windows are read in: its own, or every valid zone of the customer and its sites. */
  private async zonesFor(customerId: string, s: LinuxSchedule): Promise<string[]> {
    if (s.timezone) return [s.timezone];
    const [c, sites] = await Promise.all([
      this.prisma.customer.findUnique({ where: { id: customerId }, select: { timezone: true } }),
      this.prisma.site.findMany({ where: { customerId }, select: { timezone: true }, take: 500 }),
    ]);
    return [...new Set([c?.timezone ?? null, ...sites.map((x) => x.timezone)].filter((z): z is string => !!z && validTimezone(z)))].sort();
  }

  private async coverageOf(p: { id: string; customerId: string; schedule: Prisma.JsonValue }): Promise<string | null> {
    const s = readSchedule(p.schedule);
    if (!s) return null;
    const zones = await this.zonesFor(p.customerId, s);
    return zones.length ? linuxScheduleCoverage({ businessId: p.customerId, policyId: p.id, schedule: s, zones }) : null;
  }

  /** The signer's standing of one policy, for the console. `current` false: edited since (or its zones changed). */
  async signerView(p: { id: string; customerId: string; schedule: Prisma.JsonValue; revision: number; signerScheduleId: string | null; signerStatus: string | null; signerCoverage: string | null; signerRevision: number | null; signerApprovalUrl: string | null; signerMessage: string | null; signerCheckedAt: Date | null; signerDigest: string | null }, now: Date) {
    if (!this.signer.configured()) return { state: 'no_signer' as const, message: 'No approval signer is configured: the schedule is the portal\'s hold only.', approvalUrl: null, revision: null };
    if (!p.signerScheduleId) return { state: 'unsigned' as const, message: p.signerMessage ?? 'Not signed: the windows are the portal\'s hold only. Send it to the approval signer.', approvalUrl: null, revision: null };
    let status = p.signerStatus;
    if (status === 'AWAITING_APPROVAL' || status === 'ACTIVE') status = (await this.refreshSigner(p, now)) ?? status;
    const current = p.signerCoverage === await this.coverageOf(p);
    const state = !current ? 'changed' as const : status === 'ACTIVE' ? 'signed' as const : status === 'AWAITING_APPROVAL' ? 'awaiting' as const : 'not_signed' as const;
    const message = state === 'changed' ? 'The schedule or its time zones changed since it was signed: the portal\'s hold only until it is sent again.'
      : state === 'signed' ? `Signed (revision ${p.signerRevision}): the approval signer refuses a scheduled plan outside these windows.`
        : state === 'awaiting' ? `Revision ${p.signerRevision} awaits two approvers on the approval signer. Until then the portal's hold only.`
          : `${(status ?? 'refused').toLowerCase().replace(/_/g, ' ')} on the approval signer${p.signerMessage ? `: ${p.signerMessage}` : ''}. The portal's hold only.`;
    return { state, message, approvalUrl: state === 'awaiting' ? p.signerApprovalUrl : null, revision: p.signerRevision };
  }

  /** Ask the signer for a record's status (bounded), mirror it, and return it. Null when the signer did not answer. */
  private async refreshSigner(p: { id: string; signerScheduleId: string | null; signerStatus: string | null; signerDigest: string | null }, now: Date): Promise<string | null> {
    if (!p.signerScheduleId) return null;
    const r = await this.signer.linuxScheduleStatus(p.signerScheduleId).catch(() => null);
    if (!r) return null;
    const st = r.status === 200 && r.body.digest === p.signerDigest && typeof r.body.status === 'string' ? r.body.status : r.status === 404 ? 'REVOKED' : null;
    if (!st || !['AWAITING_APPROVAL', 'ACTIVE', 'REJECTED', 'REVOKED', 'EXPIRED'].includes(st)) return null;
    if (st !== p.signerStatus) await this.prisma.linuxMaintenancePolicy.updateMany({ where: { id: p.id, signerScheduleId: p.signerScheduleId }, data: { signerStatus: st, signerCheckedAt: now } });
    return st;
  }

  /**
   * Send the policy's current schedule to the approval signer. Whoever may
   * edit it may send it; two other people approve it there (none in direct
   * mode). A record the signer already holds for this policy is revoked first.
   */
  async proposeToSigner(actor: ActorContext, id: string, now = new Date()) {
    const cur = await this.policyOf(actor, id);
    await this.assertEdit(actor, cur.customerId);
    return this.propose(actor.userId, actor.ip, cur.id, now, 'sent');
  }

  private async propose(userId: string, ip: string | undefined, id: string, now: Date, why: 'sent' | 'changed') {
    const cur = await this.prisma.linuxMaintenancePolicy.findUnique({ where: { id } });
    if (!cur) throw new NotFoundException('Maintenance policy not found');
    if (!this.signer.configured()) throw new ConflictException({ code: 'APPROVAL_SIGNER_NOT_CONFIGURED', message: 'No approval signer is configured: the schedule stays the portal\'s hold.' });
    const caps = await this.signer.capabilities().catch(() => null);
    if (caps?.status !== 200 || (caps.body as { linuxSchedules?: number }).linuxSchedules !== 1) throw new ConflictException({ code: 'SIGNER_TOO_OLD', message: 'The approval signer cannot hold a Linux maintenance schedule yet: reinstall it from 0.304 or later.' });
    const s = readSchedule(cur.schedule);
    if (!s) throw new ConflictException({ code: 'SCHEDULE_UNREADABLE', message: 'This schedule cannot be read, so it cannot be signed. Save it again.' });
    const zones = await this.zonesFor(cur.customerId, s);
    if (!zones.length) throw new ConflictException({ code: 'NO_TIMEZONE', message: 'Neither the policy, its customer nor a site names a time zone: nothing is scheduled, so there is nothing to sign.' });
    if (zones.length > MAX_SCHEDULE_ZONES) throw new ConflictException({ code: 'TOO_MANY_ZONES', message: `This customer's sites use more than ${MAX_SCHEDULE_ZONES} time zones; give the policy its own zone to sign it.` });
    const [biz, user] = await Promise.all([
      this.prisma.customer.findUnique({ where: { id: cur.customerId }, select: { name: true } }),
      this.prisma.user.findUnique({ where: { id: userId }, select: { firstName: true, lastName: true, email: true } }),
    ]);
    const doc: LinuxScheduleDoc = {
      schema: LINUX_SCHEDULE_DOC_SCHEMA, scheduleId: randomBytes(16).toString('hex'), businessId: cur.customerId, businessName: (biz?.name ?? cur.customerId).slice(0, 120),
      policyId: cur.id, revision: cur.revision, name: cur.name.slice(0, 120), schedule: s, zones,
      createdBy: { userId, name: ([user?.firstName, user?.lastName].filter(Boolean).join(' ') || user?.email || userId).slice(0, 120) },
      reason: `Linux maintenance policy "${cur.name}", revision ${cur.revision} (${why === 'changed' ? 'the schedule changed' : 'sent for signing'}).`.slice(0, 500),
      createdAt: now.toISOString(),
    };
    const parsed = LinuxScheduleDoc.safeParse(doc);
    const v = parsed.success ? validateLinuxScheduleDoc(parsed.data, now) : { ok: false as const, reason: 'invalid_schedule', message: parsed.error.issues.slice(0, 2).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ') };
    if (!v.ok) throw new BadRequestException({ code: v.reason.toUpperCase(), message: v.message });
    if (cur.signerScheduleId) await this.signer.revokeLinuxSchedule(cur.signerScheduleId, `replaced by revision ${cur.revision}`).catch(() => null);
    const r = await this.signer.submitLinuxSchedule(doc);
    if (r.status !== 201 || r.body.digest !== linuxScheduleDigest(doc) || !r.body.status) {
      await this.prisma.linuxMaintenancePolicy.updateMany({ where: { id, revision: cur.revision }, data: { signerScheduleId: null, signerDigest: null, signerCoverage: null, signerRevision: null, signerStatus: null, signerApprovalUrl: null, signerMessage: clip(`The approval signer refused it: ${r.body.message ?? r.body.error ?? r.status}`), signerCheckedAt: now } });
      throw new ConflictException({ code: 'SIGNER_REFUSED', signerCode: r.body.error ?? null, message: r.body.message ?? r.body.error ?? 'The approval signer refused the schedule.' });
    }
    const w = await this.prisma.linuxMaintenancePolicy.updateMany({
      where: { id, revision: cur.revision },
      data: { signerScheduleId: doc.scheduleId, signerDigest: r.body.digest, signerCoverage: linuxScheduleCoverage(doc), signerRevision: cur.revision, signerStatus: r.body.status, signerApprovalUrl: r.body.approvalUrl ?? null, signerMessage: null, signerCheckedAt: now },
    });
    if (!w.count) {
      await this.signer.revokeLinuxSchedule(doc.scheduleId, 'the policy changed while it was proposed').catch(() => null);
      throw new ConflictException({ code: 'POLICY_CHANGED', message: 'The policy changed while it was sent; nothing is signed. Send it again.' });
    }
    await this.audit.log({ action: 'LINUX_MAINTENANCE_POLICY_CHANGED', actorId: userId, actorIp: ip, tenantId: cur.tenantId ?? undefined, customerId: cur.customerId, resource: 'linux_maintenance_policy', resourceId: id,
      meta: { signer: 'proposed', scheduleId: doc.scheduleId, digest: r.body.digest, revision: cur.revision, zones, status: r.body.status, direct: r.body.direct === true, why } });
    return { scheduleId: doc.scheduleId, status: r.body.status, direct: r.body.direct === true, approvalUrl: r.body.approvalUrl ?? null };
  }

  /**
   * After a change: the signed record no longer describes the schedule, so it
   * is revoked (best effort; the coverage check refuses it anyway) and, when
   * the signer can hold one, the new revision is proposed. Never fails the save.
   */
  async afterChange(actor: ActorContext, id: string, deleted: { signerScheduleId: string | null } | null = null) {
    const prior = deleted ?? await this.prisma.linuxMaintenancePolicy.findUnique({ where: { id }, select: { signerScheduleId: true } });
    if (!prior?.signerScheduleId || !this.signer.configured()) return null;
    if (deleted) { await this.signer.revokeLinuxSchedule(prior.signerScheduleId, 'the maintenance policy was deleted').catch(() => null); return null; }
    try { return await this.propose(actor.userId, actor.ip, id, new Date(), 'changed'); } catch (e) {
      const b = (e as { getResponse?: () => { message?: string } }).getResponse?.();
      await this.prisma.linuxMaintenancePolicy.updateMany({ where: { id, signerScheduleId: prior.signerScheduleId }, data: { signerStatus: 'REVOKED', signerMessage: clip(`Changed; not sent again: ${b?.message ?? (e as Error).message}`) } });
      await this.signer.revokeLinuxSchedule(prior.signerScheduleId, 'the schedule changed').catch(() => null);
      return null;
    }
  }

  /**
   * What a scheduled plan is asked for under: the signed record, only while
   * the signer says ACTIVE and the schedule and zones are exactly what it
   * holds; null otherwise (the portal's hold only). A scan on return is
   * outside every window and is never bound.
   */
  async binding(policyId: string, phase: Phase, zone: string, catchUp: boolean, now = new Date()): Promise<LinuxScheduleBinding | null> {
    if (catchUp || !this.signer.configured()) return null;
    const p = await this.prisma.linuxMaintenancePolicy.findUnique({ where: { id: policyId } });
    if (!p?.signerScheduleId || !p.signerDigest || p.signerCoverage !== await this.coverageOf(p)) return null;
    const st = await this.refreshSigner(p, now);
    return st === 'ACTIVE' ? { scheduleId: p.signerScheduleId, digest: p.signerDigest, phase, zone } : null;
  }

  // ── Facts the calculator needs ────────────────────────────────────────────

  private async facts(customerId: string, where: Prisma.EndpointWhereInput, now: Date) {
    const eps = await this.prisma.endpoint.findMany({
      where: { AND: [where, { customerId, status: { not: 'ARCHIVED' }, platform: { equals: 'Linux', mode: 'insensitive' } }] },
      select: {
        id: true, name: true, hostname: true, siteId: true, isOnline: true, tenantId: true, macAddress: true, linuxWorkerSha256: true,
        site: { select: { timezone: true } },
        groupMemberships: { select: { endpointGroupId: true } },
        tags: { select: { tag: true } },
        linuxUpdateInventory: { select: { rebootRequired: true, pmKind: true } },
      },
      orderBy: { id: 'asc' }, take: MAX_DEVICES_PER_CUSTOMER,
    });
    const [asg, pols, cust, blackouts] = await Promise.all([
      this.prisma.linuxMaintenanceAssignment.findMany({ where: { customerId } }),
      this.prisma.linuxMaintenancePolicy.findMany({ where: { customerId }, take: MAX_POLICIES }),
      this.prisma.customer.findUnique({ where: { id: customerId }, select: { timezone: true, tenantId: true } }),
      this.prisma.patchBlackout.findMany({ where: { endedAt: null, endsAt: { gt: new Date(now.getTime() - 86_400_000) }, OR: [{ customerId: null }, { customerId }] }, orderBy: { startsAt: 'asc' }, take: 100, select: { name: true, startsAt: true, endsAt: true, endedAt: true } }),
    ]);
    const polById = new Map(pols.map((p) => [p.id, { ...p, parsed: readSchedule(p.schedule) }]));
    const asgs: AssignmentLike[] = asg.map((a) => ({ id: a.id, targetKind: a.targetKind as TargetKind, targetId: a.targetId, mode: a.mode as 'assign' | 'exclude', policyId: a.policyId, priority: a.priority }));
    // 0.306 (pm.linux-schedule-proxmox-targets): which Proxmox VE guest each device is, read only when an assignment names one.
    const pveOf = asgs.some((a) => a.targetKind === 'cluster' || a.targetKind === 'node' || a.targetKind === 'container') ? await this.pveFacts(customerId, eps) : new Map<string, PveFacts>();
    const devices = eps.map((e) => {
      const f: DeviceFacts = { id: e.id, customerId, siteId: e.siteId, groupIds: new Set(e.groupMemberships.map((g) => g.endpointGroupId)), tags: new Set(e.tags.map((t) => t.tag)), pve: pveOf.get(e.id) ?? null };
      const eff = effectiveAssignment(f, asgs);
      const pol = eff.policyId ? polById.get(eff.policyId) ?? null : null;
      const zone = pol ? zoneFor({ policy: pol.parsed?.timezone ?? null, site: e.site?.timezone ?? null, customer: cust?.timezone ?? null }) : null;
      return { e, f, eff, pol, zone };
    });
    return { devices, asg, polById, cust, blackouts: blackouts as BlackoutLike[] };
  }

  private async pveFacts(customerId: string, eps: { id: string; macAddress: string | null; linuxWorkerSha256: string | null }[]): Promise<Map<string, PveFacts>> {
    const [guests, nodes, workers] = await Promise.all([
      this.prisma.pveGuest.findMany({ where: { customerId, retiredAt: null }, select: { id: true, clusterId: true, node: true, kind: true, linkedEndpointId: true, hwaddrs: true, retiredAt: true }, take: 5000 }),
      this.prisma.pveNode.findMany({ where: { customerId }, select: { id: true, clusterId: true, name: true, endpointId: true }, take: 1000 }),
      // Every device of the customer with a worker, as the Proxmox page matches them (methodsOf), not only these Linux ones.
      this.prisma.endpoint.findMany({ where: { customerId, linuxWorkerSha256: { not: null } }, select: { id: true, macAddress: true }, take: 5000 }),
    ]);
    const devs = new Map(workers.map((w) => [w.id, { id: w.id, macAddress: w.macAddress, hasWorker: true }]));
    for (const e of eps) if (!devs.has(e.id)) devs.set(e.id, { id: e.id, macAddress: e.macAddress, hasWorker: !!e.linuxWorkerSha256 });
    return pveFactsByDevice([...devs.values()], guests, nodes);
  }

  // ── One device ────────────────────────────────────────────────────────────

  /** One Linux device's effective maintenance policy, which assignment won and why, and its next scan, download, install and reboot. */
  async effectiveForDevice(actor: ActorContext, endpointId: string, now = new Date()) {
    if (!ID_RE.test(endpointId)) throw new NotFoundException('Computer not found');
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { id: true, customerId: true, platform: true } });
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    if (!/^linux$/i.test(ep.platform ?? '')) return { endpointId, linux: false };
    const { devices, asg, blackouts, cust, polById } = await this.facts(ep.customerId, { id: endpointId }, now);
    const d = devices[0];
    if (!d) throw new NotFoundException('Computer not found');
    const names = await this.targetNames(ep.customerId, asg);
    for (const p of polById.values()) names.set(`policy:${p.id}`, p.name);
    const sched = d.pol?.parsed ?? null;
    const zoneWhy = !d.pol ? null : d.zone ? null
      : 'No time zone is set on the policy, the device\'s site or its customer: nothing is scheduled until one is.';
    const runs = await this.prisma.linuxMaintenanceRun.findMany({ where: { endpointId }, orderBy: { windowStart: 'desc' }, take: 12 });
    const phases = PHASES.map((ph) => {
      const w = sched?.[ph] ?? null;
      const base = { phase: ph, label: PHASE_WORD[ph], window: describeWindow(w), action: ACTION_FOR[ph], dispatchable: this.dispatchers.has(ph) };
      if (!sched || !d.zone || !w) return { ...base, next: null, none: !d.pol ? 'No policy governs this device.' : !sched ? 'The policy cannot be read: nothing is scheduled.' : !d.zone ? 'No time zone.' : 'This policy does not schedule it.' };
      const n = nextRun(ph, sched, d.zone.tz, blackouts, now);
      if (!n) return { ...base, next: null, none: 'No window in the next 400 days, or every one is held.' };
      const run = runs.find((r) => r.phase === ph && r.windowKey === n.occurrence.start.toISOString());
      return {
        ...base, none: null,
        next: {
          start: n.segment.start.toISOString(), end: n.segment.end.toISOString(), startLocal: inZone(n.segment.start, d.zone.tz), endLocal: inZone(n.segment.end, d.zone.tz),
          openNow: n.openNow, heldBy: n.heldBy, skipped: n.skipped, plannedAt: run?.plannedAt.toISOString() ?? null,
          onlyIfRequired: ph === 'reboot',
        },
      };
    });
    const pm = d.e.linuxUpdateInventory?.pmKind ?? null;
    const bw = sched?.bandwidthKBps ?? null;
    return {
      endpointId, linux: true, decidedAt: now.toISOString(),
      policy: d.pol ? { id: d.pol.id, name: d.pol.name, revision: d.pol.revision, unreadable: !sched } : null,
      excluded: d.eff.excluded, why: d.eff.why,
      candidates: d.eff.ranked.map((r) => ({
        targetKind: r.assignment.targetKind, target: names.get(`${r.assignment.targetKind}:${r.assignment.targetId}`) ?? r.assignment.targetId,
        mode: r.assignment.mode, policy: r.assignment.policyId ? names.get(`policy:${r.assignment.policyId}`) ?? null : null, policyId: r.assignment.policyId,
        priority: r.assignment.priority, won: r.won, why: r.why,
      })),
      zone: d.zone ? { tz: d.zone.tz, source: d.zone.source, ignored: d.zone.ignored } : null, zoneWhy, customerTimezone: cust?.timezone ?? null,
      phases,
      excludedWeekdays: sched?.excludedWeekdays ?? [],
      bandwidth: { kbps: bw, words: bandwidthWords(bw, pm) },
      deadline: sched?.deadlineDays ? await this.deadline(endpointId, sched.deadlineDays, phases.find((p) => p.phase === 'install')?.next?.start ?? null, now) : null,
      recent: runs.slice(0, 8).map((r) => ({ phase: r.phase, windowStart: r.windowStart.toISOString(), plannedAt: r.plannedAt.toISOString(), status: r.status, attempt: r.attempt, catchUp: r.catchUp, code: r.code, message: r.message })),
    };
  }

  /** The maintenance deadline: the oldest approval still waiting to be installed, against the next install window. Reported only. */
  private async deadline(endpointId: string, days: number, nextInstall: string | null, now: Date) {
    const [pkgs, approved] = await Promise.all([
      this.prisma.linuxPackageUpdate.findMany({ where: { endpointId, source: 'worker_signed' }, select: { name: true, arch: true, candidate: true } }),
      this.prisma.linuxPackageApproval.findMany({ where: { endpointId, status: 'approved', OR: [{ expiresAt: null }, { expiresAt: { gt: now } }] }, select: { name: true, arch: true, version: true, decidedAt: true } }),
    ]);
    const cand = new Map(pkgs.map((p) => [`${p.name}\u0000${p.arch}`, p.candidate]));
    const waiting = approved.filter((a) => a.decidedAt && cand.get(`${a.name}\u0000${a.arch}`) === a.version).map((a) => a.decidedAt!.getTime());
    if (!waiting.length) return { days, state: 'none_pending', due: null, words: 'No approved update is waiting to be installed.' };
    const due = new Date(Math.min(...waiting) + days * 86_400_000);
    if (due <= now) return { days, state: 'overdue', due: due.toISOString(), words: `An approved update has waited longer than ${days} days. It still installs only in an install window.` };
    if (nextInstall && Date.parse(nextInstall) < due.getTime()) return { days, state: 'on_track', due: due.toISOString(), words: 'The next install window opens before the deadline.' };
    return { days, state: 'at_risk', due: due.toISOString(), words: 'No install window opens before the deadline. Nothing is installed outside a window to meet it.' };
  }

  // ── The calendar ──────────────────────────────────────────────────────────

  /** Upcoming windows and reboots of one customer's Linux devices, per policy and zone, with blackouts and excluded days cut out. */
  async calendar(actor: ActorContext, businessId: unknown, daysRaw: unknown, now = new Date()) {
    const b = await this.customer(actor, businessId);
    const days = Math.min(Math.max(Number(daysRaw) || 14, 1), 31);
    const until = new Date(now.getTime() + days * 86_400_000);
    const { devices, blackouts } = await this.facts(b.id, this.acl.endpointVisibilityWhere(actor, b.id), now);
    const groups = new Map<string, { pol: NonNullable<(typeof devices)[number]['pol']>; tz: string; devices: number; rebootRequired: number; rebootUnknown: number }>();
    const unscheduled = { noPolicy: 0, excluded: 0, noZone: 0, unreadable: 0 };
    for (const d of devices) {
      if (d.eff.excluded) { unscheduled.excluded++; continue; }
      if (!d.pol) { unscheduled.noPolicy++; continue; }
      if (!d.pol.parsed) { unscheduled.unreadable++; continue; }
      if (!d.zone) { unscheduled.noZone++; continue; }
      const k = `${d.pol.id}\u0000${d.zone.tz}`;
      const g = groups.get(k) ?? { pol: d.pol, tz: d.zone.tz, devices: 0, rebootRequired: 0, rebootUnknown: 0 };
      g.devices++;
      const rr = d.e.linuxUpdateInventory?.rebootRequired;
      if (rr === true) g.rebootRequired++; else if (rr !== false) g.rebootUnknown++;
      groups.set(k, g);
    }
    const entries: unknown[] = [];
    for (const g of groups.values()) {
      const s = g.pol.parsed!;
      for (const ph of PHASES) {
        const w = s[ph];
        if (!w) continue;
        for (const occ of occurrencesFrom(now, w, g.tz, 62, days + 2)) {
          if (occ.start >= until) break;
          const { segments, cutBy } = segmentsOf(occ, holdsFor(ph, occ, s, blackouts, g.tz));
          entries.push({
            policyId: g.pol.id, policy: g.pol.name, phase: ph, label: PHASE_WORD[ph], tz: g.tz,
            start: occ.start.toISOString(), end: occ.end.toISOString(), startLocal: inZone(occ.start, g.tz), endLocal: inZone(occ.end, g.tz),
            segments: segments.map((x) => ({ start: x.start.toISOString(), end: x.end.toISOString() })), heldBy: cutBy, held: segments.length === 0,
            devices: g.devices, ...(ph === 'reboot' ? { rebootRequired: g.rebootRequired, rebootUnknown: g.rebootUnknown } : {}),
          });
        }
      }
    }
    entries.sort((a, b) => ((a as { start: string }).start < (b as { start: string }).start ? -1 : 1));
    return {
      businessId: b.id, from: now.toISOString(), until: until.toISOString(), days, devices: devices.length, unscheduled,
      entries: entries.slice(0, MAX_CALENDAR_ENTRIES), more: entries.length > MAX_CALENDAR_ENTRIES,
      blackouts: blackouts.filter((x) => x.endsAt > now && x.startsAt < until).map((x) => ({ name: x.name, startsAt: x.startsAt.toISOString(), endsAt: x.endsAt.toISOString() })),
      dispatchable: this.dispatchable(),
    };
  }

  // ── The sweep ─────────────────────────────────────────────────────────────

  /** One pass, from PatchPolicyService.sweep. Never throws; never runs twice at once in this process; the unique (endpoint, phase, windowKey) and the claimed attempt stop a second process. */
  async tick(now = new Date()) {
    if (this.ticking) return;
    this.ticking = true;
    try {
      // 0.301 (pm.linux-ring-suspension-sweep): Linux deployment rings' automatic suspension, on this same pass of the
      // patch policy sweep (no timer of its own, §262). Never throws; a failure is the next pass's to retry.
      await this.rings.sweep(now).catch((e) => this.logger.warn(`linux rings: ${clip(String((e as Error).message), 200)}`));
      const customers = await this.prisma.linuxMaintenancePolicy.findMany({ distinct: ['customerId'], select: { customerId: true }, take: MAX_POLICIES });
      for (const { customerId } of customers) {
        await this.tickCustomer(customerId, now).catch((e) => this.logger.warn(`customer ${customerId}: ${clip(String((e as Error).message), 200)}`));
      }
    } finally { this.ticking = false; }
  }

  private async tickCustomer(customerId: string, now: Date) {
    const c = await this.prisma.customer.findUnique({ where: { id: customerId }, select: { isActive: true, isArchived: true } });
    if (!c?.isActive || c.isArchived) return;
    const { devices, blackouts } = await this.facts(customerId, {}, now);
    // A policy change can put multiple closed windows behind the current
    // one. step() sees only the most recent predecessor. Retire older plans
    // in bounded batches without touching dispatched work or scan catch-up.
    const expired = {
      customerId, phase: { in: ['download', 'install', 'reboot'] },
      status: { in: [...OPEN_RUN] }, windowEnd: { lte: now },
    };
    const overdue = await this.prisma.linuxMaintenanceRun.findMany({
      where: expired, select: { id: true }, orderBy: { windowEnd: 'asc' }, take: MAX_DEVICES_PER_CUSTOMER,
    });
    if (overdue.length) {
      await this.prisma.linuxMaintenanceRun.updateMany({
        where: { ...expired, id: { in: overdue.map((r) => r.id) } },
        data: { status: 'missed', code: 'window_missed', message: 'The window closed: it waits for the next window, never run late.', updatedAt: now },
      });
    }
    const installs: { endpointId: string; siteId: string | null; plannedAt: Date; go: () => Promise<void>; hold: (why: string) => Promise<void> }[] = [];
    const policyOfInstall = new Map<string, string>();
    for (const d of devices) {
      const s = d.pol?.parsed;
      if (!d.pol || !s || !d.zone) continue;
      for (const ph of PHASES) {
        if (!s[ph]) continue;
        const open = openSegment(ph, s, d.zone.tz, blackouts, now);
        const key = open?.occurrence.start.toISOString() ?? null;
        const rows = await this.prisma.linuxMaintenanceRun.findMany({ where: { endpointId: d.e.id, phase: ph }, orderBy: { windowStart: 'desc' }, take: 3 });
        for (const r of rows) if (r.status === 'dispatched') await this.sync(r, s, open, now);
        const fresh = rows.length ? await this.prisma.linuxMaintenanceRun.findMany({ where: { id: { in: rows.map((r) => r.id) } }, orderBy: { windowStart: 'desc' } }) : [];
        const cur = key ? fresh.find((r) => r.windowKey === key) ?? null : null;
        const prev = fresh.find((r) => r.windowKey !== key) ?? null;
        const st = step({
          phase: ph, schedule: s, tz: d.zone.tz, blackouts, now, online: d.e.isOnline,
          current: cur ? runLike(cur) : null, previous: prev ? runLike(prev) : null,
          rebootRequired: d.e.linuxUpdateInventory?.rebootRequired ?? null,
        });
        const base = { tenantId: d.e.tenantId, customerId, endpointId: d.e.id, policyId: d.pol.id, siteId: d.e.siteId, phase: ph };
        if (st.kind === 'miss') {
          await this.prisma.linuxMaintenanceRun.updateMany({ where: { id: prev!.id, status: { in: [...OPEN_RUN] } }, data: { status: 'missed', code: 'window_missed', message: `${st.why}: ${ph === 'scan' ? 'it scans when it is back' : 'it waits for the next window, never run late'}.`, updatedAt: now } });
        } else if (st.kind === 'create') {
          await this.prisma.linuxMaintenanceRun.create({ data: { ...base, windowKey: st.windowKey, windowStart: open!.occurrence.start, windowEnd: open!.occurrence.end, plannedAt: st.plannedAt, status: 'waiting', code: 'planned', message: 'Planned: a random start inside the window.' } })
            .catch((e) => { if (!(e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002')) throw e; });
        } else if (st.kind === 'wait' && cur) {
          if (cur.message !== st.why) await this.prisma.linuxMaintenanceRun.updateMany({ where: { id: cur.id, status: { in: [...OPEN_RUN] } }, data: { message: clip(st.why), updatedAt: now } });
        } else if (st.kind === 'dispatch') {
          const row = st.catchUp ? prev! : cur!;
          const zone = d.zone.tz;
          const go = () => this.dispatch(row, s, d.pol!.revision, st.segment, st.catchUp, now, zone);
          if (ph === 'install' && !st.catchUp) {
            installs.push({ endpointId: d.e.id, siteId: d.e.siteId, plannedAt: row.plannedAt, go, hold: async (why) => { await this.prisma.linuxMaintenanceRun.updateMany({ where: { id: row.id, status: { in: [...OPEN_RUN] } }, data: { code: 'concurrency_limit', message: clip(why), updatedAt: now } }); } });
            policyOfInstall.set(d.e.id, d.pol.id);
          } else await go();
        }
      }
    }
    // Concurrency: each policy's own limit, oldest planned first; 0.301 (pm.linux-schedule-site-concurrency):
    // a site's limit counts the installs in flight at that site under every policy, not only this one's.
    const polIds = [...new Set(policyOfInstall.values())];
    if (polIds.length) {
      const sites = [...new Set(installs.map((i) => i.siteId).filter((x): x is string => !!x))];
      const [mineFlying, siteFlying] = await Promise.all([
        this.prisma.linuxMaintenanceRun.groupBy({ by: ['policyId'], where: { policyId: { in: polIds }, phase: 'install', status: 'dispatched' }, _count: { _all: true } }),
        sites.length ? this.prisma.linuxMaintenanceRun.groupBy({ by: ['siteId'], where: { siteId: { in: sites }, phase: 'install', status: 'dispatched' }, _count: { _all: true } }) : Promise.resolve([]),
      ]);
      const bySite = new Map<string, number>(siteFlying.map((g) => [g.siteId ?? '', g._count._all]));
      const { start, wait } = admitAcrossPolicies(polIds.map((polId) => {
        const s = devices.find((d) => d.pol?.id === polId)!.pol!.parsed!;
        return {
          policyId: polId, limits: { maxConcurrent: s.maxConcurrent, maxConcurrentPerSite: s.maxConcurrentPerSite },
          waiting: installs.filter((i) => policyOfInstall.get(i.endpointId) === polId), inFlight: mineFlying.find((g) => g.policyId === polId)?._count._all ?? 0,
        };
      }), bySite);
      for (const w of wait) await w.item.hold(w.why);
      for (const i of start) await i.go();
    }
  }

  /** A dispatched run's job: succeeded, or failed and retried (bounded, inside the segment) or given up. */
  private async sync(r: { id: string; jobId: string | null; attempt: number; windowKey: string; phase: string }, s: LinuxSchedule, open: { occurrence: Span; segment: Span } | null, now: Date) {
    if (!r.jobId) return;
    const job = await this.prisma.actionJob.findUnique({ where: { id: r.jobId }, select: { status: true } });
    if (!job) return;
    if (job.status === 'SUCCEEDED') { await this.prisma.linuxMaintenanceRun.updateMany({ where: { id: r.id, status: 'dispatched' }, data: { status: 'succeeded', code: 'job_succeeded', message: 'The plan ran.', updatedAt: now } }); return; }
    if (!TERMINAL_FAIL.includes(job.status)) return;
    // A retry only in the same occurrence, while it is open: never after the window.
    const same = !!open && r.windowKey === open.occurrence.start.toISOString();
    const mr = same ? mayRetry(r.attempt, s.retry, now, open!.segment) : { ok: false as const, why: 'the window has closed: it waits for the next one' };
    await this.prisma.linuxMaintenanceRun.updateMany({
      where: { id: r.id, status: 'dispatched' },
      data: mr.ok ? { status: 'retry', nextAttemptAt: mr.at, code: `job_${job.status.toLowerCase()}`, message: `The plan ended ${job.status.toLowerCase()}; tried again at ${mr.at.toISOString()}.`, updatedAt: now }
        : { status: 'failed', code: `job_${job.status.toLowerCase()}`, message: clip(`The plan ended ${job.status.toLowerCase()}: ${mr.why}.`), updatedAt: now },
    });
  }

  private async dispatch(row: { id: string; tenantId: string | null; customerId: string; endpointId: string; policyId: string; windowKey: string; windowStart: Date; windowEnd: Date; attempt: number; status: string; phase: string },
    s: LinuxSchedule, revision: number, seg: Span, catchUp: boolean, now: Date, zone: string) {
    const phase = row.phase as Phase;
    const attempt = row.attempt + 1;
    // Claim the attempt first: a second process that read the same row claims nothing and sends nothing.
    const claim = await this.prisma.linuxMaintenanceRun.updateMany({
      where: { id: row.id, attempt: row.attempt, status: catchUp ? 'missed' : { in: [...OPEN_RUN] } },
      data: { attempt, catchUp: catchUp || undefined, status: 'dispatched', code: 'dispatching', message: null, updatedAt: now },
    });
    if (!claim.count) return;
    const fn = this.dispatchers.get(phase);
    const set = (data: Prisma.LinuxMaintenanceRunUpdateManyMutationInput) => this.prisma.linuxMaintenanceRun.updateMany({ where: { id: row.id, attempt }, data: { ...data, updatedAt: new Date() } });
    if (!fn) { await set({ status: 'unavailable', code: 'no_action', message: `This release has no ${ACTION_FOR[phase]} action: nothing was sent.` }); return; }
    const notAfter = catchUp ? new Date(now.getTime() + 3_600_000) : seg.end;
    const res = await fn({
      phase, runId: row.id, tenantId: row.tenantId, customerId: row.customerId, endpointId: row.endpointId, policyId: row.policyId, policyRevision: revision,
      windowKey: row.windowKey, window: { start: row.windowStart, end: row.windowEnd }, notAfter, attempt, catchUp,
      bandwidthKBps: phase === 'download' || phase === 'install' ? s.bandwidthKBps : null, zone,
    }).catch((e): LinuxDispatchResult => ({ ok: false, code: 'dispatch_error', message: clip(String((e as Error).message)), retryable: true }));
    if (res.ok) { await set({ status: res.jobId ? 'dispatched' : 'succeeded', jobId: res.jobId ?? null, code: clip(res.code, 64), message: clip(res.message) }); return; }
    const mr = res.retryable && !catchUp ? mayRetry(attempt, s.retry, now, seg) : { ok: false as const, why: 'not retried' };
    await set(mr.ok ? { status: 'retry', nextAttemptAt: mr.at, code: clip(res.code, 64), message: clip(`${res.message} Tried again at ${mr.at.toISOString()}.`) }
      : { status: 'failed', code: clip(res.code, 64), message: clip(`${res.message} (${mr.why})`) });
  }
}

function runLike(r: { status: string; plannedAt: Date; nextAttemptAt: Date | null; attempt: number; windowKey: string }): RunLike {
  return { status: r.status as RunStatus, plannedAt: r.plannedAt, nextAttemptAt: r.nextAttemptAt, attempt: r.attempt, windowKey: r.windowKey };
}
