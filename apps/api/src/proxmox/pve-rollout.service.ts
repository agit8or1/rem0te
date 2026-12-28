import { BadRequestException, ConflictException, ForbiddenException, HttpException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Prisma, type PveRollout } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { type ActorContext } from '../rbac/access-control.service';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { ActionsService } from '../actions/actions.service';
import { ContainmentService } from '../containment/containment.service';
import { BlackoutService } from '../blackouts/blackout.service';
import { LinuxNoticesService } from '../linux-overview/linux-notices.service';
import { LINUX_PVE_NODE_MAINTENANCE, LINUX_PVE_NODE_REBOOT, LINUX_PVE_UNPROVEN } from '../actions/catalog';
import { LinuxUpdatesService } from '../linux-updates/linux-updates.service';
import { LinuxPackagesService } from '../linux-updates/linux-packages.service';
import { ProxmoxService } from './proxmox.service';
import { POLICY_UNREADABLE, policyOf } from './pve-backup-gate';
import { backupRefusals, guestsOfNode } from './pve-backup';
import {
  DISCOVERY_MAX_AGE_MINUTES, PVE_LAB_BLOCKER, PVE_ROLLOUT_SCHEMA, PveDiscovery, PveResultShape, PveRolloutPolicy, START_MAX_AGE_MINUTES, STEP_WORDS,
  clusterRefusals, evacuation, nextStep, type PveMove, type Refusal, type Step,
} from './pve-model';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const CreateBody = z.object({ policy: z.unknown(), reason: z.string().trim().min(3).max(500) }).strict();
const NoteBody = z.object({ note: z.string().trim().min(3).max(500) }).strict();
/** How long a step's plan may wait for approval and delivery. */
const STEP_WINDOW_HOURS = 4;
const MAX_EVENTS = 200;
const CLOCK_SKEW_MS = 5 * 60_000;

export interface NodeFacts { moved?: PveMove[]; bootIdBefore?: string | null; expectedKernel?: string | null; rebooted?: boolean; installJobs?: string[] }
export interface RolloutEvent { at: string; node: string | null; step: string | null; kind: string; jobId?: string | null; detail: string }

/**
 * The rolling maintenance of one Proxmox VE cluster (0.275, §279,
 * pve.rolling-maintenance). One node at a time, never two: a partial unique
 * index allows one running or halted rollout per cluster, and the node's own
 * step refuses when another node is in HA maintenance mode, so a node
 * maintained by hand is seen too.
 *
 * Each node goes enter → install → reboot → exit → soak. Each step that
 * touches the node is a signed plan through ActionsService.createPlan (two
 * approvers for the node steps, which are never direct; containment,
 * revocation and the signer as for every plan); the install is the Linux
 * package install of 0.259 (approved updates, previewed and approved again).
 * Before asking for any step the portal decides from the latest signed
 * discovery, which must be newer than the previous step; the node decides
 * again from its own. Any failed rule, any step that does not succeed, an
 * expired or rejected plan or an unknown outcome halts the rollout and tells
 * the customer's confirmed recipients. A halted rollout never goes on by
 * itself; a person resumes it, which asks for the same step of the same node
 * again, never the next one.
 *
 * The containment pause and a blackout hold a step (it waits, it is not
 * halted). From 0.303 (the owner's decision of 2026-12-27) a step's plans
 * are held plans (blackouts/blackout.ts heldPlan, pveRollout): one approved
 * before a blackout began is not delivered while it is in force; one that
 * outlives its window expires, and the rollout halts as for any step not run.
 */
@Injectable()
export class PveRolloutService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('PveRollout');
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly actors: ActorResolverService,
    private readonly actions: ActionsService,
    private readonly containment: ContainmentService,
    private readonly blackouts: BlackoutService,
    private readonly notices: LinuxNoticesService,
    private readonly linux: LinuxUpdatesService,
    private readonly packages: LinuxPackagesService,
    private readonly pve: ProxmoxService,
  ) {}

  onModuleInit() { this.timer = setInterval(() => { void this.sweep(); }, 60_000); }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  async sweep(now = new Date()) {
    if (this.busy) return;
    this.busy = true;
    try {
      const rows = await this.prisma.pveRollout.findMany({ where: { state: 'running' }, take: 50 });
      for (const r of rows) await this.advance(r.id, now).catch((e) => this.logger.warn(`rollout ${r.id}: ${(e as Error).message}`));
    } finally { this.busy = false; }
  }

  // ── Reading ───────────────────────────────────────────────────────────────

  private policyOf(r: PveRollout): PveRolloutPolicy { return r.policy as unknown as PveRolloutPolicy; }
  private nodeOf(r: PveRollout): string | null { return this.policyOf(r).order[r.current] ?? null; }
  private factsOf(r: PveRollout): NodeFacts { return (r.facts ?? {}) as NodeFacts; }

  private async rolloutFor(actor: ActorContext, id: string) {
    if (!ID_RE.test(id)) throw new NotFoundException('Rollout not found');
    const r = await this.prisma.pveRollout.findUnique({ where: { id } });
    if (!r) throw new NotFoundException('Rollout not found');
    await this.pve.visibleCluster(actor, r.clusterId).catch(() => { throw new NotFoundException('Rollout not found'); });
    return r;
  }

  view(r: PveRollout) {
    const p = this.policyOf(r);
    return {
      id: r.id, clusterId: r.clusterId, state: r.state, policy: p, current: r.current, node: this.nodeOf(r), step: r.step, stepWords: STEP_WORDS[r.step as Step] ?? r.step,
      stepState: r.stepState, stepJobId: r.stepJobId, holdReason: r.holdReason, soakUntil: r.soakUntil?.toISOString() ?? null,
      haltCode: r.haltCode, haltReason: r.haltReason, haltedAt: r.haltedAt?.toISOString() ?? null, reason: r.reason,
      events: (r.events as unknown as RolloutEvent[]).slice(-50).reverse(), createdAt: r.createdAt.toISOString(), completedAt: r.completedAt?.toISOString() ?? null,
      nodes: p.order.map((n, i) => ({ name: n, done: i < r.current || r.state === 'completed', current: i === r.current && r.state !== 'completed' && r.state !== 'canceled' })),
      unproven: LINUX_PVE_UNPROVEN, blocker: PVE_LAB_BLOCKER,
    };
  }

  async get(actor: ActorContext, id: string) {
    return this.view(await this.rolloutFor(actor, id));
  }

  /** Move a running rollout on now, as the minute sweep would (asks for the next step's plan when it is due). The Linux approvers' reach. */
  async advanceNow(actor: ActorContext, id: string, now = new Date()) {
    const r = await this.rolloutFor(actor, id);
    const why = this.linux.approverRefusal(actor, r.customerId, null);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    if (r.state === 'running') await this.advance(r.id, now);
    return this.view((await this.prisma.pveRollout.findUnique({ where: { id } }))!);
  }

  // ── Starting, resuming, canceling ─────────────────────────────────────────

  /** Start a rolling maintenance of a cluster: the Linux approvers' reach over its customer, every node in scope with a worker. */
  async create(actor: ActorContext, clusterId: string, raw: unknown, now = new Date()) {
    if (actor.machine) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'An API key does not start a rolling maintenance.' });
    const b = CreateBody.safeParse(raw);
    if (!b.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A policy and a reason of 3 to 500 characters.' });
    const pol = PveRolloutPolicy.safeParse(b.data.policy);
    if (!pol.success) throw new BadRequestException({ code: 'BAD_POLICY', message: pol.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 400) });
    const p = pol.data;
    const { cluster: c } = await this.pve.visibleCluster(actor, clusterId);
    const why = this.linux.approverRefusal(actor, c.customerId, null);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    const d = PveDiscovery.safeParse(c.discovery);
    if (!d.success) throw new ConflictException({ code: 'DISCOVERY_UNREADABLE', message: 'The cluster\'s stored discovery cannot be read: discover it again.' });
    if (now.getTime() - c.discoveredAt.getTime() > START_MAX_AGE_MINUTES * 60_000) throw new ConflictException({ code: 'DISCOVERY_STALE', message: `The cluster was last discovered more than ${START_MAX_AGE_MINUTES} minutes ago: discover it again first.` });
    const names = d.data.nodes.map((n) => n.name).sort();
    if (JSON.stringify([...p.order].sort()) !== JSON.stringify(names)) throw new BadRequestException({ code: 'BAD_ORDER', message: `The order names every node of the cluster once: ${names.join(', ')}.` });
    if (c.standalone && !p.downtime) throw new ConflictException({ code: 'STANDALONE_NEEDS_DOWNTIME', message: 'A standalone Proxmox VE host is maintained with its guests down: authorize the downtime.' });
    // The cluster as a whole, before anything is asked: the rules the first node's step meets.
    const first = clusterRefusals(d.data, p.order[0], 'enter', p.downtime);
    const ev = evacuation(d.data, p.order[0], p.vmPolicy, p.ctPolicy, p.downtime);
    // 0.276 (§281): the cluster's backup prerequisites, for the first node's guests, before anything is asked.
    const all = [...first, ...ev.refusals, ...this.backupRefusalsOf(c.backupPolicy, d.data, p.order[0], [], now)];
    if (all.length) throw new ConflictException({ code: all[0].code.toUpperCase(), message: all.map((x) => x.message).join('; ').slice(0, 900), refusals: all });
    // Every node needs a worker that reports the node actions, in this person's scope.
    const missing: string[] = [];
    for (const n of p.order) {
      const row = c.nodes.find((x) => x.name === n);
      if (!row?.endpointId) { missing.push(`${n} (no worker has discovered itself as it)`); continue; }
      const ep = await this.actions.endpointFor(row.endpointId);
      const notReady = ep ? this.actions.readiness(ep, `${LINUX_PVE_NODE_MAINTENANCE.id}@${LINUX_PVE_NODE_MAINTENANCE.version}`) : 'not found';
      if (notReady) missing.push(`${n} (${notReady})`);
    }
    if (missing.length) throw new ConflictException({ code: 'NODE_NOT_READY', message: `Every node needs the Linux management worker: ${missing.join('; ')}`.slice(0, 900) });
    let row: PveRollout;
    try {
      row = await this.prisma.$transaction(async (tx) => {
        const r = await tx.pveRollout.create({ data: {
          tenantId: c.tenantId, customerId: c.customerId, clusterId: c.id, state: 'running', policy: { ...p, schema: PVE_ROLLOUT_SCHEMA } as unknown as Prisma.InputJsonValue,
          requestedById: actor.userId, reason: b.data.reason, events: [{ at: now.toISOString(), node: null, step: null, kind: 'created', detail: `order ${p.order.join(' → ')}` }] as unknown as Prisma.InputJsonValue,
        } });
        await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_ROLLOUT_CREATED', actorId: actor.userId, actorIp: actor.ip, tenantId: c.tenantId ?? undefined, customerId: c.customerId, resource: 'pve_rollout', resourceId: r.id, meta: { cluster: c.key, policy: p, reason: b.data.reason } }) });
        return r;
      });
    } catch (e) {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'ROLLOUT_ACTIVE', message: 'This cluster already has a rolling maintenance running or halted: one at a time, one node at a time.' });
      throw e;
    }
    await this.advance(row.id, now);
    return this.view((await this.prisma.pveRollout.findUnique({ where: { id: row.id } }))!);
  }

  /** Resume a halted rollout: the same step of the same node is asked for again, never the next. */
  async resume(actor: ActorContext, id: string, raw: unknown, now = new Date()) {
    const b = NoteBody.safeParse(raw);
    if (!b.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A note of 3 to 500 characters says what was found and fixed.' });
    const r = await this.rolloutFor(actor, id);
    const why = this.linux.approverRefusal(actor, r.customerId, null);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    if (r.state !== 'halted') throw new ConflictException({ code: 'NOT_HALTED', message: `This rollout is ${r.state}; only a halted one is resumed.` });
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.pveRollout.updateMany({ where: { id, state: 'halted' }, data: {
        state: 'running', stepState: 'waiting', stepJobId: null, haltCode: null, haltReason: null, haltedAt: null, holdReason: null,
        events: this.withEvent(r, { at: now.toISOString(), node: this.nodeOf(r), step: r.step, kind: 'resumed', detail: b.data.note }),
      } });
      if (!u.count) throw new ConflictException({ code: 'NOT_HALTED', message: 'It changed at the same moment. Reload.' });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_ROLLOUT_RESUMED', actorId: actor.userId, actorIp: actor.ip, tenantId: r.tenantId ?? undefined, customerId: r.customerId, resource: 'pve_rollout', resourceId: id, meta: { node: this.nodeOf(r), step: r.step, haltCode: r.haltCode, note: b.data.note } }) });
    });
    await this.advance(id, now);
    return this.view((await this.prisma.pveRollout.findUnique({ where: { id } }))!);
  }

  /** Cancel: the waiting step's plan is withdrawn; the node is left as it is, and the view says so. */
  async cancel(actor: ActorContext, id: string, raw: unknown, now = new Date()) {
    const b = NoteBody.safeParse(raw);
    if (!b.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A note of 3 to 500 characters.' });
    const r = await this.rolloutFor(actor, id);
    const why = this.linux.approverRefusal(actor, r.customerId, null);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    if (r.state !== 'running' && r.state !== 'halted') throw new ConflictException({ code: 'NOT_ACTIVE', message: `This rollout is already ${r.state}.` });
    if (r.stepJobId) await this.actions.cancel(actor, r.stepJobId).catch(() => undefined);
    const left = r.step === 'enter' && r.stepState === 'waiting' ? null : `${this.nodeOf(r)} may still be in maintenance mode: check it on the node and leave maintenance by hand if it is.`;
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.pveRollout.updateMany({ where: { id, state: { in: ['running', 'halted'] } }, data: {
        state: 'canceled', completedAt: now, holdReason: left, events: this.withEvent(r, { at: now.toISOString(), node: this.nodeOf(r), step: r.step, kind: 'canceled', detail: b.data.note }),
      } });
      if (!u.count) throw new ConflictException({ code: 'NOT_ACTIVE', message: 'It changed at the same moment. Reload.' });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_ROLLOUT_CANCELED', actorId: actor.userId, actorIp: actor.ip, tenantId: r.tenantId ?? undefined, customerId: r.customerId, resource: 'pve_rollout', resourceId: id, meta: { node: this.nodeOf(r), step: r.step, note: b.data.note } }) });
    });
    return this.view((await this.prisma.pveRollout.findUnique({ where: { id } }))!);
  }

  // ── The machine ───────────────────────────────────────────────────────────

  /**
   * 0.276 (§281): what the cluster's backup policy says about a node's step, from the discovery the step is
   * decided from: every non-template guest on the node and those Rem0te moved off it. No policy, or one that does
   * not cover rollouts: nothing. A stored policy that does not read refuses.
   */
  private backupRefusalsOf(raw: unknown, d: PveDiscovery, node: string, moved: PveMove[], now: Date): Refusal[] {
    const { policy, unreadable } = policyOf(raw);
    if (unreadable) return [POLICY_UNREADABLE];
    if (!policy || !policy.rollouts) return [];
    return backupRefusals(d, guestsOfNode(d, node, moved), policy, now);
  }

  private withEvent(r: PveRollout, e: RolloutEvent): Prisma.InputJsonValue {
    const evs = [...(r.events as unknown as RolloutEvent[]), e];
    return evs.slice(-MAX_EVENTS) as unknown as Prisma.InputJsonValue;
  }

  /** Move one rollout on, as far as it can go now. Never past a failure. */
  async advance(id: string, now = new Date()): Promise<void> {
    for (let i = 0; i < 8; i++) {
      const r = await this.prisma.pveRollout.findUnique({ where: { id } });
      if (!r || r.state !== 'running') return;
      const moved = r.stepState === 'waiting' ? await this.request(r, now) : await this.observe(r, now);
      if (!moved) return;
    }
  }

  private async halt(r: PveRollout, code: string, reason: string, now: Date) {
    const node = this.nodeOf(r);
    const u = await this.prisma.$transaction(async (tx) => {
      const n = await tx.pveRollout.updateMany({ where: { id: r.id, state: 'running', updatedAt: r.updatedAt }, data: {
        state: 'halted', haltCode: code, haltReason: reason.slice(0, 900), haltedAt: now, stepState: 'waiting',
        events: this.withEvent(r, { at: now.toISOString(), node, step: r.step, kind: 'halted', jobId: r.stepJobId, detail: `${code}: ${reason}`.slice(0, 600) }),
      } });
      if (n.count) await tx.activityLog.create({ data: this.audit.entry({ action: 'PVE_ROLLOUT_HALTED', tenantId: r.tenantId ?? undefined, customerId: r.customerId, resource: 'pve_rollout', resourceId: r.id, meta: { node, step: r.step, code, reason: reason.slice(0, 400), jobId: r.stepJobId } }) });
      return n.count;
    });
    if (u) await this.notify(r, node, code, reason);
  }

  /**
   * The responsible technicians are told: the customer's confirmed email recipients, through the Linux patching
   * notices (0.277, §284): one notice per rollout, raised now and mailed once while it stays open; the notice sweep
   * closes it when the rollout is resumed, canceled or completed. Never throws.
   */
  private async notify(r: PveRollout, node: string | null, code: string, reason: string) {
    const c = await this.prisma.pveCluster.findUnique({ where: { id: r.clusterId }, select: { name: true } }).catch(() => null);
    await this.notices.raiseNow({
      customerId: r.customerId, tenantId: r.tenantId, kind: 'rollout_halted', subjectKey: `pve_rollout:${r.id}`,
      title: `Maintenance of ${c?.name ?? 'a cluster'} halted${node ? ` at ${node}` : ''}`,
      detail: `${STEP_WORDS[r.step as Step] ?? r.step}: ${code.replace(/_/g, ' ').toLowerCase()}. ${reason.slice(0, 600)} Rem0te will not go on by itself and never moves to another node past a failure; resume it on Patching → Proxmox VE once it is safe.`,
    });
  }

  private async hold(r: PveRollout, why: string) {
    if (r.holdReason === why) return;
    await this.prisma.pveRollout.updateMany({ where: { id: r.id, state: 'running' }, data: { holdReason: why } });
  }

  private async move(r: PveRollout, data: Prisma.PveRolloutUpdateManyMutationInput, e: Omit<RolloutEvent, 'at'>, now: Date): Promise<boolean> {
    const u = await this.prisma.pveRollout.updateMany({ where: { id: r.id, state: 'running', updatedAt: r.updatedAt }, data: { ...data, holdReason: null, events: this.withEvent(r, { at: now.toISOString(), ...e }) } });
    if (u.count && e.kind !== 'held') await this.audit.log({ action: 'PVE_ROLLOUT_STEP', tenantId: r.tenantId ?? undefined, customerId: r.customerId, resource: 'pve_rollout', resourceId: r.id, meta: { node: e.node, step: e.step, kind: e.kind, jobId: e.jobId ?? null, detail: e.detail.slice(0, 300) } });
    return u.count > 0;
  }

  /** Done with this step: the next step of this node, or the next node, or done. */
  private async stepDone(r: PveRollout, detail: string, facts: NodeFacts, now: Date): Promise<boolean> {
    const node = this.nodeOf(r);
    const p = this.policyOf(r);
    const nx = nextStep(r.step as Step);
    if (nx) return this.move(r, { step: nx, stepState: 'waiting', stepJobId: null, facts: facts as unknown as Prisma.InputJsonValue }, { node, step: r.step, kind: 'done', jobId: r.stepJobId, detail }, now);
    if (r.current + 1 < p.order.length) {
      return this.move(r, { current: r.current + 1, step: 'enter', stepState: 'waiting', stepJobId: null, soakUntil: null, facts: {} }, { node, step: r.step, kind: 'node_done', jobId: null, detail: `${node} done; next ${p.order[r.current + 1]}` }, now);
    }
    const ok = await this.move(r, { state: 'completed', completedAt: now, stepJobId: null, facts: {} }, { node, step: r.step, kind: 'completed', detail: 'every node maintained' }, now);
    if (ok) await this.audit.log({ action: 'PVE_ROLLOUT_COMPLETED', tenantId: r.tenantId ?? undefined, customerId: r.customerId, resource: 'pve_rollout', resourceId: r.id, meta: { nodes: p.order } });
    return false;
  }

  /** The cluster's latest discovery, if it is good enough to decide the next step from. */
  private async discoveryFor(r: PveRollout, now: Date): Promise<{ d: PveDiscovery } | { hold: string } | { halt: [string, string] }> {
    const c = await this.prisma.pveCluster.findUnique({ where: { id: r.clusterId } });
    if (!c) return { halt: ['CLUSTER_GONE', 'The cluster is no longer recorded.'] };
    const d = PveDiscovery.safeParse(c.discovery);
    if (!d.success) return { halt: ['DISCOVERY_UNREADABLE', 'The cluster\'s stored discovery cannot be read.'] };
    if (now.getTime() - c.discoveredAt.getTime() > DISCOVERY_MAX_AGE_MINUTES * 60_000) return { hold: `The latest discovery is more than ${DISCOVERY_MAX_AGE_MINUTES / 60} hours old: discover the cluster again (Discover on any node) and the step is asked for.` };
    // The node's clock signs discoveredAt: five minutes of skew are allowed, no more.
    if (r.stepAt && c.discoveredAt.getTime() < r.stepAt.getTime() - CLOCK_SKEW_MS) return { hold: 'Waiting for a discovery newer than the previous step (each node step posts one when it ends).' };
    return { d: d.data };
  }

  /** Ask for the current step. True when the rollout moved on. */
  private async request(r: PveRollout, now: Date): Promise<boolean> {
    const node = this.nodeOf(r)!;
    const p = this.policyOf(r);
    const facts = this.factsOf(r);
    const nodeRow = await this.prisma.pveNode.findFirst({ where: { clusterId: r.clusterId, name: node }, select: { endpointId: true } });
    if (!nodeRow?.endpointId) { await this.halt(r, 'NODE_NOT_READY', `${node} has no Linux management worker that has discovered itself.`, now); return false; }
    const endpointId = nodeRow.endpointId;
    if (r.step === 'soak') {
      return this.move(r, { stepState: 'requested', soakUntil: new Date(now.getTime() + p.soakMinutes * 60_000) }, { node, step: 'soak', kind: 'requested', detail: `soak ${p.soakMinutes} minute(s)` }, now);
    }
    if (r.step === 'install' && !p.install) return this.stepDone(r, 'install skipped by the policy', facts, now);
    if (r.step === 'reboot') {
      const inv = await this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId }, select: { rebootRequired: true, kernelNewest: true, source: true } });
      if (p.reboot === 'never') return this.stepDone(r, 'reboot skipped: the policy never reboots', facts, now);
      if (p.reboot === 'if_required' && inv?.rebootRequired !== true) {
        // Unknown never reboots (the owner's rule): a null is skipped and said so.
        return this.stepDone(r, inv?.rebootRequired === null || !inv ? 'reboot skipped: whether one is required is unknown, and unknown never reboots' : 'reboot skipped: not required', facts, now);
      }
      facts.expectedKernel = inv?.kernelNewest ?? null;
    }
    // Held, not halted: the containment pause and a blackout.
    if (await this.containment.blocking('actions', r.customerId)) { await this.hold(r, 'Actions are paused for this customer (containment): the step waits.'); return false; }
    const bo = await this.blackouts.activeFor(r.customerId, now);
    if (bo) { await this.hold(r, `The blackout "${bo.name}" holds maintenance until ${bo.endsAt.toISOString()}.`); return false; }
    // Decide from the latest signed discovery: newer than the previous step, and safe.
    if (r.step !== 'exit') {
      const dd = await this.discoveryFor(r, now);
      if ('hold' in dd) { await this.hold(r, dd.hold); return false; }
      if ('halt' in dd) { await this.halt(r, dd.halt[0], dd.halt[1], now); return false; }
      const purpose = r.step === 'enter' ? 'enter' : r.step === 'reboot' ? 'reboot' : 'enter';
      const refusals: Refusal[] = r.step === 'install' ? clusterRefusals(dd.d, node, 'reboot', p.downtime) : clusterRefusals(dd.d, node, purpose, p.downtime);
      if (r.step === 'enter') refusals.push(...evacuation(dd.d, node, p.vmPolicy, p.ctPolicy, p.downtime).refusals);
      if (r.step === 'enter' || r.step === 'install') {
        const bp = await this.prisma.pveCluster.findUnique({ where: { id: r.clusterId }, select: { backupPolicy: true } });
        refusals.push(...this.backupRefusalsOf(bp?.backupPolicy ?? null, dd.d, node, facts.moved ?? [], now));
      }
      if (refusals.length) { await this.halt(r, refusals[0].code.toUpperCase(), refusals.map((x) => x.message).join('; '), now); return false; }
    }
    const actor = await this.actors.contextFor(r.requestedById, r.tenantId ?? '', r.customerId);
    if (!actor) { await this.halt(r, 'REQUESTER_GONE', 'The person who started this rollout can no longer act for this customer. Someone with access cancels it and starts another.', now); return false; }
    const cluster = (await this.prisma.pveCluster.findUnique({ where: { id: r.clusterId }, select: { standalone: true, name: true } }))!;
    const clusterName = cluster.standalone ? '' : cluster.name;
    const reason = `Rolling maintenance ${r.id.slice(-8)} of ${cluster.name}: ${STEP_WORDS[r.step as Step]} on ${node}`.slice(0, 400);
    try {
      let jobId: string | null = null;
      if (r.step === 'enter' || r.step === 'exit') {
        const params = r.step === 'enter'
          ? { step: 'enter', cluster: clusterName, node, vmPolicy: p.vmPolicy, ctPolicy: p.ctPolicy, downtime: p.downtime, expectedKernel: null, bootIdBefore: null, restore: [] }
          : { step: 'exit', cluster: clusterName, node, vmPolicy: p.vmPolicy, ctPolicy: p.ctPolicy, downtime: p.downtime, expectedKernel: facts.rebooted ? facts.expectedKernel ?? null : null, bootIdBefore: facts.rebooted ? facts.bootIdBefore ?? null : null, restore: facts.moved ?? [] };
        const job = await this.actions.createPlan(actor, { action: LINUX_PVE_NODE_MAINTENANCE, endpointIds: [endpointId], params, reason, startsInMinutes: 0, windowHours: STEP_WINDOW_HOURS, freshMethod: null, pveRollout: { id: r.id } });
        jobId = job.id;
      } else if (r.step === 'reboot') {
        const job = await this.actions.createPlan(actor, { action: LINUX_PVE_NODE_REBOOT, endpointIds: [endpointId], params: { cluster: clusterName, node, downtime: p.downtime, graceMinutes: p.graceMinutes }, reason, startsInMinutes: 0, windowHours: STEP_WINDOW_HOURS, freshMethod: null, pveRollout: { id: r.id } });
        jobId = job.id;
      } else if (r.step === 'install') {
        const res = await this.packages.scheduled(actor, 'install', endpointId, new Date(now.getTime() + STEP_WINDOW_HOURS * 3_600_000), null, reason, now, { pveRollout: r.id });
        if (res.ok && !res.jobId) return this.stepDone(r, `install: ${res.message}`, facts, now);
        if (!res.ok) {
          if (res.retryable) { await this.hold(r, `Install: ${res.message}`); return false; }
          await this.halt(r, res.code.toUpperCase(), res.message, now); return false;
        }
        jobId = res.jobId ?? null;
        facts.installJobs = [...(facts.installJobs ?? []), jobId!];
      }
      // stepAt: when the last step that posts a discovery (enter, reboot, exit) was asked for; the next step decides
      // only from a discovery newer than that.
      return this.move(r, { stepState: 'requested', stepJobId: jobId, ...(r.step !== 'install' ? { stepAt: now } : {}), facts: facts as unknown as Prisma.InputJsonValue }, { node, step: r.step, kind: 'requested', jobId, detail: `${STEP_WORDS[r.step as Step]} requested for approval` }, now);
    } catch (e) {
      if (!(e instanceof HttpException)) throw e;
      const b = e.getResponse() as { code?: string; message?: string } | string;
      const code = typeof b === 'string' ? 'REFUSED' : (b.code ?? 'REFUSED');
      const msg = typeof b === 'string' ? b : String(b.message ?? 'Refused.');
      // The same holds a person's request meets: a plan of this action still pending on the node waits.
      if (code === 'ACTION_PENDING') { await this.hold(r, msg); return false; }
      // 0.303: a blackout that began after the check above holds the step, as the check would have.
      if (code === 'BLACKOUT_ACTIVE') { await this.hold(r, msg); return false; }
      await this.halt(r, code, msg, now);
      return false;
    }
  }

  /** Look at the requested step's plan. True when the rollout moved on. */
  private async observe(r: PveRollout, now: Date): Promise<boolean> {
    const node = this.nodeOf(r)!;
    const facts = this.factsOf(r);
    if (r.step === 'soak') {
      if (r.soakUntil && now.getTime() >= r.soakUntil.getTime()) return this.stepDone(r, 'soaked', facts, now);
      return false;
    }
    if (!r.stepJobId) { await this.halt(r, 'STEP_LOST', 'The step\'s plan is not recorded.', now); return false; }
    const job = await this.prisma.actionJob.findUnique({ where: { id: r.stepJobId }, include: { targets: true } });
    if (!job) { await this.halt(r, 'STEP_LOST', 'The step\'s plan no longer exists.', now); return false; }
    const t = job.targets[0];
    if (['REJECTED', 'CANCELED', 'EXPIRED'].includes(job.status) || t?.status === 'CANCELED') {
      await this.halt(r, 'STEP_NOT_RUN', `The step's plan was ${job.status.toLowerCase()}: nothing ran. Resume to ask again.`, now);
      return false;
    }
    if (!t || t.result === null) {
      if (job.status === 'UNKNOWN') { await this.halt(r, 'OUTCOME_UNKNOWN', 'The node never reported the step\'s outcome. Check the node, then resume.', now); return false; }
      return false;
    }
    const res = t.result as { outcome?: string; reason?: string; detail?: string; pve?: unknown; linuxPackages?: { verified?: boolean | null } };
    const pv = PveResultShape.safeParse(res.pve);
    if (r.step === 'install') {
      if (res.outcome !== 'succeeded' || res.linuxPackages?.verified !== true) {
        await this.halt(r, 'INSTALL_NOT_VERIFIED', `The install ${res.outcome ?? 'did not report'}${res.reason ? ` (${res.reason})` : ''}: ${res.detail ?? 'the package database did not show every approved version'}.`, now);
        return false;
      }
      return this.stepDone(r, 'installed and verified against the package database', facts, now);
    }
    if (res.outcome !== 'succeeded') {
      const refusals = pv.success ? pv.data.refusals.map((x) => x.message).join('; ') : '';
      await this.halt(r, (res.reason ?? res.outcome ?? 'step_failed').toUpperCase(), `${STEP_WORDS[r.step as Step]} on ${node}: ${res.outcome ?? 'no outcome'}${res.detail ? ` — ${res.detail}` : ''}${refusals ? ` (${refusals})` : ''}`, now);
      return false;
    }
    if (!pv.success || pv.data.posted !== true) {
      // The portal decides the next step only from a signed discovery the step posted.
      await this.halt(r, 'NO_DISCOVERY', `${STEP_WORDS[r.step as Step]} on ${node} succeeded but its discovery was not accepted: ${pv.success ? pv.data.postError ?? 'unknown' : 'no result'}.`, now);
      return false;
    }
    if (r.step === 'enter') {
      facts.moved = pv.data.moved.filter((m) => m.ok).map((m) => ({ kind: m.kind, vmid: m.vmid, from: m.from, to: m.to }));
      return this.stepDone(r, `${node} in maintenance; ${facts.moved.length} guest(s) moved by Rem0te`, facts, now);
    }
    if (r.step === 'reboot') {
      facts.rebooted = true;
      facts.bootIdBefore = pv.data.bootId;
      return this.stepDone(r, `${node} reboot scheduled (boot id before recorded)`, facts, now);
    }
    if (r.step === 'exit') return this.stepDone(r, `${node} back in service: ${res.detail ?? ''}`.slice(0, 300), facts, now);
    return false;
  }
}

