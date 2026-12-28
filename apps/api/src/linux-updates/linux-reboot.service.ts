import type { LinuxScheduleBinding } from '../actions/linux-schedule-doc';
import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit, UnauthorizedException } from '@nestjs/common';
import { Prisma, type LinuxReboot } from '@prisma/client';
import { createHash, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { AccessPolicyService } from '../security-controls/access-policy.service';
import { ActionsService, type PlanRequest } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { LINUX_REBOOT, LINUX_REBOOT_UNPROVEN, LINUX_SERVICES_RESTART } from '../actions/catalog';
import { openLinuxRebootCheck } from '../actions/device-result';
import { identityDigest } from '../enrollment/enrolment-identity';
import { isLinuxPlatform } from '../common/platform';
import { assertAssigned } from '../common/unassigned';
import { EmailService } from '../email/email.service';
import { RejectionGate } from '../common/rejection-audit';
import { LinuxUpdatesService } from './linux-updates.service';
import { LinuxRingsService } from './linux-rings.service';
import {
  LINUX_INSTALL_ACTION, LinuxRebootPolicy, NO_POLICY, REBOOT_MODE_WORDS, REBOOT_POLICY_TEMPLATES, RebootCheckStatement, failureWords, hostKind,
  readPolicy, rebootDecision, rebootFailures, restartRefusal, type RebootContext, type RebootInventory,
} from './linux-reboot';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');
/** States in which a reboot is in flight (one per computer, a partial unique index in 0206). */
const IN_FLIGHT = ['requested', 'scheduled'];
/** Session states of the platform's own remote sessions that mean a technician may be connected. */
const LIVE_SUPPORT = ['LAUNCH_REQUESTED', 'LAUNCHER_ACKNOWLEDGED', 'CLIENT_OPENED', 'SESSION_STARTED'] as const;

const RebootBody = z.object({
  basis: z.enum(['required', 'authorized']),
  reason: z.string().trim().min(3).max(500),
  overrideLimits: z.boolean().default(false),
  ignoreSessions: z.boolean().default(false),
}).strict();
const RestartBody = z.object({ units: z.array(z.string()).min(1).max(16), reason: z.string().trim().min(3).max(500) }).strict();
const ResolveBody = z.object({ note: z.string().trim().min(3).max(500) }).strict();
const CheckBody = z.object({
  endpointId: z.string().regex(ID_RE),
  agentSecret: z.string().regex(/^[A-Za-z0-9_-]{16,128}$/),
  signed: z.unknown(),
}).strict();

/**
 * 0.293 (§300): a ClientSt0r proposal routed here (integration/action-proposals.service.ts, P25 behind P19):
 * the plan is labelled with where it came from and carries the peer's idempotency key. Nothing else changes:
 * every check a person's request meets, it meets.
 */
type ProposalOrigin = Required<Pick<PlanRequest, 'origin' | 'integration'>>;

/** The minutes a check may take after the scheduled time when no policy says (NO_POLICY's). */
const RETURN_GRACE_MS = 60_000;

/**
 * Linux reboots and service restarts (0.261, §263): the requests, the
 * customer's reboot policy, each reboot from request to the signed check
 * after it, and the sweep that records what happened. linux-reboot.ts
 * decides; this reads and writes.
 *
 * Nothing here reboots on its own. A reboot is always a signed plan its
 * approvers approved (or, where the customer is in direct mode and the
 * policy allows it, signed by the signer at once). A failed reboot is
 * recorded and left for a person: the sweep never asks for anything.
 */
@Injectable()
export class LinuxRebootService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('LinuxReboot');
  private readonly rejections = new RejectionGate();
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly access: AccessPolicyService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
    private readonly email: EmailService,
    private readonly linux: LinuxUpdatesService,
    private readonly rings: LinuxRingsService,
  ) {}

  // ── The sweep ─────────────────────────────────────────────────────────────
  // Every minute, and before every read of a reboot: records outcomes and
  // timeouts only. It never requests, retries or forces anything.

  onModuleInit() {
    this.timer = setInterval(() => { void this.sweep(); }, 60_000);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  async sweep(now = new Date()) {
    if (this.busy) return;
    this.busy = true;
    try { await this.sync(now); } catch (e) { this.logger.warn(`sweep: ${(e as Error).message}`); } finally { this.busy = false; }
  }

  /** Apply what happened to in-flight reboots: their plan's result, and timeouts. */
  async sync(now = new Date(), endpointId?: string): Promise<void> {
    const rows = await this.prisma.linuxReboot.findMany({ where: { state: { in: IN_FLIGHT }, ...(endpointId ? { endpointId } : {}) }, take: 200 });
    for (const r of rows) {
      if (r.state === 'requested' && r.jobId) await this.syncRequested(r, now);
      else if (r.state === 'scheduled' && r.returnDeadline && r.returnDeadline.getTime() < now.getTime()) {
        await this.finish(r, 'failed', ['did_not_return'], null, now);
      }
    }
  }

  private async policyOf(customerId: string): Promise<{ policy: LinuxRebootPolicy; set: boolean; revision: number | null; unreadable: boolean }> {
    const row = await this.prisma.linuxRebootPolicy.findUnique({ where: { customerId } });
    if (!row) return { policy: NO_POLICY, set: false, revision: null, unreadable: false };
    const p = readPolicy(row.policy);
    // An unreadable stored policy is never guessed at: no automation, people decide (NO_POLICY), and it says so.
    return { policy: p ?? NO_POLICY, set: !!p, revision: row.revision, unreadable: !p };
  }

  private async syncRequested(r: LinuxReboot, now: Date) {
    const t = await this.prisma.actionTarget.findUnique({ where: { jobId_endpointId: { jobId: r.jobId!, endpointId: r.endpointId } }, include: { job: { select: { status: true, notAfter: true } } } });
    if (!t) return;
    const move = async (data: Prisma.LinuxRebootUpdateManyMutationInput, action: string, meta: Record<string, unknown>) => {
      await this.prisma.$transaction(async (tx) => {
        const u = await tx.linuxReboot.updateMany({ where: { id: r.id, state: 'requested' }, data });
        if (!u.count) return;
        await tx.activityLog.create({ data: this.audit.entry({ action: action as never, tenantId: r.tenantId ?? undefined, customerId: r.customerId, resource: 'endpoint', resourceId: r.endpointId, meta: { rebootId: r.id, jobId: r.jobId, ...meta } }) });
      });
    };
    if (['REJECTED', 'CANCELED', 'EXPIRED'].includes(t.job.status) || t.status === 'CANCELED') {
      await move({ state: 'canceled', reason: `the plan was ${t.job.status.toLowerCase()}` }, 'LINUX_REBOOT_FAILED', { state: 'canceled', jobStatus: t.job.status });
      return;
    }
    if (t.result === null) {
      // Delivered and never answered, long after its window: the computer may or may not have rebooted. A person
      // finds out (a failed reboot); the slot is not held for ever.
      const { policy } = await this.policyOf(r.customerId);
      if (t.status === 'UNKNOWN' && now.getTime() > t.job.notAfter.getTime() + policy.returnTimeoutMinutes * 60_000) {
        await move({ state: 'failed', failures: ['outcome_unknown'], reason: 'the device never reported the reboot\'s outcome' }, 'LINUX_REBOOT_FAILED', { state: 'failed', failures: ['outcome_unknown'] });
      }
      return;
    }
    const res = t.result as { outcome?: string; reason?: string; detail?: string; observed?: Record<string, string> };
    if (res.outcome === 'succeeded') {
      const at = Date.parse(res.observed?.scheduledFor ?? '');
      const boot = res.observed?.bootIdBefore ?? null;
      const { policy } = await this.policyOf(r.customerId);
      const scheduledFor = Number.isFinite(at) ? new Date(at) : now;
      const deadline = new Date(scheduledFor.getTime() + policy.returnTimeoutMinutes * 60_000 + RETURN_GRACE_MS);
      await move({ state: 'scheduled', bootIdBefore: boot, scheduledFor, returnDeadline: deadline }, 'LINUX_REBOOT_SCHEDULED', { scheduledFor: scheduledFor.toISOString(), returnDeadline: deadline.toISOString() });
      return;
    }
    if (res.outcome === 'not_executed' && (res.reason === 'users_logged_in' || res.reason === 'session_state_unknown')) {
      const { policy } = await this.policyOf(r.customerId);
      const deferrals = (await this.deferralsOf(r.endpointId)) + 1;
      const escalate = deferrals >= policy.maxDeferrals;
      await move({ state: escalate ? 'escalated' : 'deferred', reason: res.detail?.slice(0, 300) ?? res.reason }, escalate ? 'LINUX_REBOOT_ESCALATED' : 'LINUX_REBOOT_DEFERRED', { reason: res.reason, deferrals });
      if (escalate) await this.notifyEscalation(r.customerId, r.endpointId, deferrals, res.reason ?? 'users_logged_in');
      return;
    }
    // Refused, failed, no change or anything else the worker said: nothing was scheduled.
    await move({ state: 'refused', reason: `${res.outcome ?? 'unknown'}: ${res.reason ?? ''} ${res.detail ?? ''}`.trim().slice(0, 300) }, 'LINUX_REBOOT_FAILED', { state: 'refused', outcome: res.outcome ?? null, reason: res.reason ?? null });
  }

  /** Deferrals since the last reboot that was scheduled (verified, failed or recovered). */
  private async deferralsOf(endpointId: string): Promise<number> {
    const last = await this.prisma.linuxReboot.findFirst({ where: { endpointId, state: { in: ['verified', 'failed', 'recovered', 'scheduled'] } }, orderBy: { createdAt: 'desc' }, select: { createdAt: true } });
    return this.prisma.linuxReboot.count({ where: { endpointId, state: { in: ['deferred', 'escalated'] }, ...(last ? { createdAt: { gt: last.createdAt } } : {}) } });
  }

  private async finish(r: LinuxReboot, state: 'verified' | 'failed', failures: string[], check: RebootCheckStatement | null, now: Date) {
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.linuxReboot.updateMany({
        where: { id: r.id, state: 'scheduled' },
        data: { state, failures, check: check ? (check as unknown as Prisma.InputJsonValue) : Prisma.DbNull, checkedAt: check ? now : null },
      });
      if (!u.count) return;
      await tx.activityLog.create({ data: this.audit.entry({
        action: state === 'verified' ? 'LINUX_REBOOT_VERIFIED' : 'LINUX_REBOOT_FAILED', tenantId: r.tenantId ?? undefined, customerId: r.customerId, resource: 'endpoint', resourceId: r.endpointId,
        meta: { rebootId: r.id, jobId: r.jobId, failures, bootIdNow: check?.bootIdNow ?? null, kernelRunning: check?.kernelRunning ?? null },
      }) });
    });
  }

  /** People are told when deferrals reach the policy's maximum: the customer's confirmed email recipients. Never throws. */
  private async notifyEscalation(customerId: string, endpointId: string, deferrals: number, why: string) {
    try {
      const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { name: true, hostname: true } });
      const to = await this.email.confirmedIn(`b:${customerId}`);
      if (!to.length) return;
      const name = ep?.hostname ?? ep?.name ?? endpointId;
      await this.email.sendToRecipients(to.map((x) => x.id), `b:${customerId}`, {
        subject: `Linux reboot of ${name} needs a person`,
        text: `The reboot of ${name} was deferred ${deferrals} time(s) (${why.replace(/_/g, ' ')}), the maximum its reboot policy allows. Rem0te will not ask again on its own and never forces a reboot. Open the device's Linux updates panel to decide.`,
      }, { customerId });
    } catch (e) {
      this.logger.warn(`escalation mail for ${endpointId}: ${(e as Error).message}`);
    }
  }

  // ── Who and what ─────────────────────────────────────────────────────────

  private async endpoint(actor: ActorContext, endpointId: string) {
    if (!ID_RE.test(endpointId)) throw new NotFoundException('Computer not found');
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const ep = await this.actions.endpointFor(endpointId);
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    return ep;
  }

  private inventoryOf(inv: { source: string; scannedAt: Date; rebootRequired: boolean | null; rebootReason: string | null; kernelRunning: string | null; kernelNewest: string | null; virt: unknown; proxmox: unknown } | null): RebootInventory | null {
    return inv ? { source: inv.source, scannedAt: inv.scannedAt, rebootRequired: inv.rebootRequired, rebootReason: inv.rebootReason, kernelRunning: inv.kernelRunning, kernelNewest: inv.kernelNewest, virt: inv.virt, proxmox: inv.proxmox } : null;
  }

  /** Technician sessions the platform itself has open on this computer: remote support and the terminal. */
  async technicianSessions(endpointId: string, now = new Date()): Promise<number> {
    const [support, terminal] = await Promise.all([
      this.prisma.supportSession.count({ where: { endpointId, status: { in: [...LIVE_SUPPORT] }, createdAt: { gt: new Date(now.getTime() - 12 * 3_600_000) } } }),
      this.prisma.terminalSession.count({ where: { endpointId, state: { in: ['pending', 'open'] }, notAfter: { gt: now } } }),
    ]);
    return support + terminal;
  }

  /** The context rebootDecision reads, for one computer now. */
  async context(ep: { id: string; customerId: string }, trigger: 'person' | 'schedule', basis: 'required' | 'authorized', o: { overrideLimits: boolean; ignoreSessions: boolean; direct: boolean }, now: Date): Promise<RebootContext> {
    const [pol, inv, inFlight, last, day, deferrals, tech, install] = await Promise.all([
      this.policyOf(ep.customerId),
      this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId: ep.id } }),
      this.prisma.linuxReboot.count({ where: { endpointId: ep.id, state: { in: IN_FLIGHT } } }),
      this.prisma.linuxReboot.findFirst({ where: { endpointId: ep.id, scheduledFor: { not: null } }, orderBy: { scheduledFor: 'desc' }, select: { scheduledFor: true } }),
      this.prisma.linuxReboot.count({ where: { endpointId: ep.id, scheduledFor: { gt: new Date(now.getTime() - 86_400_000) } } }),
      this.deferralsOf(ep.id),
      this.technicianSessions(ep.id, now),
      this.prisma.actionJob.findFirst({ where: { endpointId: ep.id, actionId: LINUX_INSTALL_ACTION, status: { in: ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED', 'SUCCEEDED'] }, notAfter: { gt: now } }, orderBy: { notAfter: 'desc' }, select: { notBefore: true, notAfter: true } }),
    ]);
    return {
      policy: pol.policy, policySet: pol.set, trigger, basis, inventory: this.inventoryOf(inv), inFlight: inFlight > 0,
      lastRebootAt: last?.scheduledFor ?? null, rebootsLast24h: day, deferrals, technicianSessions: tech,
      overrideLimits: o.overrideLimits, ignoreSessions: o.ignoreSessions, installWindow: install, direct: o.direct, now,
    };
  }

  /** Whether this person could ask for each action on this computer now, and why not. Everything is checked again on request. */
  private async availability(actor: ActorContext, ep: NonNullable<Awaited<ReturnType<ActionsService['endpointFor']>>>) {
    if (!isLinuxPlatform(ep.platform)) return { offered: false, reason: null as string | null };
    const d = await this.access.evaluateAction(actor, { id: ep.id, customerId: ep.customerId, deviceClass: ep.deviceClass }, 'high');
    if (!d.ok && d.reason === 'action_not_granted') return { offered: false, reason: null };
    if (!d.ok) return { offered: true, reason: d.message };
    if (!this.acl.canOnEndpoint(actor, ep.id, [CAP.COMPUTERS_VIEW, CAP.ACTIONS_REQUEST])) return { offered: false, reason: null };
    if (!this.signer.configured()) return { offered: true, reason: 'The approval signer is not set up on this server, so nothing can be approved.' };
    return { offered: true, reason: null };
  }

  private rowView(r: LinuxReboot) {
    const failures = Array.isArray(r.failures) ? (r.failures as string[]) : [];
    return {
      id: r.id, jobId: r.jobId, state: r.state, basis: r.basis, trigger: r.trigger, reason: r.reason, graceMinutes: r.graceMinutes, ignoreSessions: r.ignoreSessions,
      expectedKernel: r.expectedKernel, requiredUnits: r.requiredUnits, rebootRequired: r.rebootRequired, kernelBefore: r.kernelRunning,
      scheduledFor: r.scheduledFor?.toISOString() ?? null, returnDeadline: r.returnDeadline?.toISOString() ?? null, checkedAt: r.checkedAt?.toISOString() ?? null,
      kernelAfter: (r.check as { kernelRunning?: string } | null)?.kernelRunning ?? null,
      failures: failures.map((f) => ({ code: f, words: failureWords(f) })),
      resolvedAt: r.resolvedAt?.toISOString() ?? null, resolveNote: r.resolveNote, createdAt: r.createdAt.toISOString(),
    };
  }

  /** The device's Linux reboot and restart panel: what can be asked for now and why not, and the history. computers:view. */
  async deviceView(actor: ActorContext, endpointId: string, now = new Date()) {
    const ep = await this.endpoint(actor, endpointId);
    await this.sync(now, ep.id);
    const approval = await this.actions.approvalModeFor(actor, ep.id);
    const avail = await this.availability(actor, ep);
    const rows = await this.prisma.linuxReboot.findMany({ where: { endpointId: ep.id }, orderBy: { createdAt: 'desc' }, take: 25 });
    if (!avail.offered && rows.length === 0) return { offered: false, reboot: null, restart: null, history: [], unproven: LINUX_REBOOT_UNPROVEN };
    const inv = await this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId: ep.id } });
    const pol = await this.policyOf(ep.customerId!);
    const kind = inv ? hostKind(inv) : null;
    const ready = (key: string) => avail.reason ?? this.actions.readiness(ep, key);
    // Each basis decided as a person's request with no overrides: the reason a button would refuse.
    const decide = async (basis: 'required' | 'authorized') => {
      const notReady = ready(`${LINUX_REBOOT.id}@${LINUX_REBOOT.version}`);
      if (notReady) return { possible: false, reason: notReady };
      const d = rebootDecision(await this.context({ id: ep.id, customerId: ep.customerId! }, 'person', basis, { overrideLimits: false, ignoreSessions: false, direct: approval === 'direct' }, now));
      return d.ok ? { possible: true, reason: null, window: { startsAt: d.window.startsAt.toISOString(), endsAt: d.window.endsAt.toISOString() }, expectedKernel: d.expectedKernel } : { possible: false, reason: d.message, code: d.code };
    };
    const listed = Array.isArray(inv?.restartServices) ? (inv!.restartServices as string[]) : null;
    const restartReady = ready(`${LINUX_SERVICES_RESTART.id}@${LINUX_SERVICES_RESTART.version}`);
    const restartWhy = restartReady ?? (!inv || inv.source !== 'worker_signed' ? 'This computer has no signed scan from the Linux management worker yet.'
      : listed === null ? 'The latest scan could not tell which services need a restart.' : listed.length === 0 ? 'The latest scan lists no service that needs a restart.' : null);
    return {
      offered: avail.offered,
      host: kind ? { proxmoxNode: kind.proxmoxNode, container: kind.container } : null,
      reboot: {
        required: inv?.rebootRequired ?? null, requiredReason: inv?.rebootReason ?? null, scannedAt: inv?.scannedAt.toISOString() ?? null,
        policy: { mode: pol.policy.mode, words: REBOOT_MODE_WORDS[pol.policy.mode], set: pol.set, unreadable: pol.unreadable, graceMinutes: pol.policy.graceMinutes, maxDeferrals: pol.policy.maxDeferrals, forceAfterMaxDeferrals: pol.policy.forceAfterMaxDeferrals },
        deferrals: await this.deferralsOf(ep.id),
        asRequired: await decide('required'), asAuthorized: await decide('authorized'),
      },
      restart: { listed, possible: restartWhy === null, reason: restartWhy },
      history: rows.map((r) => this.rowView(r)),
      action: { reboot: { title: LINUX_REBOOT.title, warnings: LINUX_REBOOT.warnings, acknowledge: LINUX_REBOOT.acknowledge }, restart: { title: LINUX_SERVICES_RESTART.title, warnings: LINUX_SERVICES_RESTART.warnings, acknowledge: LINUX_SERVICES_RESTART.acknowledge } },
      unproven: LINUX_REBOOT_UNPROVEN,
    };
  }

  // ── Requests ─────────────────────────────────────────────────────────────

  /**
   * Ask for a reboot. A deferral is recorded (and past the maximum, escalated) and refused with its reason.
   *
   * Integration (0.260's maintenance sweep, pm.linux-reboot-automation): with `schedule`, the request is the
   * sweep's in a reboot window, as the policy's last editor: trigger 'schedule' (rebootDecision's automation
   * rules: basis 'required' only, never over logged-in users, never past the limits, escalated at the maximum
   * deferrals), and the plan's window is the intersection of the reboot policy's window and the maintenance
   * window, ending no later than `schedule.notAfter`. The plan is approved by people as any other.
   */
  async requestReboot(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null = null, now = new Date(), schedule: { notAfter: Date; linuxSchedule?: LinuxScheduleBinding | null } | null = null, from: ProposalOrigin | null = null) {
    const ep = await this.endpoint(actor, endpointId);
    const b = RebootBody.safeParse(raw);
    if (!b.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: b.error.issues.slice(0, 3).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
    const trigger: 'person' | 'schedule' = schedule ? 'schedule' : 'person';
    if (schedule && (b.data.basis !== 'required' || b.data.ignoreSessions || b.data.overrideLimits)) {
      throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A scheduled reboot asks only when one is required, never over logged-in users and never past the limits.' });
    }
    await this.sync(now, ep.id);
    const approval = await this.actions.approvalModeFor(actor, ep.id);
    const avail = await this.availability(actor, ep);
    if (!avail.offered) throw new ForbiddenException({ code: 'ACTION_NOT_GRANTED', message: 'Rebooting is not available to you on this device: it needs a Linux device and permission to request higher-risk actions on it.' });
    if (avail.reason) throw new ConflictException({ code: 'REBOOT_NOT_POSSIBLE', message: avail.reason });
    const notReady = this.actions.readiness(ep, `${LINUX_REBOOT.id}@${LINUX_REBOOT.version}`);
    if (notReady) throw new ConflictException({ code: 'ENDPOINT_NOT_READY', message: notReady });
    // A Linux deployment that names this computer holds it to its ring, its site's limit and its redundancy group.
    const held = await this.rings.mayStart(ep.id);
    if (held) throw new ConflictException({ code: 'RING_HOLDS_REBOOT', message: held });
    const ctx = await this.context({ id: ep.id, customerId: ep.customerId! }, trigger, b.data.basis, { overrideLimits: b.data.overrideLimits, ignoreSessions: b.data.ignoreSessions, direct: approval === 'direct' }, now);
    const d = rebootDecision(ctx);
    const inv = ctx.inventory;
    if (!d.ok) {
      if (d.defer) {
        const state = d.escalate ? 'escalated' : 'deferred';
        await this.prisma.$transaction(async (tx) => {
          await tx.linuxReboot.create({ data: {
            tenantId: ep.tenantId, customerId: ep.customerId!, endpointId: ep.id, basis: b.data.basis, trigger, state, reason: d.message.slice(0, 300),
            requestedById: actor.userId, graceMinutes: ctx.policy.graceMinutes, rebootRequired: inv?.rebootRequired ?? null, kernelRunning: inv?.kernelRunning ?? null,
          } });
          await tx.activityLog.create({ data: this.audit.entry({ action: d.escalate ? 'LINUX_REBOOT_ESCALATED' : 'LINUX_REBOOT_DEFERRED', actorId: actor.userId, actorIp: actor.ip, tenantId: ep.tenantId ?? undefined, customerId: ep.customerId!, resource: 'endpoint', resourceId: ep.id, meta: { code: d.code, deferrals: ctx.deferrals + 1 } }) });
        });
        if (d.escalate) await this.notifyEscalation(ep.customerId!, ep.id, ctx.deferrals + 1, d.code.toLowerCase());
      }
      throw new ConflictException({ code: d.code, message: d.message });
    }
    // A scheduled reboot stays inside the maintenance window as well as the reboot policy's own.
    const win = schedule ? { startsAt: d.window.startsAt, endsAt: new Date(Math.min(d.window.endsAt.getTime(), schedule.notAfter.getTime())) } : d.window;
    if (win.endsAt.getTime() - Math.max(win.startsAt.getTime(), now.getTime()) < 10 * 60_000) {
      throw new ConflictException({ code: 'NO_REBOOT_WINDOW', message: 'The reboot policy\'s window and this maintenance window leave less than ten minutes together: no reboot is asked for in this window.' });
    }
    const params = {
      basis: b.data.basis, graceMinutes: ctx.policy.graceMinutes, ignoreSessions: b.data.ignoreSessions,
      expectedKernel: d.expectedKernel, requiredUnits: [...ctx.policy.requiredUnits].sort(),
    };
    const job = await this.actions.createPlan(actor, {
      action: LINUX_REBOOT, endpointIds: [ep.id], params, reason: b.data.reason, startsInMinutes: 0, windowHours: 4,
      window: { notBefore: win.startsAt, notAfter: win.endsAt }, freshMethod, ...(from ?? {}),
      ...(schedule?.linuxSchedule ? { linuxSchedule: schedule.linuxSchedule } : {}),
    });
    try {
      await this.prisma.$transaction(async (tx) => {
        await tx.linuxReboot.create({ data: {
          tenantId: ep.tenantId, customerId: ep.customerId!, endpointId: ep.id, jobId: job.id, basis: b.data.basis, trigger, state: 'requested', reason: b.data.reason,
          requestedById: actor.userId, graceMinutes: params.graceMinutes, ignoreSessions: params.ignoreSessions, expectedKernel: params.expectedKernel,
          requiredUnits: params.requiredUnits, rebootRequired: inv?.rebootRequired ?? null, kernelRunning: inv?.kernelRunning ?? null,
        } });
        await tx.activityLog.create({ data: this.audit.entry({
          action: 'LINUX_REBOOT_REQUESTED', actorId: actor.userId, actorIp: actor.ip, tenantId: ep.tenantId ?? undefined, customerId: ep.customerId!, resource: 'endpoint', resourceId: ep.id,
          meta: { jobId: job.id, trigger, basis: b.data.basis, mode: ctx.policy.mode, policySet: ctx.policySet, overrideLimits: b.data.overrideLimits, ignoreSessions: b.data.ignoreSessions, expectedKernel: d.expectedKernel, rebootRequired: inv?.rebootRequired ?? null, window: { startsAt: d.window.startsAt.toISOString(), endsAt: d.window.endsAt.toISOString() } },
        }) });
      });
    } catch (e) {
      // Another request won the one in-flight slot at the same moment: this plan must not stand.
      await this.actions.cancel(actor, job.id).catch(() => undefined);
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'REBOOT_IN_FLIGHT', message: 'A reboot of this computer was requested at the same moment. One at a time.' });
      throw e;
    }
    return { job: await this.actions.view(job, actor) };
  }

  /** Ask for a service restart of units the latest signed scan listed. */
  async requestRestart(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null = null, from: ProposalOrigin | null = null) {
    const ep = await this.endpoint(actor, endpointId);
    const b = RestartBody.safeParse(raw);
    if (!b.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: b.error.issues.slice(0, 3).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
    const avail = await this.availability(actor, ep);
    if (!avail.offered) throw new ForbiddenException({ code: 'ACTION_NOT_GRANTED', message: 'Restarting services is not available to you on this device.' });
    if (avail.reason) throw new ConflictException({ code: 'RESTART_NOT_POSSIBLE', message: avail.reason });
    const notReady = this.actions.readiness(ep, `${LINUX_SERVICES_RESTART.id}@${LINUX_SERVICES_RESTART.version}`);
    if (notReady) throw new ConflictException({ code: 'ENDPOINT_NOT_READY', message: notReady });
    const inv = await this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId: ep.id } });
    if (!inv || inv.source !== 'worker_signed') throw new ConflictException({ code: 'NO_SIGNED_SCAN', message: 'This computer has no signed scan from the Linux management worker, so no service can be named.' });
    const r = restartRefusal(b.data.units, inv.restartServices);
    if (!r.ok) throw new ConflictException({ code: r.code, message: r.message });
    const blocking = await this.actions.blocking(ep.id, LINUX_SERVICES_RESTART.id);
    if (blocking) throw new ConflictException({ code: 'RESTART_IN_FLIGHT', message: `A service restart on this device is still ${blocking.status.toLowerCase().replace(/_/g, ' ')}.` });
    const units = [...r.units].sort();
    const job = await this.actions.createPlan(actor, { action: LINUX_SERVICES_RESTART, endpointIds: [ep.id], params: { units }, reason: b.data.reason, startsInMinutes: 0, windowHours: 4, freshMethod, ...(from ?? {}) });
    await this.audit.log({ action: 'LINUX_SERVICES_RESTART_REQUESTED', actorId: actor.userId, actorIp: actor.ip, tenantId: ep.tenantId ?? undefined, customerId: ep.customerId!, resource: 'endpoint', resourceId: ep.id, meta: { jobId: job.id, units, scannedAt: inv.scannedAt.toISOString() } });
    return { job: await this.actions.view(job, actor) };
  }

  /** A person records the recovery of a failed reboot. Approver reach over the customer; nothing runs. */
  async resolve(actor: ActorContext, id: string, raw: unknown) {
    const b = ResolveBody.safeParse(raw);
    if (!b.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A note of 3 to 500 characters says what was found and done.' });
    if (!ID_RE.test(id)) throw new NotFoundException('Reboot not found');
    const r = await this.prisma.linuxReboot.findUnique({ where: { id } });
    if (!r) throw new NotFoundException('Reboot not found');
    await this.endpoint(actor, r.endpointId).catch(() => { throw new NotFoundException('Reboot not found'); });
    const why = this.linux.approverRefusal(actor, r.customerId, null);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    if (r.state !== 'failed' && r.state !== 'escalated') throw new ConflictException({ code: 'NOT_ALLOWED_NOW', message: `This reboot is ${r.state}; only a failed or escalated one is resolved by a person.` });
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.linuxReboot.updateMany({ where: { id, state: r.state }, data: { state: r.state === 'failed' ? 'recovered' : 'deferred', resolvedById: actor.userId, resolvedAt: new Date(), resolveNote: b.data.note } });
      if (!u.count) throw new ConflictException({ code: 'NOT_ALLOWED_NOW', message: 'It changed at the same moment. Reload.' });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'LINUX_REBOOT_RECOVERED', actorId: actor.userId, actorIp: actor.ip, tenantId: r.tenantId ?? undefined, customerId: r.customerId, resource: 'endpoint', resourceId: r.endpointId, meta: { rebootId: id, from: r.state, note: b.data.note } }) });
    });
    return this.rowView((await this.prisma.linuxReboot.findUnique({ where: { id } }))!);
  }

  // ── The customer ─────────────────────────────────────────────────────────

  private async customer(actor: ActorContext, businessId: unknown) {
    if (typeof businessId !== 'string' || !ID_RE.test(businessId)) throw new NotFoundException('Customer not found');
    await this.acl.assertBusinessInScope(actor, businessId);
    const b = await this.prisma.customer.findUnique({ where: { id: businessId }, select: { id: true, tenantId: true, isActive: true, isArchived: true } });
    if (!b || !b.isActive || b.isArchived) throw new NotFoundException('Customer not found');
    return b;
  }

  async policyView(actor: ActorContext, businessId: unknown) {
    const b = await this.customer(actor, businessId);
    const p = await this.policyOf(b.id);
    const why = this.linux.approverRefusal(actor, b.id, null);
    return {
      businessId: b.id, policy: p.set ? p.policy : null, applied: p.policy, set: p.set, unreadable: p.unreadable, revision: p.revision, mayEdit: !why, why,
      modes: Object.entries(REBOOT_MODE_WORDS).map(([mode, words]) => ({ mode, words })),
      templates: REBOOT_POLICY_TEMPLATES.map((t) => ({ id: t.id, name: t.name, description: t.description, policy: t.policy })),
    };
  }

  /** Set (or with policy null, remove) the customer's reboot policy. Approver reach; audited before and after. */
  async setPolicy(actor: ActorContext, raw: unknown) {
    const body = z.object({ businessId: z.string().regex(ID_RE), policy: z.union([LinuxRebootPolicy, z.null()]), revision: z.union([z.number().int().min(1), z.null()]) }).strict().safeParse(raw);
    if (!body.success) throw new BadRequestException({ code: 'BAD_POLICY', message: body.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ').slice(0, 400) });
    const b = await this.customer(actor, body.data.businessId);
    const why = this.linux.approverRefusal(actor, b.id, null);
    if (why) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: why });
    const cur = await this.prisma.linuxRebootPolicy.findUnique({ where: { customerId: b.id } });
    if ((cur?.revision ?? null) !== body.data.revision) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'Someone changed this policy since you opened it. Reload and try again.' });
    const p = body.data.policy;
    await this.prisma.$transaction(async (tx) => {
      if (p) {
        if (cur) {
          const u = await tx.linuxRebootPolicy.updateMany({ where: { customerId: b.id, revision: cur.revision }, data: { policy: p, revision: cur.revision + 1, updatedById: actor.userId, updatedAt: new Date() } });
          if (!u.count) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'Someone changed this policy at the same moment. Reload and try again.' });
        } else {
          await tx.linuxRebootPolicy.create({ data: { customerId: b.id, tenantId: b.tenantId, policy: p, revision: 1, updatedById: actor.userId } });
        }
      } else if (cur) {
        const d = await tx.linuxRebootPolicy.deleteMany({ where: { customerId: b.id, revision: cur.revision } });
        if (!d.count) throw new ConflictException({ code: 'POLICY_CHANGED', message: 'Someone changed this policy at the same moment. Reload and try again.' });
      }
      await tx.activityLog.create({ data: this.audit.entry({ action: 'LINUX_REBOOT_POLICY_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: b.tenantId, customerId: b.id, resource: 'linux_reboot_policy', resourceId: b.id, meta: { before: cur ? readPolicy(cur.policy) : null, after: p } }) });
    }).catch((e) => {
      if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') throw new ConflictException({ code: 'POLICY_CHANGED', message: 'Someone set this policy at the same moment. Reload and try again.' });
      throw e;
    });
    return this.policyView(actor, b.id);
  }

  /** Upcoming reboots and the history of one customer, with each one's verification. computers:view, the devices this person sees. */
  async customerView(actor: ActorContext, businessId: unknown, now = new Date()) {
    const b = await this.customer(actor, businessId);
    const visible = await this.prisma.endpoint.findMany({ where: { AND: [this.acl.endpointVisibilityWhere(actor, b.id), { customerId: b.id }] }, select: { id: true, name: true, hostname: true }, take: 5000 });
    const names = new Map(visible.map((e) => [e.id, e.hostname ?? e.name]));
    for (const id of names.keys()) await this.sync(now, id);
    const rows = names.size ? await this.prisma.linuxReboot.findMany({ where: { customerId: b.id, endpointId: { in: [...names.keys()] } }, orderBy: { createdAt: 'desc' }, take: 200 }) : [];
    const view = (r: LinuxReboot) => ({ ...this.rowView(r), endpointId: r.endpointId, device: names.get(r.endpointId) ?? '' });
    return {
      upcoming: rows.filter((r) => IN_FLIGHT.includes(r.state)).map(view),
      attention: rows.filter((r) => r.state === 'failed' || r.state === 'escalated').map(view),
      history: rows.filter((r) => !IN_FLIGHT.includes(r.state)).map(view),
      unproven: LINUX_REBOOT_UNPROVEN,
    };
  }

  // ── The check after a reboot (the worker, public) ─────────────────────────

  private secretMatches(stored: string, offered: string): boolean {
    const a = Buffer.from(stored, 'utf8');
    const b = Buffer.from(sha256(offered), 'utf8');
    return a.length === b.length && timingSafeEqual(a, b);
  }

  private async checkRefused(tenantId: string | null, customerId: string | null, endpointId: string | null, reason: string) {
    const v = this.rejections.admit(RejectionGate.keyOf(endpointId, reason), Date.now());
    if (!v.write) return;
    await this.audit.log({ action: 'LINUX_REBOOT_CHECK_REFUSED', tenantId: tenantId ?? undefined, customerId: customerId ?? undefined, resource: 'endpoint', resourceId: endpointId ?? undefined, meta: { reason, ...(v.suppressed ? { suppressed: v.suppressed } : {}) } });
  }

  /**
   * POST /linux-updates/reboot-check: the worker's signed check after a
   * reboot it scheduled. Authenticated by the device secret, verified under
   * the key pinned for this computer's enrolment identity (the scan's), and
   * decided again here from the facts (rebootFailures).
   */
  async ingestCheck(raw: unknown, now = new Date()): Promise<{ accepted: true; state: string; failures: string[] }> {
    const b = CheckBody.safeParse(raw);
    if (!b.success) throw new BadRequestException({ code: 'BAD_CHECK', message: 'Expected endpointId, agentSecret and signed.' });
    const node = await this.prisma.rustdeskNode.findUnique({
      where: { endpointId: b.data.endpointId },
      select: { tenantId: true, endpointId: true, agentSecretHash: true, enrolmentSecretSha256: true, endpoint: { select: { customerId: true, tenantId: true, status: true } } },
    });
    if (!node?.agentSecretHash || !this.secretMatches(node.agentSecretHash, b.data.agentSecret)) {
      await this.checkRefused(node?.tenantId ?? null, node?.endpoint?.customerId ?? null, node?.endpointId ?? null, 'unauthenticated');
      throw new UnauthorizedException('This device is not recognised');
    }
    const ep = node.endpoint;
    if (!ep?.customerId || ep.status === 'ARCHIVED') throw new NotFoundException('This device is not attached to a customer');
    const endpointId = node.endpointId;
    const tenantId = ep.tenantId ?? node.tenantId ?? null;
    const identity = identityDigest(node.agentSecretHash, node.enrolmentSecretSha256);
    const refuse = async (status: 400 | 404 | 409, code: string, message: string): Promise<never> => {
      await this.checkRefused(tenantId, ep.customerId, endpointId, code);
      if (status === 404) throw new NotFoundException({ code, message });
      throw status === 409 ? new ConflictException({ code, message }) : new BadRequestException({ code, message });
    };
    const inv = await this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId }, select: { source: true, keyIdentity: true, resultKey: true } });
    const pinned = inv?.source === 'worker_signed' && inv.keyIdentity === identity ? inv.resultKey : null;
    if (!pinned) return refuse(409, 'no_pinned_key', 'No worker key is pinned for this device (it has sent no signed scan), so its check cannot be verified.');
    const opened = openLinuxRebootCheck(b.data.signed, pinned);
    if (!opened.ok) return refuse(opened.code === 'check_key_changed' ? 409 : 400, opened.code, opened.message);
    const bytes = opened.bytes;
    let json: unknown;
    try { json = JSON.parse(bytes.toString('utf8')); } catch { return refuse(400, 'check_unreadable', 'The signed check does not parse.'); }
    const st = RebootCheckStatement.safeParse(json);
    if (!st.success) return refuse(400, 'check_unreadable', 'The signed check is not a rem0te-linux-reboot-check/1 statement.');
    const s = st.data;
    if (s.endpointId !== endpointId || s.identity !== identity) return refuse(400, 'check_wrong_device', 'The check names another computer.');
    if (Math.abs(Date.parse(s.checkedAt) - now.getTime()) > 24 * 3_600_000) return refuse(400, 'check_stale', 'The check is more than a day from this server\'s clock.');
    await this.sync(now, endpointId);
    const r = await this.prisma.linuxReboot.findFirst({ where: { endpointId, jobId: s.jobId } });
    if (!r) return refuse(404, 'no_reboot', 'No reboot of this computer has that job.');
    if (r.state !== 'scheduled') return refuse(409, 'reboot_already_decided', `This reboot is already ${r.state}.`);
    const failures = rebootFailures({ bootIdBefore: r.bootIdBefore, expectedKernel: r.expectedKernel, requiredUnits: Array.isArray(r.requiredUnits) ? r.requiredUnits as string[] : [] }, s);
    const state = failures.length ? 'failed' : 'verified';
    await this.finish(r, state, failures, s, now);
    return { accepted: true, state, failures };
  }
}
