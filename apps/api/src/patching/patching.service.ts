import { AgentMigrationService } from '../update-trust/agent-migration.service';
import { assertAssigned } from '../common/unassigned';
import { FULL_AGENT, migrationState } from '../update-trust/agent-migration';
import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException } from '@nestjs/common';
import { Prisma, type ActionJob, type ActionTarget, type PatchDeployment } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { AccessPolicyService } from '../security-controls/access-policy.service';
import { ActionsService } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { MAX_RING_TARGETS, MAX_UPDATES_PER_PLAN, UPDATE_ID_RE, UPDATE_INSTALL, UpdateReboot, planDirect, type UpdateRebootRule } from '../actions/catalog';
import { STAGINGS, evaluateRingGate, targetStates, toEvidenceTarget, validTimezone, type Gate, type GateTarget, type RingEvidence, type Staging } from '../actions/patch-policy';
import { ContainmentService } from '../containment/containment.service';
import { MAX_SCHEDULE_DAYS, Schedule, scheduledStart } from '../common/schedule';
import { REBOOT_SCHEDULE, catalogEntry } from '../actions/catalog';
import { actionTask, patchScanTask, type TaskView } from '../tasks/lifecycle';
import { CLASSIFICATIONS, MANAGER_LABEL, Posture, eligibility, idKey } from './posture';
import { patchSummaryFor, type PatchSummary } from './summary-db';
import { parseReference, type ReferenceQuery } from './references';
import { CAP } from '../rbac/capabilities';
import { KbHoldService } from '../kb-holds/kb-hold.service';
import { BlackoutService } from '../blackouts/blackout.service';
import { HEARTBEAT_STALE_MS } from '../common/connectivity';
import { devicePatchState, tallyDeviceStates, type DevicePatchState } from './device-state';
import { osSupport } from '../diagnostics-catalog/interpret';
import { fleetOsSupport, qualityUpdateLag } from './os-support-fleet';
import { msrcFeedState, qualityFixesFor } from './quality-fixes';
import { cleanBuild } from '../security-center/vuln-msrc';

/**
 * Staged Windows patching (v0.27).
 *
 * 0.62, at the owner's request: a deployment is "all at once" (staging
 * none) unless "Test on one computer first" is ticked. All at once, every
 * ring may be requested together, ring 0 may hold up to 25 computers, and no
 * ring waits for another: rings exist only because one plan names at most
 * 25 computers. What follows is the canary staging, which is what every
 * deployment before 0.62 is, and what an API caller gets without `staging`.
 *
 * A deployment is a fixed set of Windows updates and a fixed list of rings.
 * Ring 0 is the canary: one computer. Each ring is requested separately and
 * becomes one signed plan (windows.update.install@1) that the approval roster
 * approves on its own, with two approvers — so the portal can never widen a
 * rollout past what people approved, and a compromised portal cannot skip a
 * ring.
 *
 * The next ring can be requested only when the previous one passed its gate:
 *   - every computer in it answered, and none is uncertain and unreconciled;
 *   - no more failed computers than the deployment's threshold (more pauses it);
 *   - for the canary, every update is confirmed EFFECTIVE by a scan taken
 *     after the install (and after any restart) — "installed" is not enough;
 *   - the soak time has passed since the ring's last result.
 */

const Ident = z.object({ updateId: z.string().regex(UPDATE_ID_RE), revision: z.number().int().min(1).max(1_000_000) }).strict();
const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);

// 0.52's schedule (a wall-clock time in a named zone) lives in common/schedule.ts from 0.54, shared with a scheduled restart.
export { MAX_SCHEDULE_DAYS, Schedule, scheduledStart } from '../common/schedule';

export const CreateDeploymentDto = z.object({
  businessId: Id,
  name: z.string().trim().min(3).max(120),
  updates: z.array(Ident).min(1).max(MAX_UPDATES_PER_PLAN),
  rings: z.array(z.array(Id).min(1).max(MAX_RING_TARGETS)).min(1).max(5),
  soakHours: z.number().int().min(0).max(168).default(24),
  failureThreshold: z.number().int().min(0).max(MAX_RING_TARGETS).default(0),
  windowHours: z.number().int().min(1).max(24).default(8),
  /** 0.34: never (the default), or restart if required inside each ring plan's window. */
  reboot: UpdateReboot.default('never'),
  /** 0.62: 'none' (all at once) or 'canary'. Absent means canary, as before 0.62; the console sends it explicitly. */
  staging: z.enum(STAGINGS).default('canary'),
}).strict();

export const RequestRingDto = z.object({
  reason: z.string().trim().min(3).max(400),
  startsInMinutes: z.number().int().min(0).max(24 * 60).default(0),
  /** Computers of this ring to leave out, each with why. */
  exclude: z.array(z.object({ endpointId: Id, why: z.string().trim().min(3).max(200) }).strict()).max(MAX_RING_TARGETS).default([]),
  /** 0.52: start at this wall-clock time instead (startsInMinutes must then be 0). */
  schedule: Schedule.optional(),
}).strict();

const ReasonDto = z.object({ reason: z.string().trim().min(3).max(300) }).strict();


/**
 * 0.32: "Install updates" from one computer's Patches tab. It becomes a
 * one-computer deployment — a single canary ring — that goes to the approval
 * roster like any other: two approvals, never the requester. There is no
 * direct per-computer request (ACTION_NOT_DIRECT still holds).
 */
export const InstallDto = z.object({
  updates: z.array(Ident).min(1).max(MAX_UPDATES_PER_PLAN),
  /** 0.34: never (the default), or restart if required inside the plan's window. */
  reboot: UpdateReboot.default('never'),
  reason: z.string().trim().min(3).max(400),
  windowHours: z.number().int().min(1).max(24).default(8),
  startsInMinutes: z.number().int().min(0).max(24 * 60).default(0),
  /** 0.52: Schedule instead of Install now: the plan's window opens at this wall-clock time. */
  schedule: Schedule.optional(),
}).strict();

export type DeploymentUpdate = { updateId: string; revision: number; kb: string | null; title: string; className: string | null; severity: string | null };
type Ring = { endpointIds: string[] };
type Job = ActionJob & { targets: ActionTarget[] };
/** 0.165: gate reasons that waiting will not clear (evaluateRingGate). `soaking`, `in_progress` and `not_requested` are not blocks. */
/**
 * 0.312 (pm.windows-ring-sweep-plan-refresh): the deployment sweep asks the
 * approval signer about a ring plan still awaiting approval at most once
 * every SWEEP_SIGNER_READ_EVERY_MS per plan, and at most
 * SWEEP_SIGNER_READS_PER_PASS times a pass (plans read longest ago first, so
 * none starves). Between reads the plan is judged as last stored, exactly as
 * when the signer cannot be reached. Approval is unchanged: a plan becomes
 * APPROVED only through ActionsService.refresh, from the signer's signed
 * envelope; a person opening the deployment still asks on every read.
 */
export const SWEEP_SIGNER_READ_EVERY_MS = 5 * 60_000;
export const SWEEP_SIGNER_READS_PER_PASS = 50;

export const BLOCKING_GATES: readonly string[] = ['too_many_failures', 'canary_not_effective', 'canary_proved_nothing', 'unreconciled', 'ring_not_run'];
export type { Gate };

/** Built by the patch-policy sweep (0.32); never from a request body. */
export interface PolicyOrigin { policyId: string; windowKey: string; createdById: string }
/** What a ring request under a policy adds: the policy, the exact window, and the filter the agent applies. */
export interface UnderPolicy { policyId: string; name: string; digest: string; allow: Record<string, string[]>; window: { notBefore: Date; notAfter: Date }; /** 0.54: the policy's RustDesk-session exception, carried into its in-window restart. */ ignoreRemoteSession?: true }

/** 0.62: a deployment's staging. Anything the column should never hold (it has a CHECK) reads as canary, the gated one. */
export const stagingOfDeployment = (d: Pick<PatchDeployment, 'staging'>): Staging => (d.staging === 'none' ? 'none' : 'canary');

/** A deployment's restart rule. Anything the column should never hold (it has a CHECK) reads as never. */
export const rebootOf = (d: Pick<PatchDeployment, 'reboot'>): UpdateRebootRule => (UpdateReboot.safeParse(d.reboot).success ? d.reboot as UpdateRebootRule : 'never');

/** 0.52: the signed window a scheduled ring gets: it opens at the scheduled time and lasts the deployment's window. */
export function scheduledWindow(s: Schedule, windowHours: number, now = new Date()): { notBefore: Date; notAfter: Date } {
  const notBefore = scheduledStart(s, now);
  return { notBefore, notAfter: new Date(notBefore.getTime() + windowHours * 3600_000) };
}

type AfterInstallEp = { id: string; name: string; hostname: string | null; customerId: string | null; lastSeenAt: Date | null; patchScanRequestedAt: Date | null };
type InstalledMark = { jobId: string; at: string; waiting: 'restart' | 'scan'; text: string };

@Injectable()
export class PatchingService {
  private readonly logger = new Logger(PatchingService.name);
  /** 0.312: when the sweep last asked the signer about each waiting ring plan (job id → ms). Pruned every pass. */
  private readonly sweepSignerReadAt = new Map<string, number>();
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly policy: AccessPolicyService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
    private readonly migration: AgentMigrationService,
    private readonly containment: ContainmentService,
    private readonly kbHolds: KbHoldService,
    private readonly blackouts: BlackoutService,
  ) {}

  private bad(code: string, message: string, extra: Record<string, unknown> = {}): never {
    throw new BadRequestException({ code, message, ...extra });
  }

  async postures(endpointIds: string[]): Promise<Map<string, Posture>> {
    const rows = await this.prisma.endpointInventory.findMany({ where: { endpointId: { in: endpointIds } }, select: { endpointId: true, patchPosture: true } });
    const out = new Map<string, Posture>();
    for (const r of rows) {
      const p = Posture.safeParse(r.patchPosture);
      if (p.success) out.set(r.endpointId, p.data);
    }
    return out;
  }

  // ── One computer ──────────────────────────────────────────────────────────

  async endpointPatches(actor: ActorContext, endpointId: string) {
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const [inv, ep] = await Promise.all([
      this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { patchPosture: true, patchScannedAt: true, pendingUpdates: true, rebootRequired: true, updatesCheckedAt: true, osCaption: true, osBuild: true, osRevision: true, collectedAt: true } }),
      this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { id: true, name: true, hostname: true, customerId: true, platform: true, agentVersion: true, lastSeenAt: true, updateChannel: true, agentActions: true, patchScanRequestedAt: true, site: { select: { timezone: true } } } }),
    ]);
    const p = Posture.safeParse(inv?.patchPosture);
    const posture = p.success ? p.data : null;
    const after = ep ? await this.afterInstall(ep, inv?.patchScannedAt ?? null, posture) : null;
    const viewer = await this.prisma.user.findUnique({ where: { id: actor.userId }, select: { timeZone: true } });
    // 0.326 (§352, pm.quality-update-staleness): a monthly update Microsoft
    // released more than 45 days ago that this revision lacks, from the msrc
    // feed's stored months (os-support-fleet.ts qualityUpdateLag). Unknown is never current.
    const nowMs = Date.now();
    const feed = await msrcFeedState(this.prisma, nowMs);
    const build = cleanBuild(inv?.osBuild);
    const fixes = build ? (await qualityFixesFor(this.prisma, [build], feed)).get(build) ?? [] : [];
    const windowsSupport = fleetOsSupport({ platform: ep?.platform ?? null, osCaption: inv?.osCaption ?? null, osBuild: inv?.osBuild ?? null, inventoryAt: inv?.collectedAt ?? null }, nowMs);
    const supportEnded = windowsSupport.state === 'ended';
    const qualityUpdates = qualityUpdateLag({
      platform: ep?.platform ?? null, agentVersion: ep?.agentVersion ?? null, osCaption: inv?.osCaption ?? null, osBuild: inv?.osBuild ?? null,
      osRevision: inv?.osRevision ?? null, inventoryAt: inv?.collectedAt?.getTime() ?? null,
    }, fixes, feed, nowMs, { supportEnded });
    return {
      /** 0.326 (§352): the device header's Windows support chip; Windows only, osSupport()'s decision (os-support-fleet.ts). */
      windowsSupport,
      qualityUpdates,
      /** 0.52: the latest install on this computer, its progress and result, and what follows it (restart, scan). */
      afterInstall: after?.view ?? null,
      /** 0.52: the zones a schedule can be given in: the computer's site, and the viewer's own (profile). */
      timeZones: { site: ep?.site?.timezone && validTimezone(ep.site.timezone) ? ep.site.timezone : null, viewer: viewer?.timeZone && validTimezone(viewer.timeZone) ? viewer.timeZone : null },
      maxScheduleDays: MAX_SCHEDULE_DAYS,
      /**
       * 0.237 (§233): whether this computer's Windows build still receives
       * security updates (Diagnostics' end-of-servicing table). Out of
       * servicing, Windows Update offers it no security update, so nothing
       * here or in a policy can install one.
       */
      osSupport: osSupport(inv?.osCaption, inv?.osBuild, inv?.collectedAt?.toISOString() ?? null, Date.now()),
      summary: await this.summaryFor(endpointId),
      supported: ep?.updateChannel === 'signed' && !!ep.agentActions?.includes(`${UPDATE_INSTALL.id}@${UPDATE_INSTALL.version}`),
      scannedAt: inv?.patchScannedAt ?? null,
      scanRequestedAt: ep?.patchScanRequestedAt ?? null,
      scanPending: !!ep?.patchScanRequestedAt && (!inv?.patchScannedAt || ep.patchScanRequestedAt > inv.patchScannedAt),
      error: posture?.error ?? null,
      managers: (posture?.managers ?? []).map((m) => ({ id: m, label: MANAGER_LABEL[m] })),
      autoUpdate: posture?.autoUpdate ?? null,
      reboot: posture?.reboot ?? null,
      updates: (posture?.updates ?? []).map((u) => {
        const e = eligibility(u);
        // 0.52: installed by the latest install, and still listed because
        // Windows offers it until the restart (or no scan has run since).
        const done = after?.installed.get(u.updateId);
        if (done) return { ...u, installable: false, notInstallableBecause: done.text, installedByJob: { jobId: done.jobId, at: done.at, waiting: done.waiting } };
        return { ...u, installable: e.ok, notInstallableBecause: e.reason, installedByJob: null };
      }),
      history: posture?.history ?? [],
      /** 0.32: whether "Install updates" is offered, and if not, why and what to do instead. */
      install: await this.installState(actor, endpointId),
      // Every agent, signed or not, answers the inventory's UPDATE_SCAN (every
      // 12 hours, or on Scan now). Without a signed posture this is what the
      // tab shows: read-only, and never a source for a deployment.
      basic: posture ? null : {
        checkedAt: inv?.updatesCheckedAt ?? null,
        rebootRequired: inv?.rebootRequired ?? null,
        updates: Array.isArray(inv?.pendingUpdates) ? (inv.pendingUpdates as { title: string; kb: string | null; severity: string | null; sizeBytes: number | null }[]) : [],
      },
    };
  }

  /**
   * The evidence-and-age summary of one computer (0.30): what the Patches tab
   * leads with, and — redacted — what a linked ticket is told. No access check:
   * callers check scope (endpointPatches) or are rem0te itself (alert events).
   */
  summaryFor(endpointId: string, now = new Date()): Promise<PatchSummary> {
    return patchSummaryFor(this.prisma, endpointId, now);
  }

  /**
   * 0.52: what the Patches tab shows after Install. The latest install on
   * this computer as a task — queued, handed out, or done with each update's
   * result — and what follows it: the restart someone scheduled after it, and
   * the scan that refreshes the list. Also which offered updates that install
   * already put on the computer: Windows keeps offering an installed update
   * until the restart, so without this the list looked as if nothing had
   * happened (DEWEY-WKS2022, 0.52's changelog).
   *
   * Shown while the install is in flight, after it until a scan has run with
   * no restart pending (at most a week), and for a day after it was canceled
   * or expired. Read only.
   */
  private async afterInstall(ep: AfterInstallEp, scannedAt: Date | null, posture: Posture | null, now = new Date()): Promise<{ view: unknown; installed: Map<string, InstalledMark> } | null> {
    const found = await this.prisma.actionTarget.findFirst({ where: { endpointId: ep.id, job: { actionId: UPDATE_INSTALL.id } }, orderBy: { createdAt: 'desc' }, select: { jobId: true } });
    if (!found) return null;
    // The signer's decision, pulled as every read of a job pulls it (ActionsService.refresh).
    await this.actions.refresh((await this.prisma.actionJob.findUnique({ where: { id: found.jobId } }))!);
    const t = (await this.prisma.actionTarget.findFirst({ where: { endpointId: ep.id, jobId: found.jobId }, include: { job: true } }))!;
    const epRow = { id: ep.id, name: ep.name, hostname: ep.hostname, customerId: ep.customerId, lastSeenAt: ep.lastSeenAt };
    const titleOf = (id: string) => catalogEntry(id, 1)?.title ?? id;
    const held = !!(await this.containment.blocking('actions', t.job.customerId));
    const task: TaskView = actionTask(t.job, t, { now, held, titleOf, endpoint: epRow });
    const installed = new Map<string, InstalledMark>();
    const resultAt = t.resultAt;
    const unscanned = !!resultAt && (!scannedAt || resultAt > scannedAt);
    // A scan older than the result cannot know about the restart the result asks for.
    const rebootPending = unscanned ? !!(task.restartPending || posture?.reboot.pending) : !!posture?.reboot.pending;
    const settled = !!resultAt && (now.getTime() - resultAt.getTime() > 7 * 86_400_000 || (!unscanned && !rebootPending));
    const stoppedLongAgo = !task.inFlight && !resultAt && now.getTime() - t.job.createdAt.getTime() > 86_400_000;
    if (settled || stoppedLongAgo) return { view: null, installed };

    const updates = ((t.result ?? null) as { updates?: { updateId: string; state: string }[] } | null)?.updates ?? [];
    if (resultAt) {
      for (const u of updates) {
        if (u.state !== 'installed' && u.state !== 'restart_required') continue;
        installed.set(u.updateId, {
          jobId: t.jobId, at: resultAt.toISOString(), waiting: rebootPending ? 'restart' : 'scan',
          text: rebootPending ? 'Installed, waiting for the restart: Windows lists it until the computer restarts and scans again.' : 'Installed; it leaves this list at the next scan.',
        });
      }
    }
    const r = await this.prisma.actionTarget.findFirst({ where: { endpointId: ep.id, job: { actionId: REBOOT_SCHEDULE.id }, createdAt: { gte: t.createdAt } }, orderBy: { createdAt: 'desc' }, include: { job: true } });
    const restart = r ? actionTask(r.job, r, { now, held, titleOf, endpoint: epRow }) : null;
    const scan = ep.patchScanRequestedAt ? patchScanTask(ep.id, epRow, ep.patchScanRequestedAt, scannedAt, now) : null;
    const full = await this.actions.endpointFor(ep.id);
    const notReady = full ? this.actions.readiness(full, `${REBOOT_SCHEDULE.id}@${REBOOT_SCHEDULE.version}`) : 'Computer not found.';
    const restartOpen = await this.actions.blocking(ep.id, REBOOT_SCHEDULE.id);
    return {
      installed,
      view: {
        task,
        deploymentId: t.job.deploymentId,
        installed: updates.filter((u) => u.state === 'installed' || u.state === 'restart_required').length,
        failed: updates.filter((u) => u.state === 'failed').length,
        restartRequired: !!resultAt && (task.state === 'restart_required' || rebootPending),
        scannedSince: !!resultAt && !unscanned,
        restart,
        scan,
        // The banner's Schedule restart is windows.reboot.schedule, requested
        // like any other action (POST /endpoints/:id/actions): its fixed
        // warning, its 2-hour window and the session check all apply.
        scheduleRestart: { possible: !notReady && !restartOpen, reason: notReady ?? (restartOpen ? 'A restart request for this computer is already open.' : null) },
      },
    };
  }

  // ── Building a deployment ─────────────────────────────────────────────────

  /** The computers of a business this person could put in a deployment, and the updates they are offered. */
  // ── KB and CVE references (0.118) ─────────────────────────────────────────

  /**
   * Which of the caller's computers Windows Update still offers an update
   * carrying this KB or CVE, and (for a KB) which recorded installing it.
   * Read only, from what the computers last reported; nothing is asked of a
   * computer or of any outside service. The where is the device reports'
   * (`computers:view`, endpointVisibilityWhere, ACTIVE), narrowed to a
   * business the caller may name. Computers that never reported Windows
   * Update are counted, never assumed patched.
   */
  async references(actor: ActorContext, rawQ: unknown, businessId?: string) {
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    const q = parseReference(rawQ);
    if (!q) this.bad('BAD_REFERENCE', 'Enter a KB number (KB5034441) or a CVE id (CVE-2024-21351).');
    if (businessId !== undefined && businessId !== '' && !Id.safeParse(businessId).success) this.bad('INVALID_REQUEST', 'businessId is not an id');
    const visible: Prisma.EndpointWhereInput = { AND: [this.acl.endpointVisibilityWhere(actor, businessId || undefined), { status: 'ACTIVE' }] };
    const pendingMatch: Prisma.EndpointInventoryWhereInput = q.kind === 'kb'
      ? { pendingUpdates: { array_contains: [{ kb: q.value }] } }
      : { pendingUpdates: { array_contains: [{ cves: [q.value] }] } };
    const select = { id: true, name: true, hostname: true, customerId: true, customer: { select: { name: true } }, inventory: { select: { pendingUpdates: true, updatesCheckedAt: true } } } as const;
    const missingRows = await this.prisma.endpoint.findMany({
      where: { AND: [visible, { inventory: { is: pendingMatch } }] },
      select, orderBy: { name: 'asc' }, take: REFERENCE_LIMIT + 1,
    });
    const missing = missingRows.slice(0, REFERENCE_LIMIT).map((e) => ({
      id: e.id, name: e.hostname ?? e.name, business: e.customer?.name ?? null, checkedAt: e.inventory?.updatesCheckedAt ?? null,
      updates: matchingUpdates(e.inventory?.pendingUpdates, q),
    }));
    let installed: { id: string; name: string; business: string | null; checkedAt: Date | null }[] = [];
    let installedMore = false;
    if (q.kind === 'kb') {
      const rows = await this.prisma.endpoint.findMany({
        where: { AND: [visible, { id: { notIn: missingRows.map((e) => e.id) } }, { inventory: { is: { patchPosture: { path: ['history'], array_contains: [{ kb: q.value, operation: 'install', result: 'succeeded' }] } } } }] },
        select: { id: true, name: true, hostname: true, customer: { select: { name: true } }, inventory: { select: { patchScannedAt: true } } },
        orderBy: { name: 'asc' }, take: REFERENCE_LIMIT + 1,
      });
      installedMore = rows.length > REFERENCE_LIMIT;
      installed = rows.slice(0, REFERENCE_LIMIT).map((e) => ({ id: e.id, name: e.hostname ?? e.name, business: e.customer?.name ?? null, checkedAt: e.inventory?.patchScannedAt ?? null }));
    }
    const notReported = await this.prisma.endpoint.count({
      where: { AND: [visible, { platform: 'windows' }, { OR: [{ inventory: { is: null } }, { inventory: { is: { updatesCheckedAt: null } } }] }] },
    });
    return {
      query: q, missing, missingMore: missingRows.length > REFERENCE_LIMIT, installed, installedMore, notReported,
      limit: REFERENCE_LIMIT,
    };
  }

  async candidates(actor: ActorContext, businessId: string) {
    if (!Id.safeParse(businessId).success) this.bad('INVALID_REQUEST', 'businessId is required');
    const eps = await this.prisma.endpoint.findMany({
      where: { AND: [this.acl.endpointVisibilityWhere(actor, businessId), { customerId: businessId, status: { not: 'ARCHIVED' } }] },
      select: { id: true, name: true, hostname: true, deviceClass: true, isOnline: true, customerId: true, accessMode: true, updateChannel: true, agentActions: true, agentSha256: true },
      orderBy: { name: 'asc' }, take: 500,
    });
    const postures = await this.postures(eps.map((e) => e.id));
    const updates = new Map<string, DeploymentUpdate & { offeredOn: number; installable: boolean; notInstallableBecause: string | null }>();
    const computers = [];
    for (const e of eps) {
      const full = await this.actions.endpointFor(e.id);
      const notReady = full ? this.actions.readiness(full, `${UPDATE_INSTALL.id}@${UPDATE_INSTALL.version}`) : 'not found';
      const p = postures.get(e.id) ?? null;
      computers.push({
        id: e.id, hostname: e.hostname ?? e.name, deviceClass: e.deviceClass, isOnline: e.isOnline,
        notReady, scannedAt: p?.scannedAt ?? null, managers: (p?.managers ?? []).map((m) => MANAGER_LABEL[m]), rebootPending: p?.reboot.pending ?? null,
        offered: p?.updates.length ?? null,
      });
      for (const u of p?.updates ?? []) {
        const k = idKey(u);
        const e2 = eligibility(u);
        const cur = updates.get(k);
        if (cur) cur.offeredOn++;
        else updates.set(k, { updateId: u.updateId, revision: u.revision, kb: u.kb ?? null, title: u.title, className: u.className ?? null, severity: u.severity || null, offeredOn: 1, installable: e2.ok, notInstallableBecause: e2.reason });
      }
    }
    return { computers, updates: [...updates.values()].sort((a, b) => Number(b.installable) - Number(a.installable) || b.offeredOn - a.offeredOn) };
  }

  async create(actor: ActorContext, raw: unknown) {
    const parsed = CreateDeploymentDto.safeParse(raw);
    if (!parsed.success) this.bad('INVALID_REQUEST', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
    const d = await this.build(actor, parsed.data, 'DEPLOYMENT', null);
    return this.detail(actor, d.id);
  }

  /**
   * Check and store a deployment. Every computer is checked as for any
   * deployment — scope, live access to high-impact requests, readiness, a
   * signed scan, not managed elsewhere — whoever or whatever asks.
   */
  async build(actor: ActorContext, dto: z.infer<typeof CreateDeploymentDto>, origin: 'DEPLOYMENT' | 'MANUAL' | 'POLICY', policy: PolicyOrigin | null): Promise<PatchDeployment> {
    const all = dto.rings.flat();
    if (new Set(all).size !== all.length) this.bad('BAD_RINGS', 'A computer can be in one ring only.');
    if (dto.staging === 'canary' && dto.rings[0].length !== 1) this.bad('BAD_RINGS', 'Ring 0 is the canary: exactly one computer.');
    if (new Set(dto.updates.map(idKey)).size !== dto.updates.length) this.bad('INVALID_REQUEST', 'An update is listed twice.');

    // A policy's deployment holds every computer the policy names, so ring
    // positions match the signed policy. Its canary is checked now; a later
    // ring's computers are checked when that ring is requested, and any not
    // ready then are left out of its plan with the reason (requestRing's
    // exclude). Scope and business are checked for all of them, always.
    // 0.62: a policy deployment that installs all at once has no canary; each
    // computer is checked when its ring is requested, and its updates may be
    // offered on any of them.
    const checkNow = (id: string) => origin !== 'POLICY' || (dto.staging === 'canary' && id === dto.rings[0][0]);
    const offeredOn = (id: string) => checkNow(id) || (origin === 'POLICY' && dto.staging === 'none');
    for (const id of all) {
      await this.acl.assertEndpointInScope(actor, id);
      const ep = await this.actions.endpointFor(id);
      if (!ep || ep.customerId !== dto.businessId || ep.status === 'ARCHIVED' || !(await this.acl.canReachEndpoint(actor, ep))) throw new NotFoundException('Computer not found');
      if (!checkNow(id)) continue;
      const name = ep.hostname ?? ep.name;
      const d = await this.policy.evaluateAction(actor, ep, 'high');
      if (!d.ok) throw new ForbiddenException({ code: d.reason.toUpperCase(), message: `${name}: ${d.message}`, endpointId: id });
      const notReady = this.actions.readiness(ep, `${UPDATE_INSTALL.id}@${UPDATE_INSTALL.version}`);
      if (notReady) throw new ConflictException({ code: 'ENDPOINT_NOT_READY', message: `${name}: ${notReady}`, endpointId: id });
    }
    const postures = await this.postures(all);
    for (const id of all.filter(checkNow)) {
      const p = postures.get(id);
      const ep = (await this.actions.endpointFor(id))!;
      if (!p) throw new ConflictException({ code: 'NO_PATCH_POSTURE', message: `${ep.hostname ?? ep.name} has not reported a patch scan yet. Refresh its inventory and wait for the scan.`, endpointId: id });
      if (p.managers.length) throw new ConflictException({ code: 'MANAGED_ELSEWHERE', message: `${ep.hostname ?? ep.name}'s updates are managed by ${p.managers.map((m) => MANAGER_LABEL[m]).join(', ')}; its agent would refuse the plan. Leave it out, or patch it there.`, endpointId: id });
    }
    // Every update must be one that some computer in the deployment is
    // offered and may install: that is also where its title and KB come from.
    const updates: DeploymentUpdate[] = [];
    for (const want of dto.updates) {
      let found: DeploymentUpdate | null = null;
      for (const [eid, p] of postures) {
        if (!offeredOn(eid)) continue;
        const u = p.updates.find((x) => idKey(x) === idKey(want));
        if (!u) continue;
        const e = eligibility(u);
        if (!e.ok) this.bad('UPDATE_NOT_INSTALLABLE', `${u.kb ?? u.title}: ${e.reason}.`);
        // The class name shown (and judged by a patch policy) is the one the
        // classification id means, never the device's own label for it.
        found = { updateId: u.updateId, revision: u.revision, kb: u.kb ?? null, title: u.title, className: CLASSIFICATIONS[u.classification] ?? u.className ?? null, severity: u.severity || null };
        break;
      }
      if (!found) this.bad('UPDATE_NOT_OFFERED', `No computer in this deployment is offered ${want.updateId} (revision ${want.revision}). Pick updates from a recent scan.`);
      updates.push(found);
    }
    const first = (await this.actions.endpointFor(all[0]))!;
    const d = await this.prisma.patchDeployment.create({
      data: {
        tenantId: first.tenantId, customerId: dto.businessId, name: dto.name, updates: updates as unknown as Prisma.InputJsonValue,
        rings: dto.rings.map((r) => ({ endpointIds: r })) as unknown as Prisma.InputJsonValue,
        soakHours: dto.soakHours, failureThreshold: dto.failureThreshold, windowHours: dto.windowHours, reboot: dto.reboot, staging: dto.staging, createdById: actor.userId,
        origin, policyId: policy?.policyId ?? null, windowKey: policy?.windowKey ?? null,
      },
    });
    await this.audit.log({ tenantId: first.tenantId ?? undefined, customerId: dto.businessId, actorId: actor.userId, actorIp: actor.ip, action: 'PATCH_DEPLOYMENT_CREATED', resource: 'patch_deployment', resourceId: d.id, meta: { name: dto.name, origin, policyId: policy?.policyId ?? null, windowKey: policy?.windowKey ?? null, updates: updates.map((u) => u.kb ?? u.updateId), rings: dto.rings.map((r) => r.length), staging: dto.staging, soakHours: dto.soakHours, failureThreshold: dto.failureThreshold, reboot: dto.reboot } });
    return d;
  }

  // ── Installing from one computer's Patches tab (0.32) ────────────────────

  /**
   * Can this person install updates on this computer from its Patches tab,
   * and if not, exactly why and what to do. The button is offered only when
   * `possible`; the same checks run again when the request arrives, and once
   * more inside build().
   */
  async installState(actor: ActorContext, endpointId: string): Promise<{
    possible: boolean; reason: string | null; fix: string | null; installable: number;
    fixAction?: 'agent-card'; fixLink?: { href: string; label: string } | null;
  }> {
    const no = (reason: string, fix: string | null) => ({ possible: false, reason, fix, installable: 0 });
    const ep = await this.actions.endpointFor(endpointId);
    if (!ep || !ep.customerId) return no('This computer is not in a business.', null);
    const full = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { isOnline: true, updateChannel: true } });
    if (full?.updateChannel !== 'signed') {
      // 0.34: point at the Agent card's button when it would work, and name
      // exactly what is missing when it would not (agent-migration.ts).
      const standard = 'This computer runs the standard agent, which only reports updates. Installing needs the signed agent, which runs only plans approved on the roster.';
      const open = await this.migration.openFor(endpointId);
      if (open) {
        const st = migrationState(open);
        return { ...no(standard, `An upgrade to the signed agent is already requested. ${st.text} Follow it on the Agent card (Overview tab).`), fixAction: 'agent-card', fixLink: FULL_AGENT };
      }
      const b = await this.migration.block(endpointId);
      if (!b) return { ...no(standard, 'Upgrade it: press "Upgrade to full agent" at the top of the computer’s page or on its Agent card (Overview tab). It keeps the enrolment, device secret and RustDesk configuration. Or let the automatic migration move it (Devices → Full agent).'), fixAction: 'agent-card', fixLink: FULL_AGENT };
      return { ...no(standard, `${b.reason}${b.fix ? ` ${b.fix}` : ''}`), fixLink: b.link ?? null };
    }
    const notReady = this.actions.readiness(ep, `${UPDATE_INSTALL.id}@${UPDATE_INSTALL.version}`);
    if (notReady) {
      return no(notReady, /no signed agent build is published/i.test(notReady) ? 'Publish a signed release (Patching setup, step 1).'
        : /legacy agent/i.test(notReady) ? 'Switch this computer to the signed channel (Patching setup, step 2).'
          : /no enrolled device identity/i.test(notReady) ? 'Re-enrol the computer so it has a device identity.'
            : 'Let it update to the published signed build: it updates itself at its next check-in.');
    }
    const posture = (await this.postures([endpointId])).get(endpointId) ?? null;
    if (!posture) return no('The signed agent has not reported a Windows Update scan yet.', 'Press Scan now and wait for the computer to report.');
    if (posture.managers.length) {
      return no(`Updates on this computer are managed by ${posture.managers.map((m) => MANAGER_LABEL[m]).join(', ')}, and its agent would refuse the plan.`, 'Patch it there, or remove that policy from the computer and scan again.');
    }
    if (!full.isOnline) return no('The computer is offline. A plan is only delivered while it checks in, and its approval window would likely pass first.', 'Wait until it is online.');
    if (!this.signer.configured()) return no('The approval signer is not set up on this server, so nothing can be approved.', 'Install the approval signer and set APPROVAL_SIGNER_INTERNAL_URL (Patching setup, steps 3–5).');
    const d = await this.policy.evaluateAction(actor, ep, 'high');
    if (!d.ok) return no(d.message, d.reason === 'action_not_granted' ? 'Ask someone whose access includes higher-risk requests.' : null);
    const blocking = await this.actions.blocking(endpointId, UPDATE_INSTALL.id);
    if (blocking) return no(blocking.status === 'UNKNOWN' ? 'An earlier install on this computer has an uncertain outcome.' : `An install on this computer has already been requested and has not finished (${blocking.status.toLowerCase().replace(/_/g, ' ')}).`, blocking.status === 'UNKNOWN' ? 'Reconcile it on its deployment page first.' : 'Wait for it to finish, or cancel it.');
    const installable = posture.updates.filter((u) => eligibility(u).ok).length;
    if (!installable) return no('Windows Update offers this computer nothing a plan may install.', null);
    return { possible: true, reason: null, fix: null, installable };
  }

  /** "Install updates": one computer, one ring, the usual two approvals. Returns the deployment and its plan. */
  async installOnEndpoint(actor: ActorContext, endpointId: string, raw: unknown, freshMethod?: string | null) {
    const parsed = InstallDto.safeParse(raw);
    if (!parsed.success) this.bad('INVALID_REQUEST', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
    const dto = parsed.data;
    await this.acl.assertEndpointInScope(actor, endpointId);
    // 0.57 (§70): no patch install on an unassigned computer.
    const owner = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { customerId: true, tenantId: true } });
    if (owner) assertAssigned(owner);
    // 0.52: refused before anything is written, like every other check here.
    if (dto.schedule) { if (dto.startsInMinutes) this.bad('INVALID_REQUEST', 'Give a schedule or startsInMinutes, not both.'); scheduledStart(dto.schedule); }
    const st = await this.installState(actor, endpointId);
    if (!st.possible) throw new ConflictException({ code: 'INSTALL_NOT_POSSIBLE', message: st.reason, fix: st.fix });
    // 0.169 (§159): refused before the one-computer deployment is written, as createPlan would refuse its plan.
    const held = await this.kbHolds.planConflicts([endpointId], dto.updates, []);
    if (held.length) throw new ConflictException({ code: 'KB_HELD', message: `${held[0].kb} is held on this device until ${held[0].expiresAt.toISOString()}. Leave it out of the install, or end the hold.`, holds: held.map((h) => ({ kb: h.kb, holdId: h.holdId, expiresAt: h.expiresAt })) });
    const ep = (await this.actions.endpointFor(endpointId))!;
    await this.actions.assertDirectFresh(ep.customerId!, freshMethod);
    const host = (ep.hostname ?? ep.name).slice(0, 64);
    const d = await this.build(actor, {
      businessId: ep.customerId!, name: `Install on ${host}`.slice(0, 120), updates: dto.updates, rings: [[endpointId]],
      // One computer, one ring: it completes only once the updates are confirmed effective, as before 0.62.
      soakHours: 0, failureThreshold: 0, windowHours: dto.windowHours, reboot: dto.reboot, staging: 'canary',
    }, 'MANUAL', null);
    const out = await this.requestRing(actor, d.id, 0, { reason: dto.reason, startsInMinutes: dto.startsInMinutes, ...(dto.schedule ? { schedule: dto.schedule } : {}) }, undefined, freshMethod);
    await this.audit.log({ tenantId: d.tenantId ?? undefined, customerId: d.customerId, actorId: actor.userId, actorIp: actor.ip, action: 'PATCH_INSTALL_REQUESTED', resource: 'endpoint', resourceId: endpointId, meta: { deploymentId: d.id, jobId: out.job.id, updates: dto.updates.length, reboot: dto.reboot, scheduledFor: dto.schedule ? out.job.window.notBefore : null } });
    return out;
  }

  // ── Reading ───────────────────────────────────────────────────────────────

  private async scoped(actor: ActorContext, id: string): Promise<PatchDeployment> {
    const d = Id.safeParse(id).success ? await this.prisma.patchDeployment.findUnique({ where: { id } }) : null;
    // 0.261 (§263): a Linux deployment is LinuxRingsService's; these routes never read one.
    if (!d || d.platform !== 'windows') throw new NotFoundException('Deployment not found');
    // 0.214 (§209): the record's own customer first. The per-computer loop below passes vacuously for a record that names no computer, so on its own it let any caller read one.
    if (!actor.isPlatformAdmin && actor.businessId !== d.customerId) throw new NotFoundException('Deployment not found');
    // Every computer in it must be visible: a deployment is not readable
    // through access to one of its computers.
    for (const r of d.rings as unknown as Ring[]) for (const e of r.endpointIds) await this.acl.assertEndpointInScope(actor, e).catch(() => { throw new NotFoundException('Deployment not found'); });
    return d;
  }

  async list(actor: ActorContext, businessId: string) {
    if (!Id.safeParse(businessId).success) this.bad('INVALID_REQUEST', 'businessId is required');
    const rows = await this.prisma.patchDeployment.findMany({ where: { customerId: businessId, platform: 'windows' }, orderBy: { createdAt: 'desc' }, take: 50 });
    const out = [];
    for (const d of rows) {
      try { await this.scoped(actor, d.id); } catch { continue; }
      const rings = d.rings as unknown as Ring[];
      const jobs = await this.prisma.actionJob.findMany({ where: { deploymentId: d.id }, select: { ring: true, status: true }, orderBy: { createdAt: 'desc' } });
      out.push({ id: d.id, name: d.name, origin: d.origin, policyId: d.policyId, status: d.status, staging: stagingOfDeployment(d), pausedReason: d.pausedReason, rings: rings.map((r) => r.endpointIds.length), updates: (d.updates as unknown as DeploymentUpdate[]).length, lastRing: jobs[0]?.ring ?? null, lastRingStatus: jobs[0]?.status ?? null, createdAt: d.createdAt });
    }
    return out;
  }

  private async ringJobs(d: PatchDeployment): Promise<Map<number, Job>> {
    const rows = await this.prisma.actionJob.findMany({ where: { deploymentId: d.id }, orderBy: { createdAt: 'asc' }, select: { id: true } });
    const out = new Map<number, Job>();
    for (const r of rows) {
      const j = await this.actions.load(r.id);
      out.set(j.ring!, j); // the latest plan for each ring wins
    }
    return out;
  }

  /**
   * 0.312 (pm.windows-ring-sweep-plan-refresh): ringJobs for the sweep. A plan
   * not awaiting approval is loaded as before (no signer call: refresh only
   * asks about AWAITING_APPROVAL). A waiting plan is refreshed from the signer
   * only when chosen by planSweepSignerReads; otherwise it is rolled up as
   * stored, which never asks the signer.
   */
  private async sweepRingJobs(d: PatchDeployment, refreshIds: ReadonlySet<string>): Promise<Map<number, Job>> {
    const rows = await this.prisma.actionJob.findMany({ where: { deploymentId: d.id }, orderBy: { createdAt: 'asc' }, select: { id: true, status: true } });
    const out = new Map<number, Job>();
    for (const r of rows) {
      const j = r.status !== 'AWAITING_APPROVAL' || refreshIds.has(r.id) ? await this.actions.load(r.id) : await this.actions.rollup(r.id);
      out.set(j.ring!, j); // the latest plan for each ring wins
    }
    return out;
  }

  /**
   * 0.312: which waiting ring plans this pass asks the signer about: those not
   * asked within SWEEP_SIGNER_READ_EVERY_MS, longest ago (or never) first, at
   * most SWEEP_SIGNER_READS_PER_PASS. Records the reads and forgets plans no
   * longer waiting, so the memory is bounded by the waiting plans.
   */
  planSweepSignerReads(waiting: string[], nowMs: number): Set<string> {
    const live = new Set(waiting);
    for (const id of [...this.sweepSignerReadAt.keys()]) if (!live.has(id)) this.sweepSignerReadAt.delete(id);
    const due = waiting
      .filter((id) => { const at = this.sweepSignerReadAt.get(id); return at === undefined || nowMs - at >= SWEEP_SIGNER_READ_EVERY_MS; })
      .sort((a, b) => (this.sweepSignerReadAt.get(a) ?? -Infinity) - (this.sweepSignerReadAt.get(b) ?? -Infinity))
      .slice(0, SWEEP_SIGNER_READS_PER_PASS);
    for (const id of due) this.sweepSignerReadAt.set(id, nowMs);
    return new Set(due);
  }

  private gateTarget(t: ActionTarget, posture: Posture | null): GateTarget {
    return {
      endpointId: t.endpointId, status: t.status, statusReason: t.statusReason, reconciled: !!t.reconciledAt, reconcileNote: t.reconcileNote,
      resultAt: t.resultAt, result: t.result as GateTarget['result'], scan: posture,
    };
  }

  private computerStates(d: PatchDeployment, j: Job | undefined, endpointId: string, posture: Posture | null) {
    const t = j?.targets.find((x) => x.endpointId === endpointId) ?? null;
    return targetStates(d.updates as unknown as DeploymentUpdate[], t ? this.gateTarget(t, posture) : null, j?.status ?? '');
  }

  /**
   * May the ring after `ring` be requested? The rule is shared with the
   * approval signer (actions/patch-policy.ts evaluateRingGate), which runs it
   * again over the evidence before signing a later ring under a policy.
   */
  gate(d: PatchDeployment, ring: number, j: Job | undefined, postures: Map<string, Posture>, now = new Date()): Gate {
    return evaluateRingGate({
      ring, canary: stagingOfDeployment(d) === 'canary', jobStatus: j?.status ?? null, targets: (j?.targets ?? []).map((t) => this.gateTarget(t, postures.get(t.endpointId) ?? null)),
      updates: d.updates as unknown as DeploymentUpdate[], failureThreshold: d.failureThreshold, soakHours: d.soakHours,
    }, now);
  }

  /**
   * 0.165 (§156, ux.queue-ring-blocked): which of these deployments is held
   * at a pilot ring, for the dashboard's work queue. **Read-only**: it runs
   * the same gate as detail() (evaluateRingGate, shared with the signer) but
   * never applies detail()'s lazy pause or completion, so reading the queue
   * changes nothing. A deployment is blocked when it is PAUSED, or when, under
   * canary staging, the newest ring that ran has a gate that will not open by
   * waiting (BLOCKING_GATES: not soaking and not in progress) and the ring
   * after it has not been requested. `scannedAt` is the newest scan among that
   * ring's computers: the evidence the gate read. The caller chooses the
   * deployments (its own visibility rule); this widens nothing.
   */
  async blockedRings(ds: PatchDeployment[], now = new Date()): Promise<Map<string, { ring: number; reason: string; detail: string; scannedAt: Date | null; since: Date }>> {
    const out = new Map<string, { ring: number; reason: string; detail: string; scannedAt: Date | null; since: Date }>();
    for (const d of ds) {
      const rings = d.rings as unknown as Ring[];
      if (d.status === 'PAUSED') {
        out.set(d.id, { ring: -1, reason: 'paused', detail: d.pausedReason ?? 'The deployment is paused.', scannedAt: null, since: d.updatedAt });
        continue;
      }
      if (d.status !== 'ACTIVE' || stagingOfDeployment(d) !== 'canary') continue;
      // Read directly, never through the ring-jobs helper: ActionsService.load refreshes (and may write) a plan's state.
      const jobs = new Map<number, Job>();
      for (const j of await this.prisma.actionJob.findMany({ where: { deploymentId: d.id }, include: { targets: true }, orderBy: { createdAt: 'asc' } })) {
        if (j.ring !== null) jobs.set(j.ring, j); // the latest plan for each ring wins
      }
      let last = -1;
      for (let i = 0; i < rings.length; i++) if (jobs.has(i)) last = i;
      if (last < 0 || last >= rings.length - 1 || jobs.has(last + 1)) continue;
      const j = jobs.get(last)!;
      const postures = await this.postures(j.targets.map((t) => t.endpointId));
      const g = this.gate(d, last, j, postures, now);
      if (!BLOCKING_GATES.includes(g.reason)) continue;
      const scans = [...postures.values()].map((p) => Date.parse(p.scannedAt)).filter(Number.isFinite);
      out.set(d.id, { ring: last, reason: g.reason, detail: g.detail, scannedAt: scans.length ? new Date(Math.max(...scans)) : null, since: j.updatedAt });
    }
    return out;
  }

  /**
   * 0.169 (patch.device-states, §159): each computer's state in this
   * deployment, in words (device-state.ts). **Read-only**: jobs are read
   * directly, never through ActionsService.load, which may refresh a plan.
   * Verified only from a scan after the install that no longer offers the
   * updates (updateState's `effective`), never from the install answer.
   */
  async deviceStates(d: PatchDeployment, now = new Date()): Promise<Map<string, { state: DevicePatchState; words: string; ring: number }>> {
    const rings = d.rings as unknown as Ring[];
    const all = rings.flatMap((r) => r.endpointIds);
    const jobs = new Map<number, Job>();
    for (const j of await this.prisma.actionJob.findMany({ where: { deploymentId: d.id }, include: { targets: true }, orderBy: { createdAt: 'asc' } })) {
      if (j.ring !== null) jobs.set(j.ring, j);
    }
    const postures = await this.postures(all);
    const seen = new Map((await this.prisma.endpoint.findMany({ where: { id: { in: all } }, select: { id: true, lastSeenAt: true } })).map((e) => [e.id, e.lastSeenAt]));
    const blackout = [...jobs.values()].some((j) => j.blackoutHeld) ? await this.blackouts.activeFor(d.customerId, now) : null;
    const out = new Map<string, { state: DevicePatchState; words: string; ring: number }>();
    rings.forEach((r, i) => {
      const j = jobs.get(i);
      for (const e of r.endpointIds) {
        const t = j?.targets.find((x) => x.endpointId === e) ?? null;
        const p = postures.get(e) ?? null;
        const s = devicePatchState({
          target: t ? { status: t.status, statusReason: t.statusReason, result: t.result as never, resultAt: t.resultAt } : null,
          jobStatus: j?.status ?? null,
          updates: this.computerStates(d, j, e, p),
          scan: p ? { scannedAt: p.scannedAt, rebootPending: p.reboot.pending, managers: p.managers.map((m) => MANAGER_LABEL[m]) } : null,
          lastSeenAt: seen.get(e) ?? null, staleMs: HEARTBEAT_STALE_MS,
          heldBy: j?.blackoutHeld && blackout ? `the blackout "${blackout.name}" holds the plan until ${blackout.endsAt.toISOString()}.` : null,
        }, now);
        out.set(e, { ...s, ring: i });
      }
    });
    return out;
  }

  /** What the signer is told about ring `ring` before it signs the next one under a policy. */
  async ringEvidence(d: PatchDeployment, ring: number): Promise<RingEvidence | null> {
    const j = (await this.ringJobs(d)).get(ring);
    if (!j) return null;
    const postures = await this.postures(j.targets.map((t) => t.endpointId));
    const updates = d.updates as unknown as DeploymentUpdate[];
    return { previousJobId: j.id, jobStatus: j.status, targets: j.targets.map((t) => toEvidenceTarget(this.gateTarget(t, postures.get(t.endpointId) ?? null), updates)) };
  }

  /**
   * Applied on every read and, from 0.306 (pm.windows-ring-suspension-sweep),
   * on the patch policy sweep (sweepAutomatic below): too many failures
   * suspend an ACTIVE deployment (unless the operator resumed over that ring's
   * plan); the last ring passing completes it. The change is conditional on
   * the row still being ACTIVE, so a read and the sweep landing together
   * change it, and audit it, once.
   */
  private async applyAutomatic(d: PatchDeployment, gates: Gate[], jobs: Map<number, Job>): Promise<PatchDeployment> {
    if (d.status !== 'ACTIVE' || !gates.length) return d;
    const tripped = gates.findIndex((g, i) => g.reason === 'too_many_failures' && jobs.get(i)?.id !== d.resumedOverJobId);
    let data: Prisma.PatchDeploymentUpdateManyMutationInput | null = null;
    let meta: Record<string, unknown> = {};
    if (tripped >= 0) {
      data = { status: 'PAUSED', pausedReason: gates[tripped].detail };
      meta = { status: 'PAUSED', automatic: true, ring: tripped, reason: gates[tripped].detail };
    } else if (stagingOfDeployment(d) === 'none' ? gates.every((g) => g.ok || g.reason === 'soaking') : (gates[gates.length - 1].ok || gates[gates.length - 1].reason === 'soaking')) {
      // 0.62: all at once, every ring has to have run; nothing waits on another.
      // Soak time only holds back the next ring; after the last, nothing waits on it.
      data = { status: 'COMPLETED' };
      meta = { status: 'COMPLETED' };
    }
    if (!data) return d;
    const write = data;
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.patchDeployment.updateMany({ where: { id: d.id, status: 'ACTIVE' }, data: write });
      if (!u.count) return;
      await tx.activityLog.create({ data: this.audit.entry({ tenantId: d.tenantId ?? undefined, customerId: d.customerId, action: 'PATCH_DEPLOYMENT_UPDATED', resource: 'patch_deployment', resourceId: d.id, meta }) });
    });
    return (await this.prisma.patchDeployment.findUnique({ where: { id: d.id } })) ?? d;
  }

  /**
   * 0.306 (pm.windows-ring-suspension-sweep): every ACTIVE Windows
   * deployment's gates, on the patch policy sweep (PatchPolicyService.sweep,
   * every PATCH_POLICY_SWEEP_SECONDS), so one past its failure threshold is
   * suspended, and shown paused on the work queue, without anyone opening it.
   * The same gate and the same application as detail(). Bounded; one
   * deployment's failure never stops the others. Never throws. From 0.312 a
   * waiting ring plan's signer status is read paced and bounded
   * (planSweepSignerReads), never on every pass.
   */
  async sweepAutomatic(now = new Date()): Promise<{ suspended: number; completed: number }> {
    const out = { suspended: 0, completed: 0 };
    const ds = await this.prisma.patchDeployment.findMany({ where: { platform: 'windows', status: 'ACTIVE' }, orderBy: { createdAt: 'asc' }, take: 200 }).catch(() => [] as PatchDeployment[]);
    // 0.312 (pm.windows-ring-sweep-plan-refresh): the signer is asked about waiting ring plans paced and bounded.
    const waiting = ds.length
      ? await this.prisma.actionJob.findMany({ where: { deploymentId: { in: ds.map((d) => d.id) }, status: 'AWAITING_APPROVAL' }, select: { id: true } }).then((r) => r.map((x) => x.id)).catch(() => [] as string[])
      : [];
    const refreshIds = this.planSweepSignerReads(waiting, now.getTime());
    for (const d0 of ds) {
      try {
        const rings = d0.rings as unknown as Ring[];
        const jobs = await this.sweepRingJobs(d0, refreshIds);
        if (!jobs.size) continue; // no ring has been requested: nothing to judge
        const postures = await this.postures(rings.flatMap((r) => r.endpointIds));
        const gates = rings.map((_, i) => this.gate(d0, i, jobs.get(i), postures, now));
        const d = await this.applyAutomatic(d0, gates, jobs);
        if (d0.status === 'ACTIVE' && d.status === 'PAUSED') out.suspended++; else if (d0.status === 'ACTIVE' && d.status === 'COMPLETED') out.completed++;
      } catch (e) { this.logger.warn(`deployment ${d0.id}: ${(e as Error).message}`); }
    }
    return out;
  }

  async detail(actor: ActorContext, id: string, now = new Date()) {
    let d = await this.scoped(actor, id);
    const rings = d.rings as unknown as Ring[];
    const jobs = await this.ringJobs(d);
    const all = rings.flatMap((r) => r.endpointIds);
    const postures = await this.postures(all);
    const names = new Map((await this.prisma.endpoint.findMany({ where: { id: { in: all } }, select: { id: true, name: true, hostname: true } })).map((e) => [e.id, e.hostname ?? e.name]));

    const gates = rings.map((_, i) => this.gate(d, i, jobs.get(i), postures, now));
    d = await this.applyAutomatic(d, gates, jobs);
    const next = this.nextRing(d, jobs, gates);
    // 0.169 (§159): each computer's state in words, and any KB held on it that this deployment names.
    const states = await this.deviceStates(d, now);
    const updatesNamed = d.updates as unknown as DeploymentUpdate[];
    const heldOn = new Map<string, { kb: string; expiresAt: Date }[]>();
    for (const c of await this.kbHolds.planConflicts(all, updatesNamed, updatesNamed, now)) heldOn.set(c.endpointId, [...(heldOn.get(c.endpointId) ?? []), { kb: c.kb, expiresAt: c.expiresAt }]);
    return {
      deviceStates: tallyDeviceStates([...states.values()].map((x) => x.state)),
      id: d.id, name: d.name, businessId: d.customerId, origin: d.origin, policyId: d.policyId, windowKey: d.windowKey, status: d.status, pausedReason: d.pausedReason, staging: stagingOfDeployment(d),
      soakHours: d.soakHours, failureThreshold: d.failureThreshold, windowHours: d.windowHours, reboot: rebootOf(d), createdById: d.createdById, createdAt: d.createdAt,
      updates: d.updates,
      // 0.52: a ring can be scheduled in the viewer's own zone (profile), or the browser's.
      timeZones: { viewer: await this.prisma.user.findUnique({ where: { id: actor.userId }, select: { timeZone: true } }).then((u) => (u?.timeZone && validTimezone(u.timeZone) ? u.timeZone : null)) },
      maxScheduleDays: MAX_SCHEDULE_DAYS,
      next,
      rings: rings.map((r, i) => {
        const j = jobs.get(i);
        return {
          ring: i, canary: i === 0 && stagingOfDeployment(d) === 'canary', gate: gates[i],
          job: j ? { id: j.id, status: j.status, statusReason: j.statusReason, approvalUrl: j.approvalUrl, outcome: j.outcome, window: { notBefore: j.notBefore, notAfter: j.notAfter }, digest: j.digest, direct: planDirect(j.plan), createdAt: j.createdAt } : null,
          computers: r.endpointIds.map((e) => {
            const t = j?.targets.find((x) => x.endpointId === e);
            const p = postures.get(e) ?? null;
            return {
              endpointId: e, hostname: names.get(e) ?? null, inPlan: !!t, status: t?.status ?? null, statusReason: t?.statusReason ?? null, outcome: t?.outcome ?? null,
              reconciled: t?.reconciledAt ? t.reconcileNote : null,
              rebootPending: p?.reboot.pending ?? null, scannedAt: p?.scannedAt ?? null,
              // 0.34: what the agent did about a restart, under the in-window rule.
              restart: (t?.result as { restart?: { state: string; reason?: string; scheduledFor?: string } } | null)?.restart ?? null,
              updates: this.computerStates(d, j, e, p),
              deviceState: states.get(e) ?? null,
              kbHeld: heldOn.get(e) ?? [],
            };
          }),
        };
      }),
    };
  }

  private nextRing(d: PatchDeployment, jobs: Map<number, Job>, gates: Gate[]): { ring: number | null; canRequest: boolean; why: string; requestable: number[] } {
    const n = (d.rings as unknown as Ring[]).length;
    if (d.status !== 'ACTIVE') return { ring: null, canRequest: false, why: `The deployment is ${d.status.toLowerCase()}${d.pausedReason ? `: ${d.pausedReason}` : ''}.`, requestable: [] };
    if (stagingOfDeployment(d) === 'none') {
      // 0.62, all at once: every ring not yet running may be requested now,
      // together. A ring over its failure threshold is retried as a new plan.
      const requestable: number[] = [];
      for (let i = 0; i < n; i++) {
        const j = jobs.get(i);
        if (!j || ['REJECTED', 'CANCELED', 'EXPIRED'].includes(j.status) || gates[i].reason === 'too_many_failures') requestable.push(i);
      }
      if (!requestable.length) return { ring: null, canRequest: false, why: gates.every((g) => g.ok || g.reason === 'soaking') ? 'Every ring has run.' : 'Every ring is requested; waiting for the computers.', requestable };
      const started = requestable.length < n;
      return { ring: requestable[0], canRequest: true, why: started ? `Install on the rest (ring${requestable.length === 1 ? '' : 's'} ${requestable.join(', ')}).` : 'Install on every computer at once.', requestable };
    }
    const one = (x: { ring: number | null; canRequest: boolean; why: string }) => ({ ...x, requestable: x.canRequest && x.ring !== null ? [x.ring] : [] });
    return one(this.canaryNextRing(d, jobs, gates, n));
  }

  private canaryNextRing(d: PatchDeployment, jobs: Map<number, Job>, gates: Gate[], n: number): { ring: number | null; canRequest: boolean; why: string } {
    for (let i = 0; i < n; i++) {
      const j = jobs.get(i);
      if (!j || ['REJECTED', 'CANCELED', 'EXPIRED'].includes(j.status)) {
        if (i === 0) return { ring: 0, canRequest: true, why: j ? 'The canary\'s plan did not run; request it again.' : 'Start with the canary.' };
        const g = gates[i - 1];
        return { ring: i, canRequest: g.ok, why: g.ok ? `Ring ${i - 1} passed.` : g.detail };
      }
      const g = gates[i];
      if (g.ok) continue;
      // A ring over its failure threshold is retried as a new plan, with a new
      // approval — never promoted past.
      if (g.reason === 'too_many_failures') return { ring: i, canRequest: true, why: `${g.detail} Request ring ${i} again to retry, leaving out computers if you need to.` };
      if (g.reason === 'soaking' && i === n - 1) break;
      return { ring: i + 1 < n ? i + 1 : null, canRequest: false, why: g.detail };
    }
    return { ring: null, canRequest: false, why: 'Every ring has run.' };
  }

  // ── Acting ────────────────────────────────────────────────────────────────

  /**
   * Request one ring as a signed plan. With `under` (only the patch-policy
   * sweep passes it) the plan goes to the signer under that policy, with its
   * exact window, filter and the previous ring's evidence; the signer signs
   * it at once or refuses it. Otherwise it awaits two approvals.
   */
  async requestRing(actor: ActorContext, id: string, ring: number, raw: unknown, under?: UnderPolicy, freshMethod?: string | null) {
    const parsed = RequestRingDto.safeParse(raw);
    if (!parsed.success) this.bad('INVALID_REQUEST', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
    const dto = parsed.data;
    if (dto.schedule && (under || dto.startsInMinutes)) this.bad('INVALID_REQUEST', under ? 'A policy ring runs in the policy\'s own window.' : 'Give a schedule or startsInMinutes, not both.');
    const d = await this.scoped(actor, id);
    if (under && d.policyId !== under.policyId) this.bad('INVALID_REQUEST', 'This deployment was not proposed by that policy.');
    // A policy's rings are signed by the signer under that policy, in order,
    // or not at all. A person cannot request one beside it.
    if (!under && d.origin === 'POLICY') throw new ConflictException({ code: 'POLICY_DEPLOYMENT', message: 'This deployment belongs to a patch policy; its rings are requested by the policy. Pause or cancel it here, or revoke the policy.' });
    const detail = await this.detail(actor, id);
    if (!detail.next.requestable.includes(ring)) {
      throw new ConflictException({ code: 'RING_GATE', message: detail.next.ring === ring ? detail.next.why : `Ring ${ring} cannot be requested now. ${detail.next.why}` });
    }
    const members = (d.rings as unknown as Ring[])[ring].endpointIds;
    const excluded = new Map(dto.exclude.map((x) => [x.endpointId, x.why]));
    for (const e of excluded.keys()) if (!members.includes(e)) this.bad('INVALID_REQUEST', 'Only computers of this ring can be left out.');
    const canary = stagingOfDeployment(d) === 'canary';
    if (canary && ring === 0 && excluded.size) this.bad('INVALID_REQUEST', 'The canary cannot be left out; create a new deployment with another canary.');
    const endpointIds = members.filter((e) => !excluded.has(e));
    if (!endpointIds.length) this.bad('INVALID_REQUEST', 'Every computer of this ring is left out.');
    const updates = d.updates as unknown as DeploymentUpdate[];
    const job = await this.actions.createPlan(actor, {
      action: UPDATE_INSTALL, endpointIds,
      params: { updates: updates.map((u) => ({ updateId: u.updateId, revision: u.revision })), reboot: rebootOf(d), ...(under ? { allow: under.allow } : {}), ...(under?.ignoreRemoteSession && rebootOf(d) === 'if_required_in_window' ? { ignoreRemoteSession: true as const } : {}) },
      reason: `${d.name} — ${canary && ring === 0 ? 'canary' : `ring ${ring}`}: ${dto.reason}`.slice(0, 500),
      startsInMinutes: dto.startsInMinutes, windowHours: d.windowHours,
      display: {
        updates, deployment: { id: d.id, name: d.name.slice(0, 120), ring, rings: (d.rings as unknown as Ring[]).length },
        ...(under ? { policy: { id: under.policyId, name: under.name.slice(0, 120), digest: under.digest } } : {}),
      },
      deployment: { id: d.id, ring },
      // 0.52: a scheduled ring. The plan's signed window opens at the scheduled time.
      ...(!under && dto.schedule ? { window: scheduledWindow(dto.schedule, d.windowHours) } : {}),
      ...(under ? { window: under.window, underPolicy: { policyId: under.policyId, digest: under.digest, evidence: ring === 0 || !canary ? null : await this.ringEvidence(d, ring - 1) } } : {}),
      freshMethod,
    });
    await this.audit.log({ tenantId: d.tenantId ?? undefined, customerId: d.customerId, actorId: actor.userId, actorIp: actor.ip, action: 'PATCH_RING_REQUESTED', resource: 'patch_deployment', resourceId: d.id, meta: { ring, jobId: job.id, computers: endpointIds.length, excluded: Object.fromEntries(excluded), underPolicy: under?.policyId ?? null, scheduledFor: dto.schedule ? job.notBefore.toISOString() : null } });
    return { job: await this.actions.view(job), deployment: await this.detail(actor, id) };
  }

  private mayManage(actor: ActorContext, d: PatchDeployment) {
    return actor.isPlatformAdmin || d.createdById === actor.userId || (!actor.technician && actor.businessId === d.customerId && this.acl.isBusinessOwner(actor));
  }

  async setStatus(actor: ActorContext, id: string, to: 'pause' | 'resume' | 'cancel', raw: unknown) {
    const dto = ReasonDto.safeParse(raw ?? {});
    if (!dto.success) this.bad('INVALID_REQUEST', 'A reason of at least 3 characters is required.');
    const d = await this.scoped(actor, id);
    if (!this.mayManage(actor, d)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only whoever created the deployment, a Business Owner of this customer or a Platform Admin can change it.' });
    const from = { pause: ['ACTIVE'], resume: ['PAUSED'], cancel: ['ACTIVE', 'PAUSED'] }[to];
    if (!from.includes(d.status)) throw new ConflictException({ code: 'NOT_ALLOWED_NOW', message: `The deployment is ${d.status.toLowerCase()}.` });
    let resumedOverJobId = d.resumedOverJobId;
    if (to === 'resume') {
      // Resuming acknowledges the ring plan that tripped the threshold. It
      // does not promote past it: that ring can only be retried.
      const latest = await this.prisma.actionJob.findFirst({ where: { deploymentId: id }, orderBy: { createdAt: 'desc' }, select: { id: true } });
      resumedOverJobId = latest?.id ?? null;
    }
    if (to === 'cancel') {
      // Stop what has not reached a computer yet. Anything delivered runs to
      // its own result; the agent's journal decides, not this.
      for (const j of await this.prisma.actionJob.findMany({ where: { deploymentId: id, status: { in: ['AWAITING_APPROVAL', 'APPROVED'] } }, select: { id: true } })) {
        await this.actions.cancel(actor, j.id).catch(() => undefined);
      }
    }
    const status = { pause: 'PAUSED', resume: 'ACTIVE', cancel: 'CANCELED' }[to] as PatchDeployment['status'];
    await this.prisma.patchDeployment.update({ where: { id }, data: { status, resumedOverJobId, pausedReason: to === 'pause' ? dto.data!.reason : to === 'resume' ? null : d.pausedReason } });
    await this.audit.log({ tenantId: d.tenantId ?? undefined, customerId: d.customerId, actorId: actor.userId, actorIp: actor.ip, action: 'PATCH_DEPLOYMENT_UPDATED', resource: 'patch_deployment', resourceId: id, meta: { status, reason: dto.data!.reason } });
    return this.detail(actor, id);
  }
}

/** At most this many computers in each list of a KB or CVE search. */
export const REFERENCE_LIMIT = 500;

/** The pending updates on one computer that carry the reference searched for (title, KB, severity and CVEs). */
function matchingUpdates(raw: unknown, q: ReferenceQuery): { title: string; kb: string | null; severity: string | null; cves: string[] }[] {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const u of raw as { title?: unknown; kb?: unknown; severity?: unknown; cves?: unknown }[]) {
    const cves = Array.isArray(u?.cves) ? u.cves.filter((c): c is string => typeof c === 'string') : [];
    const hit = q.kind === 'kb' ? u?.kb === q.value : cves.includes(q.value);
    if (hit) out.push({ title: typeof u.title === 'string' ? u.title : '', kb: typeof u.kb === 'string' ? u.kb : null, severity: typeof u.severity === 'string' ? u.severity : null, cves });
    if (out.length >= 10) break;
  }
  return out;
}
