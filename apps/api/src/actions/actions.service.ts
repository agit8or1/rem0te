import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, ServiceUnavailableException } from '@nestjs/common';
import { assertAssigned } from '../common/unassigned';
import { Prisma, type ActionJob, type ActionJobStatus, type ActionTarget, type ActionTargetStatus } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, technicianGrantAllows, type ActorContext } from '../rbac/access-control.service';
import type { Capability } from '../rbac/capabilities';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { AccessPolicyService } from '../security-controls/access-policy.service';
import { AbuseGuardService } from '../security-controls/abuse-guard.service';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import {
  DIRECT, approvalsRequiredFor, expectedOf, planDirect, CATALOG, Envelope, LOG_SOURCES, MAX_WINDOW_HOURS, PLAN_SCHEMA, Plan, catalogEntry, planDigest, REBOOT_SCHEDULE, SOFTWARE_INSTALL, UPDATE_INSTALL, type CatalogAction,
} from './catalog';
import { sanitizeLogs } from './logs';
import { DeviceSigned, RESULT_STATUS } from './device-result';
import { isScriptRunAction, scriptPlanProblem, type ScriptBlock } from './script-run';
import { ScriptAgentResult, sanitizeScriptOutput, scriptSummary } from './script-output';
import { SignerClient } from './signer.client';
import { RevocationRelay } from './revocations.controller';
import { ContainmentService } from '../containment/containment.service';
import { assertFresh } from '../security-controls/review';
import { Schedule, scheduledStart } from '../common/schedule';
import { compareVersions } from '../common/agent-contract';
import { RESTART_FLAGS_MIN_AGENT, restartFlagsUsed, SERVICE_RESTART, UNLOCK_MIN_AGENT_VERSION, restartUnlocks, AGENT_REMOVE, AGENT_REMOVE_SILENCE_MINUTES } from './catalog';
import { targetTally } from './target-tally';
import { RETRY_MAX, RETRY_WITHIN_HOURS, retryRefusal } from './retry';
import { BlackoutService } from '../blackouts/blackout.service';
import { heldPlan } from '../blackouts/blackout';
import { retireRemovedSecret } from '../enrollment/removal-retire';
import { KbHoldService } from '../kb-holds/kb-hold.service';
import { MANAGER_LABEL } from '../patching/posture';
import { currentMachine, refuseMachine } from '../common/machine-context';
import { bindingDigest } from '../enrollment/enrolment-identity';
import { LINUX_HEALTH_CHECK, LOCAL_ADMIN_ROTATE, LINUX_RUSTDESK_REINSTALL, LINUX_RUSTDESK_ROTATE, LINUX_WORKER_TARGETS, type LinuxWorkerArch } from './catalog';
import { APPLOCKER_APPLY, APPLOCKER_ENFORCE } from './catalog';
import { composePolicy } from './applocker-policy';
import { LinuxHealthResult, linuxWorkerReadiness } from './linux-worker';
import { LinuxPackagesResult, isLinuxPackageAction, isLinuxSoftwareAction } from '../linux-updates/linux-packages';
import { LocalAdminAgentResult } from '../local-admin/local-admin';
import { EscrowEnvelope } from '../local-admin/escrow';
import { PveResultShape } from '../proxmox/pve-model';

/**
 * Approved actions, portal side (v0.26; one plan, many computers since
 * v0.27). The portal proposes, re-checks and delivers; it cannot approve or
 * sign. What it delivers is an envelope the approval signer made, which each
 * agent verifies against a key it learned through the offline-rooted update
 * chain.
 *
 * A job is one signed plan. Each computer the plan names is an ActionTarget
 * with its own delivery, result and reconciliation; the job's status is
 * rolled up from them.
 *
 *   AWAITING_APPROVAL ─signer quorum─▶ APPROVED ─first delivery─▶ DISPATCHED ─every target answered─▶ SUCCEEDED | FAILED | REFUSED_BY_ENDPOINT | NOT_EXECUTED
 *        │                               │                           │
 *        └▶ REJECTED / CANCELED / EXPIRED └▶ EXPIRED (nobody reached)  └─ a target past its deadline ▶ UNKNOWN
 *
 * Per target: PENDING ─rechecked─▶ DISPATCHED ─agent─▶ SUCCEEDED | FAILED | REFUSED_BY_ENDPOINT | NOT_EXECUTED
 *                │                     └─ no result by the action's deadline ▶ UNKNOWN (still offered; the journal answers)
 *                └▶ CANCELED (recheck failed, window closed, plan canceled)
 *
 * An UNKNOWN target keeps being offered: the agent answers from its journal
 * and never runs a job twice. A new job for the same action on that computer
 * is refused until a person reconciles it.
 */

const LIVE_JOB: ActionJobStatus[] = ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED', 'UNKNOWN'];
const OPEN_TARGET: ActionTargetStatus[] = ['PENDING', 'DISPATCHED', 'UNKNOWN'];
const MAX_DELIVER = 3;

export const RequestDto = z.object({
  actionId: z.string().max(80),
  version: z.number().int().positive(),
  params: z.record(z.string(), z.unknown()),
  reason: z.string().trim().min(3).max(500),
  startsInMinutes: z.number().int().min(0).max(24 * 60).default(0),
  windowHours: z.number().int().min(1).max(MAX_WINDOW_HOURS).default(4),
  /**
   * 0.54, windows.reboot.schedule only: restart at this wall-clock time in a
   * named zone (up to 14 days ahead). The plan's signed window opens the
   * warning's length before it, so the warning ends at about that time; the
   * heartbeat hands nothing out before then and the agent refuses it early.
   */
  restartAt: Schedule.optional(),
  /**
   * 0.116 (§110): ask the approvers to allow up to RETRY_MAX retries after a
   * passing failure. Never by default, and only for an action that is safe
   * to repeat (actions/retry.ts).
   */
  retry: z.boolean().optional(),
}).strict();
export type RequestDto = z.infer<typeof RequestDto>;

export const ReconcileDto = z.object({
  found: z.enum(['running', 'stopped', 'installed', 'not_installed', 'restart_scheduled', 'no_restart_scheduled', 'other']),
  note: z.string().trim().min(3).max(500),
  endpointId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/).optional(),
}).strict();

const PatchOutcome = z.object({
  updateId: z.string().regex(/^[0-9a-f-]{36}$/), revision: z.number().int(), kb: z.string().max(16).optional(),
  state: z.enum(['installed', 'restart_required', 'already_installed', 'superseded', 'not_offered', 'excluded', 'failed', 'not_attempted', 'unknown']),
  reason: z.string().max(200).optional(), hresult: z.string().max(12).optional(),
}).strict();

export const AgentResult = z.object({
  jobId: z.string().regex(/^[a-f0-9]{32}$/),
  outcome: z.enum(['succeeded', 'already_running', 'failed', 'refused', 'not_executed', 'uncertain', 'restart_required', 'partial', 'no_change', 'timed_out']),
  reason: z.string().max(200).optional(),
  detail: z.string().max(500).optional(),
  observed: z.record(z.string(), z.string().max(80)).optional(),
  executedAt: z.string().max(40).optional(),
  agentSha256: z.string().max(64).optional(),
  updates: z.array(PatchOutcome).max(20).optional(),
  reboot: z.object({ pending: z.boolean(), sources: z.array(z.string().max(32)).max(8) }).strict().optional(),
  // windows.update.install with reboot if_required_in_window (0.34): what the
  // agent did about a restart. Kept only for a plan that allowed one.
  restart: z.object({
    state: z.enum(['scheduled', 'restart_deferred', 'not_required']),
    reason: z.enum(['remote_session_open', 'session_state_unknown', 'window_closed', 'restart_already_scheduled', 'schedule_failed', 'install_uncertain', 'no_maintenance', 'no_restart_pending', 'nothing_installed']).optional(),
    scheduledFor: z.string().datetime().optional(),
    delayMinutes: z.number().int().min(1).max(1440).optional(),
  }).strict().optional(),
  // linux.health.check (0.256, §258): what the Linux worker read; kept only
  // for that action's jobs (recordResults). Bounded in linux-worker.ts.
  linuxHealth: LinuxHealthResult.optional(),
  // linux.packages.* (0.259, §261): what the worker did (scan, preview,
  // verification, refresh, download or install); kept only for those jobs.
  // Bounded in linux-updates/linux-packages.ts.
  linuxPackages: LinuxPackagesResult.optional(),
  // windows.localadmin.rotate (0.268, §271): the LAPS reading, the account,
  // and the password encrypted to the escrow key. recordResults hands the
  // ciphertext to local-admin/ to seal and store, and keeps only its hash in
  // the result: the ciphertext is never stored in a result or an audit row.
  localAdmin: LocalAdminAgentResult.optional(),
  // linux.pve.* (0.275, §278–§280): the Proxmox discovery, node step or
  // container operation; kept only for those jobs. Bounded in proxmox/pve-model.ts.
  pve: PveResultShape.optional(),
  // linux.rustdesk.rotate (0.309, §313): whether rustdesk took the password,
  // and the password encrypted to the escrow key. recordResults hands the
  // ciphertext to local-admin/ and keeps only its hash in the result.
  // 0.315.1 (§325): and linux.rustdesk.reinstall, which also reports the version the package database shows.
  rustdesk: z.object({ set: z.boolean(), escrow: EscrowEnvelope.optional(), installed: z.string().regex(/^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$/).optional() }).strict().optional(),
  // windows.logs.collect (0.32). Bounded here, then redacted again and capped
  // by sanitizeLogs before anything is stored.
  logs: z.array(z.object({
    source: z.enum(LOG_SOURCES), text: z.string().max(16_384), truncated: z.boolean(), note: z.string().max(300).optional(),
  }).strict()).max(LOG_SOURCES.length).optional(),
  // v0.34: the computer's signature over the result's gate facts. Stored as
  // received and relayed to the approval signer; the portal never builds one.
  signed: DeviceSigned.optional().catch(undefined),
  // windows.script.run (0.34). Base64, bounded here; decoded, redacted again
  // and capped by sanitizeScriptOutput, and stored apart from the result.
  script: ScriptAgentResult.optional(),
}).strict();
export type AgentResult = z.infer<typeof AgentResult>;

/**
 * 0.250 (§251), windows.agent.remove only: the computer's report that it is
 * starting to remove itself, with what it will remove (agentremove.go). It
 * travels as a result, but ends nothing: the outcome comes in the agent's
 * last report (recordRemovalReport) or is recorded as unknown
 * (sweepSilentRemovals). The agent removes nothing until this is
 * acknowledged, and it is acknowledged only once it is recorded.
 */
export const AgentRemovalStart = z.object({
  jobId: z.string().regex(/^[a-f0-9]{32}$/),
  outcome: z.literal('removal_started'),
  detail: z.string().max(500).optional(),
  observed: z.record(z.string().regex(/^[A-Za-z]{1,32}$/), z.string().max(80)).refine((o) => Object.keys(o).length <= 12).optional(),
  executedAt: z.string().max(40).optional(),
  agentSha256: z.string().max(64).optional(),
}).strict();

/** 0.250 (§251): the agent's last report, as it names an approved removal. */
export interface RemovalReport { jobId: string; rustdesk: 'kept' | 'removed' | 'not_removed'; leftovers: number; failed: number }

/** What the console records when a started removal's last report never arrives. */
export const REMOVAL_SILENT_REASON = 'outcome unknown — the agent went silent after starting removal';

const STATUS_FOR: Record<AgentResult['outcome'], ActionTargetStatus> = RESULT_STATUS;

type Ep = NonNullable<Awaited<ReturnType<ActionsService['endpointFor']>>>;
type PlanTarget = Plan['targets'][number];
/** 0.172 (§162): one computer of a preview. Only a computer the reader can see is ever named. */
export interface PreviewTarget { endpointId: string; hostname: string; businessId: string; deviceClass: string; eligible: boolean; code: string | null; why: string | null }
export type JobWithTargets = ActionJob & { targets: ActionTarget[] };

/**
 * 0.54: the signed window of a restart scheduled for a time. It opens the
 * warning's length before the chosen time (never before now), so the warning
 * ends at about that time if the computer checks in when it opens, and lasts
 * at most the action's own window (2 hours).
 */
export function restartWindow(action: CatalogAction, dto: Pick<RequestDto, 'restartAt' | 'startsInMinutes' | 'windowHours' | 'params'>, now = new Date()): { notBefore: Date; notAfter: Date } {
  if (action.id !== REBOOT_SCHEDULE.id) throw new BadRequestException({ code: 'SCHEDULE_NOT_ALLOWED', message: 'Only a restart is scheduled for a time from here.' });
  if (dto.startsInMinutes) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Give restartAt or startsInMinutes, not both.' });
  const delay = (dto.params as { delayMinutes?: unknown }).delayMinutes;
  if (typeof delay !== 'number' || !Number.isInteger(delay)) throw new BadRequestException({ code: 'PARAMS_NOT_ALLOWED', message: 'Those parameters are not allowed for this action.' });
  const at = scheduledStart(dto.restartAt!, now, 'A restart');
  const notBefore = new Date(Math.max(now.getTime(), at.getTime() - delay * 60_000));
  const hours = Math.min(dto.windowHours, action.maxWindowHours ?? MAX_WINDOW_HOURS);
  return { notBefore, notAfter: new Date(notBefore.getTime() + hours * 3_600_000) };
}

export interface PlanRequest {
  action: CatalogAction;
  endpointIds: string[];
  params: Record<string, unknown>;
  reason: string;
  startsInMinutes: number;
  windowHours: number;
  origin?: { kind: 'technician' | 'ai_suggestion'; ticketRef: string | null; via: 'portal' | 'clientst0r' };
  /** 0.280 (§287): alertId, the open alert the request names (ticket link), for recovery verification; local only. */
  integration?: { peer: string; key: string; alertId?: string | null };
  display?: Plan['display'];
  deployment?: { id: string; ring: number };
  /** 0.34: a ring of a software deployment (windows.software.*). */
  softwareDeployment?: { id: string; ring: number };
  /** 0.303 (§111): a rolling Proxmox VE maintenance step's plan; a blackout holds it (local only, never in the plan). */
  pveRollout?: { id: string };
  /** 0.32: an exact window (a patch policy's maintenance window) instead of startsInMinutes/windowHours. */
  window?: { notBefore: Date; notAfter: Date };
  /**
   * 0.32: submit under a patch policy. The signer signs it at once if it is
   * inside that policy, and refuses it otherwise; nobody is asked to approve.
   * 0.58: `kind: 'automation'` names an automation policy instead
   * (actions/automation-policy.ts), decided by the signer the same way.
   * 0.266 (§269): `kind: 'remediation'` names an automatic remediation rule
   * (actions/remediation-rule.ts) and the alert the plan is for; the signer
   * decides it within the rule and its limits.
   * 0.317 (§328): `kind: 'third_party'` names a curated third-party update
   * policy (actions/third-party-policy-doc.ts); the signer signs the plan only
   * inside the document and its own verified curated version feed.
   */
  underPolicy?: { policyId: string; digest: string; evidence: unknown; kind?: 'automation' | 'remediation' | 'third_party'; alert?: unknown };
  /**
   * 0.304 (pm.linux-schedule-signer-window): a Linux maintenance plan asked for
   * under a signed schedule. The signer admits it only inside that window; it
   * still needs its approvers (signed at admission only in direct mode).
   */
  linuxSchedule?: { scheduleId: string; digest: string; phase: string; zone: string };
  /** 0.34, windows.script.run: the signer's allowlist entry for the version (script-run.ts ScriptBlock). */
  script?: ScriptBlock;
  /** 0.116 (§110): ask the approvers to allow retries (a person's request only). */
  retry?: boolean;
  /**
   * 0.116: this plan IS a retry of an approved root job, made by
   * ActionRetryService. The signer signs it with the root's approvals or
   * refuses it; it copies the root's requester, origin, reason, parameters
   * and display, which the signer checks are unchanged.
   */
  retryOf?: { rootId: string; attempt: number; rootPlan: Plan };
  /**
   * 0.40: how the requester last re-authenticated (StepUpService), from the
   * controller. In direct mode a plan runs as soon as it is requested, so a
   * person's request needs a fresh sign-in (§ 58).
   */
  freshMethod?: string | null;
}

/**
 * Direct mode (0.40): the request is the decision, so it must be a person's,
 * freshly signed in. ClientSt0r proposals have nobody signed in behind them.
 */
function assertDirectRequest(via: 'portal' | 'clientst0r', freshMethod: string | null | undefined) {
  if (via === 'clientst0r') throw new ForbiddenException({ code: 'DIRECT_MODE_PORTAL_ONLY', message: 'This customer is in direct mode on the approval signer: an action runs as soon as it is requested, so only a person signed in to the portal can request one. ClientSt0r proposals are refused in direct mode.' });
  assertFresh(freshMethod ?? null, { action: 'actions.direct', message: 'Direct mode: this runs as soon as you request it, with no approval step. Confirm it is you.' });
}

@Injectable()
export class ActionsService {
  private readonly log = new Logger('Actions');
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly actors: ActorResolverService,
    private readonly policy: AccessPolicyService,
    private readonly abuse: AbuseGuardService,
    private readonly updateTrust: UpdateTrustService,
    private readonly signer: SignerClient,
    private readonly containment: ContainmentService,
    private readonly relay: RevocationRelay,
    private readonly blackouts: BlackoutService,
    private readonly kbHolds: KbHoldService,
  ) {}

  /**
   * 0.259 (§261): called after a linux.packages.* result is recorded, by
   * LinuxPackagesService (which registers itself; the two modules do not
   * import each other). Never throws into the heartbeat.
   */
  private linuxPackagesHook: ((jobId: string, endpointId: string, r: AgentResult) => Promise<void>) | null = null;
  onLinuxPackagesResult(fn: (jobId: string, endpointId: string, r: AgentResult) => Promise<void>) { this.linuxPackagesHook = fn; }
  /**
   * 0.268 (§271): local-admin/ seals and stores windows.localadmin.rotate's
   * escrow before the result is recorded. It returns what the stored result
   * may keep (the ciphertext's hash and commitment), or throws when it could
   * not store it: then nothing is recorded or acknowledged, and the device
   * reports the result again at its next check-in.
   */
  private localAdminHook: ((jobId: string, endpointId: string, r: AgentResult) => Promise<{ kid: string; ciphertextSha256: string; commitment: string; stored: 'escrowed' | 'rejected' } | null>) | null = null;
  onLocalAdminResult(fn: NonNullable<ActionsService['localAdminHook']>) { this.localAdminHook = fn; }
  /**
   * 0.309 (§313): local-admin/ opens linux.rustdesk.rotate's escrow and
   * stores the password as the computer's credential before the result is
   * recorded, as for the local administrator escrow (throws: nothing is
   * recorded or acknowledged). It also makes the console's Linux rotation
   * request, which EndpointsService hands over here.
   */
  private rustdeskHook: ((jobId: string, endpointId: string, r: AgentResult) => Promise<{ kid: string; ciphertextSha256: string; commitment: string; stored: 'stored' | 'rejected' | 'not_set' } | null>) | null = null;
  onRustdeskResult(fn: NonNullable<ActionsService['rustdeskHook']>) { this.rustdeskHook = fn; }
  private linuxRustdeskRotator: ((actor: ActorContext, endpointId: string) => Promise<{ success: boolean; status: string; jobId: string }>) | null = null;
  onLinuxRustdeskRotation(fn: NonNullable<ActionsService['linuxRustdeskRotator']>) { this.linuxRustdeskRotator = fn; }
  /** 0.315.1 (§325): the console's Linux RustDesk reinstall, made by local-admin/ like the rotation. */
  private linuxRustdeskReinstaller: ((actor: ActorContext, endpointId: string) => Promise<{ success: boolean; status: string; jobId: string }>) | null = null;
  onLinuxRustdeskReinstall(fn: NonNullable<ActionsService['linuxRustdeskReinstaller']>) { this.linuxRustdeskReinstaller = fn; }
  linuxRustdeskReinstall(actor: ActorContext, endpointId: string) { return this.linuxRustdeskReinstaller ? this.linuxRustdeskReinstaller(actor, endpointId) : null; }
  /** The console's Linux RustDesk rotation, or null when local-admin/ is not loaded. */
  linuxRustdeskRotation(actor: ActorContext, endpointId: string) { return this.linuxRustdeskRotator ? this.linuxRustdeskRotator(actor, endpointId) : null; }

  /** 0.116: the signer supports retries (capabilities.retries), read at most once a minute; unknown is no. */
  private retryCaps: { at: number; ok: boolean } | null = null;
  async retriesSupported(): Promise<boolean> {
    if (!this.signer.configured()) return false;
    if (this.retryCaps && Date.now() - this.retryCaps.at < 60_000) return this.retryCaps.ok;
    const c = await this.signer.capabilities().catch(() => null);
    const ok = c?.status === 200 && c.body.retries === 1;
    this.retryCaps = { at: Date.now(), ok };
    return ok;
  }

  catalog() {
    return {
      configured: this.signer.configured(),
      actions: CATALOG.map((a) => ({
        id: a.id, version: a.version, title: a.title, description: a.description, warnings: a.warnings, verification: a.verification, doesNotProve: a.doesNotProve,
        direct: a.direct, maxTargets: a.maxTargets, acknowledge: a.acknowledge, choice: a.choice ?? null, requiresCapability: a.requiresCapability ?? null,
        maxWindowHours: a.maxWindowHours ?? MAX_WINDOW_HOURS,
        // 0.79 (§89): how it is undone and whether a second run is harmless.
        rollback: a.rollback, repeat: a.repeat,
        // 0.256 (§258): which agent runs it — the Windows agent, or the Linux management worker.
        platform: a.platform ?? 'windows',
        // What one standard workstation needs; anything else is always high.
        workstationRisk: a.risk([{ deviceClass: 'WORKSTATION' }]),
      })),
    };
  }

  /**
   * Does this person hold the action's extra capability (0.32:
   * windows.logs.collect needs computers:event_logs) for every one of these
   * computers? For a technician it must come from the same grant as the
   * computer, as for the Event Log tab.
   */
  private mayRead(actor: ActorContext | undefined, a: CatalogAction | null, endpointIds: string[]): boolean {
    if (!a?.requiresCapability) return true;
    if (!actor) return false;
    if (actor.isPlatformAdmin) return true;
    const cap = a.requiresCapability as Capability;
    if (actor.technician) return endpointIds.length > 0 && endpointIds.every((id) => technicianGrantAllows(actor.technician!, cap, id));
    return this.acl.can(actor, cap);
  }

  async endpointFor(endpointId: string) {
    const ep = await this.prisma.endpoint.findUnique({
      where: { id: endpointId },
      select: {
        id: true, name: true, hostname: true, tenantId: true, customerId: true, accessMode: true, deviceClass: true, status: true,
        updateChannel: true, agentActions: true, agentSha256: true, agentVersion: true,
        // 0.256 (§258): the platform and what the Linux worker last reported, for a Linux action's readiness.
        platform: true, linuxWorkerSha256: true, linuxWorkerArch: true, linuxWorkerActions: true, linuxWorkerSeenAt: true,
        customer: { select: { id: true, name: true, isActive: true, isArchived: true } },
        rustdeskNode: { select: { rustdeskId: true, agentSecretHash: true, enrolmentSecretSha256: true } },
      },
    });
    if (!ep?.rustdeskNode) return ep ? { ...ep, rustdeskNode: null } : ep;
    // 0.256 (§258): a headless computer's management ID, which a Linux plan's target names.
    const named = await this.prisma.rustdeskNode.findUnique({ where: { endpointId }, select: { managementId: true } });
    return { ...ep, rustdeskNode: { ...ep.rustdeskNode, managementId: named?.managementId ?? null } };
  }

  /** Why this computer cannot run the action yet, or null. Shown to the requester. */
  readiness(ep: Ep, key: string): string | null {
    // 0.256 (§258): a Linux action runs on the Linux worker; its own rules (linux-worker.ts).
    if (key.startsWith('linux.')) return linuxWorkerReadiness(ep, key, (a) => this.linuxWorkerTarget(a), new Date());
    if (!ep.rustdeskNode?.agentSecretHash || !ep.rustdeskNode.rustdeskId) return 'This computer has no enrolled device identity.';
    if (ep.updateChannel !== 'signed') return 'This computer runs a legacy agent. Migrate it to the signed agent first (docs/update-signing.md).';
    if (!ep.agentActions.includes(key)) return 'This computer\'s agent does not report support for this action. Update it first.';
    const served = this.updateTrust.agentTarget();
    if (!served) return 'No signed agent build is published, so no plan can name one.';
    if (ep.agentSha256 !== served.sha256) return 'This computer\'s agent is not the currently published signed build; it would refuse the plan. Let it update first.';
    return null;
  }

  private targetOf(ep: Ep): PlanTarget {
    return {
      endpointId: ep.id, businessId: ep.customerId!, businessName: ep.customer!.name.slice(0, 120), hostname: (ep.hostname ?? ep.name).slice(0, 64),
      deviceClass: ep.deviceClass, rustdeskId: ep.rustdeskNode?.rustdeskId ?? '', deviceSecretSha256: bindingDigest(ep.rustdeskNode) ?? '',
      // 0.256 (§258): a headless computer is named by its management ID; never a made-up RustDesk ID.
      ...(ep.rustdeskNode?.managementId && !ep.rustdeskNode.rustdeskId ? { managementId: ep.rustdeskNode.managementId } : {}),
    };
  }

  /** 0.256 (§258): the signed Linux worker build published for an architecture, as served. */
  linuxWorkerTarget(arch: LinuxWorkerArch) {
    return this.updateTrust.targetFile(LINUX_WORKER_TARGETS[arch]);
  }

  /**
   * The build a plan names as its artifact: the Windows agent, or (0.256) for
   * a Linux action the Linux worker build for the computers' architecture.
   * Readiness has already checked each computer's worker is that build.
   */
  private artifactFor(action: CatalogAction, eps: Ep[]): Plan['artifact'] {
    if (action.platform !== 'linux') return { target: 'windows/rem0te-agent.exe', sha256: this.updateTrust.agentTarget()!.sha256 };
    const arches = [...new Set(eps.map((e) => e.linuxWorkerArch))];
    if (arches.length !== 1 || (arches[0] !== 'amd64' && arches[0] !== 'arm64')) throw new BadRequestException({ code: 'BAD_TARGETS', message: 'A Linux plan names computers of one architecture only.' });
    const arch = arches[0] as LinuxWorkerArch;
    return { target: LINUX_WORKER_TARGETS[arch], sha256: this.linuxWorkerTarget(arch)!.sha256 };
  }

  /** The job, if any, that blocks a new request for this action on this computer. */
  async blocking(endpointId: string, actionId: string) {
    return this.prisma.actionTarget.findFirst({
      where: {
        endpointId, job: { actionId },
        OR: [{ status: { in: OPEN_TARGET }, result: { equals: Prisma.DbNull }, reconciledAt: null, job: { status: { in: LIVE_JOB } } }, { status: 'UNKNOWN', reconciledAt: null }],
      },
      select: { jobId: true, status: true },
    });
  }

  /**
   * The scope half of createPlan's per-computer check (0.172 moved it here so
   * the preview runs the very same lines): visible to this person, assigned
   * (§70), enrolled in an active customer, and reachable now. Every refusal
   * is the same 404, so nothing is learnt about a computer one cannot see.
   */
  async admitTarget(actor: ActorContext, id: string): Promise<Ep> {
    await this.acl.assertEndpointInScope(actor, id);
    const ep = await this.endpointFor(id);
    // 0.57 (§70): no plan — action, software, script, service, process or
    // patch ring — names a computer in the unassigned pool.
    if (ep) assertAssigned(ep);
    if (!ep || !ep.customerId || !ep.customer || ep.status === 'ARCHIVED' || !ep.customer.isActive || ep.customer.isArchived) throw new NotFoundException('Computer not found');
    if (!(await this.acl.canReachEndpoint(actor, ep))) throw new NotFoundException('Computer not found');
    return ep;
  }

  /**
   * The readiness half of createPlan's per-computer check (0.172 moved it
   * here, unchanged, so createPlan and the read-only preview (§162) run the
   * very same lines): the access level and containment (evaluateAction), the
   * agent's readiness, the 0.54 restart flags, and one at a time. It throws
   * what createPlan throws. `audit` is createPlan's: a refused access level
   * is recorded there; the preview records nothing and catches the refusal.
   */
  async assertTargetReady(actor: ActorContext, ep: Ep, action: CatalogAction, risk: 'low' | 'high', params: Record<string, unknown>, many: boolean, audit: boolean): Promise<void> {
    const decision = await this.policy.evaluateAction(actor, ep, risk);
    if (!decision.ok) {
      if (audit) await this.audit.log({ tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip, action: 'ACTION_DISPATCH_BLOCKED', resource: 'endpoint', resourceId: ep.id, meta: { stage: 'request', action: action.id, reason: decision.reason } });
      throw new ForbiddenException({ code: decision.reason.toUpperCase(), message: many ? `${ep.hostname ?? ep.name}: ${decision.message}` : decision.message });
    }
    const notReady = this.readiness(ep, `${action.id}@${action.version}`);
    if (notReady) throw new ConflictException({ code: 'ENDPOINT_NOT_READY', message: many ? `${ep.hostname ?? ep.name}: ${notReady}` : notReady, endpointId: ep.id });
    // 0.54: an agent older than 0.54 refuses a plan carrying a restart flag
    // (closed params), so the portal does not propose one to it.
    const flags = restartFlagsUsed(params);
    if (flags.length && (!ep.agentVersion || compareVersions(ep.agentVersion, RESTART_FLAGS_MIN_AGENT) < 0)) {
      throw new ConflictException({ code: 'ENDPOINT_NOT_READY', message: `${many ? `${ep.hostname ?? ep.name}: ` : ''}its agent (${ep.agentVersion ?? 'unknown version'}) is older than ${RESTART_FLAGS_MIN_AGENT} and would refuse ${flags.join(' and ')}. Let it update first.`, endpointId: ep.id });
    }
    // 0.192: Unlock remote desktop. An agent before 0.192 accepts ignoreRemoteSession
    // only on the scheduled restart and refuses it on the service restart, so the
    // portal does not propose it to one; the 0.54 check above is not enough.
    if (action.id === SERVICE_RESTART.id && restartUnlocks(params) && (!ep.agentVersion || compareVersions(ep.agentVersion, UNLOCK_MIN_AGENT_VERSION) < 0)) {
      throw new ConflictException({ code: 'UNLOCK_NEEDS_NEWER_AGENT', message: `${many ? `${ep.hostname ?? ep.name}: ` : ''}its agent (${ep.agentVersion ?? 'unknown version'}) is older than ${UNLOCK_MIN_AGENT_VERSION} and cannot unlock remote desktop. Let it update first.`, endpointId: ep.id });
    }
    // One at a time, and never a retry over an outcome nobody has looked at.
    const pending = await this.blocking(ep.id, action.id);
    if (pending?.status === 'UNKNOWN') throw new ConflictException({ code: 'ACTION_UNRECONCILED', message: 'An earlier run of this action on this device has an uncertain outcome. Check the device and record what you found (Reconcile) before requesting it again.', jobId: pending.jobId, endpointId: ep.id });
    if (pending) throw new ConflictException({ code: 'ACTION_PENDING', message: `An earlier request for this action on ${ep.hostname ?? ep.name} is still ${pending.status.toLowerCase().replace(/_/g, ' ')}. Resolve it first.`, jobId: pending.jobId, endpointId: ep.id });
  }

  /**
   * 0.172 (§162): what a request for `action` on these computers would be,
   * before anyone asks: the exact computers, each through createPlan's own
   * admitTarget and assertTargetReady as this person, now; the risk by the
   * catalog's own function over the computers that would be named; what the
   * catalog says it does, how it is undone and whether a second run is
   * harmless (§89); and who would approve it, as the signer answers (counts
   * only). It creates no plan, asks the signer to sign nothing and writes
   * nothing: no ActionJob, no audit row, no abuse-limit admission.
   */
  async previewPlan(actor: ActorContext, action: CatalogAction, endpointIds: string[], params: Record<string, unknown> | null, hidden = 0) {
    if (actor.machine || currentMachine()) refuseMachine('an approved-action preview');
    const rows: PreviewTarget[] = [];
    const eps: Ep[] = [];
    for (const id of [...new Set(endpointIds)]) {
      let ep: Ep;
      try { ep = await this.admitTarget(actor, id); } catch (e) {
        // A computer this person cannot see or reach is counted, never named.
        if (e instanceof NotFoundException || e instanceof ForbiddenException) { hidden++; continue; }
        throw e;
      }
      eps.push(ep);
      rows.push({ endpointId: ep.id, hostname: ep.hostname ?? ep.name, businessId: ep.customerId!, deviceClass: ep.deviceClass, eligible: true, code: null, why: null });
    }
    const businesses = [...new Set(eps.map((e) => e.customerId!))];
    const risk = eps.length ? action.risk(eps.map((e) => this.targetOf(e))) : action.risk([{ deviceClass: 'WORKSTATION' }]);
    const mayRead = this.mayRead(actor, action, eps.map((e) => e.id));
    for (const row of rows) {
      const ep = eps.find((e) => e.id === row.endpointId)!;
      const ref = await this.assertTargetReady(actor, ep, action, risk, params ?? {}, false, false).then(() => null, (e: unknown) => {
        if (e instanceof ForbiddenException || e instanceof ConflictException) {
          const b = e.getResponse() as { code?: string; message?: string };
          return { code: b.code ?? 'REFUSED', message: b.message ?? 'Refused.' };
        }
        throw e;
      });
      if (ref) Object.assign(row, { eligible: false, code: ref.code, why: ref.message });
      else if (!mayRead) Object.assign(row, { eligible: false, code: 'ACTION_NOT_GRANTED', why: `Requesting this action also needs ${action.requiresCapability}.` });
    }
    const eligible = rows.filter((r) => r.eligible);
    const approval = businesses.length === 1 ? await this.approverPreview(businesses[0], risk) : null;
    return {
      action: {
        id: action.id, version: action.version, title: action.title, description: action.description, warnings: action.warnings,
        verification: action.verification, doesNotProve: action.doesNotProve, maxTargets: action.maxTargets, requiresCapability: action.requiresCapability ?? null,
      },
      risk,
      // §89: what it does to a computer, how it is undone, and whether a second run is harmless.
      expected: expectedOf(action),
      targets: rows, hidden,
      counts: { named: rows.length, eligible: eligible.length, refused: rows.length - eligible.length, hidden },
      overLimit: eligible.length > action.maxTargets,
      oneCustomer: businesses.length <= 1,
      businessId: businesses.length === 1 ? businesses[0] : null,
      paramsAllowed: params === null ? null : action.params.safeParse(params).success,
      // §111: whether a blackout would hold this plan's kind (the caller reads the blackout itself).
      blackoutHolds: heldPlan({ actionId: action.id, deployment: false, softwareDeployment: false, underPolicy: false }),
      approval,
      writes: 'nothing' as const,
    };
  }

  /**
   * 0.172 (§162): who would approve a plan of this risk for this business, as
   * the signer answers, read only: its mode (direct is signed at the request,
   * by nobody), how many approvals the plan would need, customer sign-off,
   * and how many people on its roster could approve (counts only; a signer
   * before 0.172 cannot say, which is shown as unknown, never as none).
   */
  async approverPreview(businessId: string, risk: 'low' | 'high') {
    if (!this.signer.configured()) return { signer: 'not_configured' as const, mode: null, approvalsRequired: null, customerSignoff: null, approvers: null, customerApprovers: null };
    const p = await this.signer.policy(businessId).catch(() => null);
    if (p?.status !== 200) return { signer: 'unreachable' as const, mode: null, approvalsRequired: null, customerSignoff: null, approvers: null, customerApprovers: null };
    const direct = p.body.approval === DIRECT;
    const a = await this.signer.approvers(businessId).catch(() => null);
    const counted = a?.status === 200 && typeof a.body.approvers === 'number';
    return {
      signer: 'answered' as const,
      mode: direct ? DIRECT : 'signed' as const,
      approvalsRequired: approvalsRequiredFor(risk, direct),
      customerSignoff: direct ? false : !!p.body.customerSignoff,
      approvers: counted ? a!.body.approvers! : null,
      customerApprovers: counted ? (a!.body.customerApprovers ?? 0) : null,
    };
  }

  /**
   * 0.40: for a workflow that writes something before its plan (a one-computer
   * deployment), the same direct-mode check createPlan makes, made first so a
   * refused request leaves nothing behind. createPlan still makes it.
   */
  async assertDirectFresh(businessId: string, freshMethod: string | null | undefined) {
    if (!this.signer.configured()) return;
    const p = await this.signer.policy(businessId).catch(() => null);
    if (p?.status === 200 && p.body.approval === DIRECT) assertDirectRequest('portal', freshMethod);
  }

  /**
   * 0.40: the approval mode a computer's business is in on the signer, as the
   * signer answers it — 'direct', 'signed', or null when there is no signer
   * or it does not answer. Only for a computer the reader can see.
   */
  async approvalModeFor(actor: ActorContext, endpointId: string): Promise<'direct' | 'signed' | null> {
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { customerId: true } });
    if (!ep?.customerId || !this.signer.configured()) return null;
    const p = await this.signer.policy(ep.customerId).catch(() => null);
    return p?.status === 200 ? (p.body.approval === DIRECT ? DIRECT : 'signed') : null;
  }

  /** 0.40.1: the same read, for a business the caller can see (patching and software deployment pages). */
  async approvalModeForBusiness(actor: ActorContext, businessId: string): Promise<'direct' | 'signed' | null> {
    await this.acl.assertBusinessInScope(actor, businessId);
    if (!this.signer.configured()) return null;
    const p = await this.signer.policy(businessId).catch(() => null);
    return p?.status === 200 ? (p.body.approval === DIRECT ? DIRECT : 'signed') : null;
  }

  /** One computer, from its Actions tab (or ClientSt0r): the 0.26 path. */
  async request(actor: ActorContext, endpointId: string, raw: unknown, origin: PlanRequest['origin'] = { kind: 'technician', ticketRef: null, via: 'portal' }, integration?: PlanRequest['integration'], freshMethod?: string | null) {
    const parsed = RequestDto.safeParse(raw);
    if (!parsed.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ') });
    const dto = parsed.data;
    const action = catalogEntry(dto.actionId, dto.version);
    // Anything outside the catalog is refused by name, whoever suggested it.
    if (!action) {
      await this.acl.assertEndpointInScope(actor, endpointId);
      throw new BadRequestException({ code: 'ACTION_NOT_IN_CATALOG', message: 'Only catalog actions can be requested. Arbitrary commands, scripts and anything not in the catalog are refused.' });
    }
    if (!action.direct) {
      await this.acl.assertEndpointInScope(actor, endpointId);
      throw new BadRequestException({ code: 'ACTION_NOT_DIRECT', message: action.indirectVia ?? 'This action is requested through its own workflow, not from the Actions tab.' });
    }
    const window = dto.restartAt ? restartWindow(action, dto) : undefined;
    const job = await this.createPlan(actor, {
      action, endpointIds: [endpointId], params: dto.params, reason: dto.reason, startsInMinutes: dto.startsInMinutes, windowHours: dto.windowHours, origin, integration,
      ...(window ? { window } : {}), ...(dto.retry ? { retry: true } : {}), freshMethod,
    });
    return this.view(job, actor);
  }

  /**
   * 0.169 (§159): an update install never names a computer whose last scan
   * says another tool manages its updates (its agent would refuse it,
   * managed_elsewhere), and never a held KB for a held computer. Both are the
   * portal's holds, decided before the signer is asked; neither relaxes anything.
   */
  private async refuseHeldUpdates(eps: Ep[], r: PlanRequest) {
    const named = ((r.params as { updates?: { updateId: string; revision: number }[] }).updates ?? []);
    const managed = await this.managedElsewhere(eps.map((e) => e.id));
    if (managed.length) {
      const ep = eps.find((e) => e.id === managed[0].endpointId)!;
      throw new ConflictException({ code: 'MANAGED_ELSEWHERE', message: `${ep.hostname ?? ep.name}'s updates are managed by ${managed[0].managers.join(', ')}; no update plan names it. Leave it out, or patch it there.`, endpointId: ep.id });
    }
    const recorded = ((r.display as { updates?: { updateId: string; revision: number; kb?: string | null }[] } | undefined)?.updates ?? []);
    const held = await this.kbHolds.planConflicts(eps.map((e) => e.id), named, recorded);
    if (held.length) {
      const ep = eps.find((e) => e.id === held[0].endpointId)!;
      throw new ConflictException({
        code: 'KB_HELD', message: `${held[0].kb} is held on ${ep.hostname ?? ep.name} until ${held[0].expiresAt.toISOString()}. Leave the device out, or end the hold.`,
        holds: held.map((h) => ({ endpointId: h.endpointId, kb: h.kb, holdId: h.holdId, expiresAt: h.expiresAt })),
      });
    }
  }

  /** 0.169 (§159): the computers whose last signed scan names another update manager (posture.ts MANAGERS). Only reads. */
  private async managedElsewhere(endpointIds: string[]): Promise<{ endpointId: string; managers: string[] }[]> {
    const rows = await this.prisma.endpointInventory.findMany({ where: { endpointId: { in: endpointIds } }, select: { endpointId: true, patchPosture: true } });
    const out: { endpointId: string; managers: string[] }[] = [];
    for (const r of rows) {
      const m = (r.patchPosture as { managers?: unknown } | null)?.managers;
      if (Array.isArray(m) && m.length) out.push({ endpointId: r.endpointId, managers: m.filter((x): x is string => typeof x === 'string').map((x) => MANAGER_LABEL[x as keyof typeof MANAGER_LABEL] ?? x) });
    }
    return out;
  }

  /**
   * Build, check and submit one plan naming one or more computers of one
   * business. Every computer is checked as if requested alone: scope, live
   * access, protected class, readiness and the one-at-a-time rule.
   */
  async createPlan(actor: ActorContext, r: PlanRequest): Promise<JobWithTargets> {
    // 0.161 (§152): an API key never requests an approved action.
    if (actor.machine || currentMachine()) refuseMachine('an approved-action request');
    const action = r.action;
    const origin = r.origin ?? { kind: 'technician' as const, ticketRef: null, via: 'portal' as const };
    if (r.endpointIds.length < 1 || r.endpointIds.length > action.maxTargets || new Set(r.endpointIds).size !== r.endpointIds.length) {
      throw new BadRequestException({ code: 'BAD_TARGETS', message: `This action names 1 to ${action.maxTargets} distinct devices per plan.` });
    }
    // 0.116 (§110): retries only for an action safe to repeat, asked for by a
    // person in the portal, on a plain request (a policy, deployment or
    // automation plan has its own rules). The signer checks all of it again.
    if (r.retry) {
      const why = retryRefusal(action);
      if (why) throw new BadRequestException({ code: 'RETRY_NOT_SAFE', message: why });
      if (origin.via !== 'portal' || r.underPolicy || r.deployment || r.softwareDeployment || r.script || r.retryOf) {
        throw new BadRequestException({ code: 'RETRY_NOT_ALLOWED', message: 'Retries can be allowed only on a request made here, not on a policy, deployment, automation or ClientSt0r plan.' });
      }
      const caps = await this.signer.capabilities().catch(() => null);
      if (caps?.status !== 200 || caps.body.retries !== 1) throw new ConflictException({ code: 'SIGNER_TOO_OLD', message: 'The approval signer does not support retries yet: reinstall it from 0.116 or later, or request without retries.' });
    }
    const eps: Ep[] = [];
    for (const id of r.endpointIds) eps.push(await this.admitTarget(actor, id));
    if (new Set(eps.map((e) => e.customerId)).size !== 1) throw new BadRequestException({ code: 'BAD_TARGETS', message: 'A plan names devices of one customer only.' });
    if (!action.params.safeParse(r.params).success) throw new BadRequestException({ code: 'PARAMS_NOT_ALLOWED', message: 'Those parameters are not allowed for this action.' });
    const maxWindow = action.maxWindowHours ?? MAX_WINDOW_HOURS;
    if (r.windowHours > maxWindow) throw new BadRequestException({ code: 'WINDOW_TOO_LONG', message: `This action's approval window is at most ${maxWindow} hour${maxWindow === 1 ? '' : 's'}.` });
    // 0.32: collecting logs reads event-log text, so it needs what reading
    // the Event Log tab needs, as well as permission to request actions.
    if (!this.mayRead(actor, action, eps.map((e) => e.id))) {
      await this.audit.log({ tenantId: eps[0].tenantId ?? undefined, customerId: eps[0].customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip, action: 'ACTION_DISPATCH_BLOCKED', resource: 'endpoint', resourceId: eps[0].id, meta: { stage: 'request', action: action.id, reason: 'capability_missing', capability: action.requiresCapability } });
      throw new ForbiddenException({ code: 'ACTION_NOT_GRANTED', message: `Requesting this action also needs ${action.requiresCapability}.` });
    }

    const targets = eps.map((ep) => this.targetOf(ep));
    const risk = action.risk(targets);
    for (const ep of eps) {
      await this.assertTargetReady(actor, ep, action, risk, r.params, eps.length > 1, true);
    }
    const first = eps[0];
    // 0.117 (§111): a blackout holds updates, software deployment rings and
    // anything under an approved schedule. Nothing is asked of the signer.
    const blackoutHeld = heldPlan({ actionId: action.id, deployment: !!r.deployment, softwareDeployment: !!r.softwareDeployment, underPolicy: !!r.underPolicy, pveRollout: !!r.pveRollout });
    if (blackoutHeld) {
      const bo = await this.blackouts.activeFor(first.customerId!);
      if (bo) throw new ConflictException({ code: 'BLACKOUT_ACTIVE', message: `The blackout "${bo.name}" holds updates, restarts and deployments for this customer until ${bo.endsAt.toISOString()}.`, blackoutId: bo.id, endsAt: bo.endsAt });
    }
    // 0.169 (§159): an update install never names a computer another tool
    // manages, nor a held KB for a held computer; refused before the signer is asked.
    if (action.id === UPDATE_INSTALL.id) await this.refuseHeldUpdates(eps, r);
    // A ring is admitted against the fleet-abuse limit once, here: it is one
    // decision, approved as one plan. Single-computer plans are admitted at
    // dispatch, as in 0.26.
    if (eps.length > 1) {
      const tier = this.policy.tierFor(actor, first.id);
      const admitted = await this.abuse.admit({ identity: `user:${actor.userId}`, tier, kind: 'WRITE', endpointId: first.id, customerId: first.customerId!, entryPoint: origin.via === 'clientst0r' ? 'integration' : 'ui' });
      if (!admitted.ok) throw new ForbiddenException({ code: admitted.reason.toUpperCase(), message: admitted.message });
    }

    const signerPolicy = await this.signer.policy(first.customerId!);
    if (signerPolicy.status !== 200) throw new ConflictException({ code: 'APPROVAL_SIGNER_ERROR', message: 'The approval signer did not return this customer\'s policy.' });
    // 0.40, direct mode (the signer's operator's setting, mirrored read-only):
    // the signer signs at admission, so the request itself is the decision.
    // A person must have signed in freshly; a ClientSt0r proposal, which has
    // nobody signed in behind it, is refused rather than run unseen. A ring
    // signed under a patch policy was decided when the policy was made.
    const direct = signerPolicy.body.approval === DIRECT;
    // 0.116: a retry was decided when its root was requested (and approved).
    if (direct && !r.underPolicy && !r.retryOf) assertDirectRequest(origin.via, r.freshMethod);
    // 0.250 (§251): an action that always needs two approvers is not requested
    // in direct mode (validatePlanAction refuses it again, here and at the signer).
    if (direct && action.neverDirect) throw new ConflictException({ code: 'DIRECT_MODE_NOT_ALLOWED', message: 'This customer is in direct mode on the approval signer, and this action always needs two approvers. Ask the signer\'s operator to put the customer in signed mode first.' });
    const now = new Date();
    const notBefore = r.window?.notBefore ?? new Date(now.getTime() + r.startsInMinutes * 60_000);
    const notAfter = r.window?.notAfter ?? new Date(notBefore.getTime() + r.windowHours * 3600_000);
    const user = await this.prisma.user.findUnique({ where: { id: actor.userId }, select: { firstName: true, lastName: true, email: true } });
    const plan: Plan = {
      schema: PLAN_SCHEMA,
      jobId: randomBytes(16).toString('hex'),
      action: { id: action.id, version: action.version },
      artifact: this.artifactFor(action, eps),
      params: r.params,
      targets,
      // 0.116: a retry names its root's requester exactly, as the signer requires.
      requestedBy: r.retryOf ? r.retryOf.rootPlan.requestedBy : { userId: actor.userId, name: ([user?.firstName, user?.lastName].filter(Boolean).join(' ') || user?.email || actor.userId).slice(0, 120), via: origin.via },
      origin: { kind: origin.kind, ticketRef: origin.ticketRef },
      reason: r.reason,
      policy: { risk, approvalsRequired: approvalsRequiredFor(risk, direct), customerSignoff: direct ? false : !!signerPolicy.body.customerSignoff, ...(direct ? { approval: DIRECT } : {}) },
      window: { notBefore: notBefore.toISOString(), notAfter: notAfter.toISOString() },
      ...(r.display ? { display: r.display } : {}),
      ...(r.script ? { script: r.script } : {}),
      createdAt: now.toISOString(),
      approvers: [],
      signedAt: null,
    };
    const check = Plan.safeParse(plan);
    if (!check.success) throw new ConflictException({ code: 'ENDPOINT_NOT_READY', message: 'A device\'s identity is incomplete; it cannot be named in a plan.' });
    // 0.34: the script rules the signer and the agent apply, applied here first (§ 39).
    const scriptProblem = scriptPlanProblem(check.data);
    if (scriptProblem) throw new BadRequestException({ code: 'PARAMS_NOT_ALLOWED', message: `This plan does not describe its script consistently (${scriptProblem}).` });
    const allowance = r.retry ? { max: RETRY_MAX, withinHours: RETRY_WITHIN_HOURS } : undefined;
    const submitted = r.underPolicy
      ? r.underPolicy.kind === 'automation'
        ? await this.signer.submitUnderAutomation(r.underPolicy.policyId, { plan, policyDigest: r.underPolicy.digest })
        : r.underPolicy.kind === 'remediation'
          ? await this.signer.submitUnderRemediation(r.underPolicy.policyId, { plan, ruleDigest: r.underPolicy.digest, alert: r.underPolicy.alert })
          : r.underPolicy.kind === 'third_party'
            ? await this.signer.submitUnderThirdParty(r.underPolicy.policyId, { plan, policyDigest: r.underPolicy.digest })
            : await this.signer.submitUnderPolicy(r.underPolicy.policyId, { plan, policyDigest: r.underPolicy.digest, evidence: r.underPolicy.evidence })
      : r.linuxSchedule
        ? await this.signer.submitUnderLinuxSchedule(r.linuxSchedule.scheduleId, { plan, scheduleDigest: r.linuxSchedule.digest, phase: r.linuxSchedule.phase, zone: r.linuxSchedule.zone })
      : r.retryOf
        ? await this.signer.submitRetry(r.retryOf.rootId, plan)
        : await this.signer.submit(plan, allowance);
    if (submitted.status !== 201 || !submitted.body.approvalUrl || submitted.body.digest !== planDigest(plan)) {
      // Under a policy, the signer's own code says which bound the plan crossed.
      throw new ConflictException({ code: r.underPolicy ? 'POLICY_REFUSED' : r.retryOf ? 'RETRY_REFUSED' : r.linuxSchedule ? 'SCHEDULE_REFUSED' : 'APPROVAL_SIGNER_REFUSED', signerCode: submitted.body.error ?? null, message: submitted.body.message ?? submitted.body.error ?? 'The approval signer refused the plan.' });
    }
    // 0.116: the signer must hold exactly the allowance asked for, or the approvers would sign something else.
    if (allowance && JSON.stringify((submitted.body as { retry?: unknown }).retry ?? null) !== JSON.stringify(allowance)) {
      await this.signer.cancel(plan.jobId).catch(() => undefined);
      throw new ConflictException({ code: 'SIGNER_TOO_OLD', message: 'The approval signer did not record the retries asked for; nothing was requested. Reinstall it from 0.116 or later.' });
    }
    const job = await this.prisma.actionJob.create({
      data: {
        id: plan.jobId, tenantId: first.tenantId, customerId: first.customerId!, endpointId: first.id, actionId: action.id, actionVersion: action.version,
        params: r.params as Prisma.InputJsonValue, reason: r.reason, origin: origin.kind, via: origin.via, ticketRef: origin.ticketRef,
        requestedById: actor.userId, risk, approvalsRequired: plan.policy.approvalsRequired, customerSignoff: plan.policy.customerSignoff,
        notBefore, notAfter, plan: plan as unknown as Prisma.InputJsonValue, digest: submitted.body.digest!, approvalUrl: submitted.body.approvalUrl,
        integrationPeer: r.integration?.peer ?? null, integrationKey: r.integration?.key ?? null,
        // 0.280 (§287): every integration plan is verified against the monitor once it succeeds (monitoring/recovery-verify.ts).
        ...(r.integration ? { recoveryVerification: 'pending', recoveryAlertId: r.integration.alertId ?? null } : {}),
        deploymentId: r.deployment?.id ?? null, ring: r.deployment?.ring ?? r.softwareDeployment?.ring ?? null,
        softwareDeploymentId: r.softwareDeployment?.id ?? null,
        retryMax: allowance?.max ?? null, retryOfId: r.retryOf?.rootId ?? null, retryAttempt: r.retryOf?.attempt ?? null, blackoutHeld,
        targets: { create: eps.map((ep) => ({ endpointId: ep.id })) },
      },
      include: { targets: true },
    });
    await this.audit.log({
      tenantId: first.tenantId ?? undefined, customerId: first.customerId ?? undefined, actorId: actor.userId, actorIp: actor.ip,
      action: 'ACTION_REQUESTED', resource: 'action_job', resourceId: job.id,
      meta: { endpointIds: eps.map((e) => e.id), action: `${action.id}@${action.version}`, params: r.params, risk,
        // 0.54: the RustDesk-session exception and a restart's chosen time, said plainly.
        ...((r.params as { ignoreRemoteSession?: unknown }).ignoreRemoteSession === true ? { ignoreRemoteSession: true } : {}),
        ...(action.id === REBOOT_SCHEDULE.id && r.window ? { notBefore: notBefore.toISOString() } : {}), approvalsRequired: plan.policy.approvalsRequired, customerSignoff: plan.policy.customerSignoff, approval: direct ? DIRECT : 'signed', origin: origin.kind, via: origin.via, ticketRef: origin.ticketRef, digest: job.digest, deployment: r.deployment ?? null, softwareDeployment: r.softwareDeployment ?? null, underPolicy: r.underPolicy?.policyId ?? null, ...(r.underPolicy?.kind === 'automation' ? { automation: true } : {}), ...(r.underPolicy?.kind === 'remediation' ? { remediation: true } : {}), ...(r.underPolicy?.kind === 'third_party' ? { thirdPartyPolicy: true } : {}), ...(r.linuxSchedule ? { linuxSchedule: r.linuxSchedule.scheduleId } : {}),
        ...(allowance ? { retryAllowed: allowance.max } : {}), ...(r.retryOf ? { retryOf: r.retryOf.rootId, attempt: r.retryOf.attempt } : {}) },
    });
    // Signed already, by the signer's own decision (under a policy, or in
    // direct mode at admission): pull the envelope now.
    if (r.underPolicy || direct || r.retryOf) { await this.refresh(job); return (await this.prisma.actionJob.findUnique({ where: { id: job.id }, include: { targets: true } }))!; }
    return job;
  }

  /**
   * The job as the portal shows it. viewer decides whether collected content
   * (windows.logs.collect's text) is included: without a viewer who holds the
   * action's capability it is replaced by a note, never sent.
   */
  async view(j: ActionJob & { targets?: ActionTarget[] }, viewer?: ActorContext) {
    const a = catalogEntry(j.actionId, j.actionVersion);
    const targets = j.targets ?? await this.prisma.actionTarget.findMany({ where: { jobId: j.id } });
    const readable = this.mayRead(viewer, a, targets.map((t) => t.endpointId));
    const shown = (r: Prisma.JsonValue | null) => {
      if (readable || !r || typeof r !== 'object' || Array.isArray(r) || !('logs' in r)) return r;
      const { logs: _logs, ...rest } = r as Record<string, unknown>;
      return { ...rest, logsWithheld: `Collected text needs ${a?.requiresCapability ?? 'a capability you do not hold'}.` } as Prisma.JsonValue;
    };
    const names = new Map((await this.prisma.endpoint.findMany({ where: { id: { in: targets.map((t) => t.endpointId) } }, select: { id: true, name: true, hostname: true } })).map((e) => [e.id, e.hostname ?? e.name]));
    // 0.34: a script run's output lives apart from its result (90-day retention); shown to whoever may see the job.
    const outputs = isScriptRunAction(j.actionId)
      ? new Map((await this.prisma.scriptRunOutput.findMany({ where: { targetId: { in: targets.map((t) => t.id) } } })).map((o) => [o.targetId, o]))
      : new Map<string, never>();
    const script = isScriptRunAction(j.actionId) ? (j.plan as unknown as Plan).script ?? null : null;
    return {
      id: j.id, status: j.status, statusReason: j.statusReason, endpointId: j.endpointId, businessId: j.customerId,
      action: { id: j.actionId, version: j.actionVersion, title: a?.title ?? j.actionId, warnings: a?.warnings ?? [], rollback: a?.rollback ?? null, repeat: a?.repeat ?? null },
      params: j.params, reason: j.reason, origin: j.origin, via: j.via, ticketRef: j.ticketRef, requestedById: j.requestedById,
      risk: j.risk, approvalsRequired: j.approvalsRequired, customerSignoff: j.customerSignoff,
      // 0.40: signed at the request in direct mode; the signed plan names who asked.
      direct: planDirect(j.plan), requestedByName: (j.plan as unknown as Plan | null)?.requestedBy?.name ?? null,
      window: { notBefore: j.notBefore, notAfter: j.notAfter }, digest: j.digest, approvalUrl: j.approvalUrl,
      approvers: j.approvers, dispatchedAt: j.dispatchedAt, deliveries: j.deliveries, outcome: j.outcome, result: shown(j.result), resultAt: j.resultAt,
      reconciled: j.reconciledAt ? { at: j.reconciledAt, byId: j.reconciledById, note: j.reconcileNote } : null,
      // 0.280 (§287): whether the alert this ClientSt0r request was raised for cleared, by the monitor's next evaluation. Local only.
      recovery: j.recoveryVerification ? { verification: j.recoveryVerification, reason: j.recoveryReason, alertId: j.recoveryAlertId, verifyBy: j.recoveryVerifyBy, checkedAt: j.recoveryCheckedAt } : null,
      deploymentId: j.deploymentId, ring: j.ring, softwareDeploymentId: j.softwareDeploymentId,
      // 0.116 (§110): retries the approvers allowed, or which retry this is.
      retry: j.retryMax ? { max: j.retryMax, withinHours: RETRY_WITHIN_HOURS } : null,
      retryOf: j.retryOfId ? { jobId: j.retryOfId, attempt: j.retryAttempt } : null,
      script: script ? { name: script.name, version: script.version, scriptId: script.scriptId, versionId: script.versionId, contentSha256: script.contentSha256 } : undefined,
      targets: targets.map((t) => ({
        endpointId: t.endpointId, hostname: names.get(t.endpointId) ?? null, status: t.status, statusReason: t.statusReason,
        deliveries: t.deliveries, dispatchedAt: t.dispatchedAt, outcome: t.outcome, result: shown(t.result), resultAt: t.resultAt,
        reconciled: t.reconciledAt ? { at: t.reconciledAt, byId: t.reconciledById, note: t.reconcileNote } : null,
        retry: t.retryState ? { state: t.retryState, jobId: t.retryJobId, note: t.retryNote, at: t.retryAt } : null,
        ...(script ? { scriptOutput: scriptOutputView(outputs.get(t.id), t.resultAt) } : {}),
      })),
      // 0.172 (§162): every computer's outcome, counted (§89's tally) beside the per-computer rows above.
      tally: targetTally(targets),
      createdAt: j.createdAt, updatedAt: j.updatedAt,
    };
  }

  /** Pull the signer's state into the job. Idempotent; safe to call on every read. */
  async refresh<T extends ActionJob>(j: T): Promise<ActionJob> {
    if (j.status !== 'AWAITING_APPROVAL' || !this.signer.configured()) return j;
    let s: Awaited<ReturnType<SignerClient['status']>>;
    try { s = await this.signer.status(j.id); } catch { return j; }
    if (s.status !== 200 || !s.body.status) return j;
    const next: Partial<ActionJob> = {};
    if (s.body.status === 'SIGNED' && s.body.envelope) {
      const env = Envelope.safeParse(s.body.envelope);
      let plan: Plan | null = null;
      if (env.success) { try { const p = Plan.safeParse(JSON.parse(Buffer.from(env.data.plan, 'base64').toString('utf8'))); plan = p.success ? p.data : null; } catch { plan = null; } }
      // The signer must have signed THIS plan. The agent verifies the
      // signature; this only stops a confused signer's envelope being stored.
      if (!plan || plan.jobId !== j.id || planDigest(plan) !== j.digest) {
        next.status = 'CANCELED'; next.statusReason = 'signer_returned_a_different_plan';
      } else {
        next.status = 'APPROVED'; next.envelope = env.data as unknown as Prisma.JsonValue; next.approvers = plan.approvers as unknown as Prisma.JsonValue;
      }
    } else if (s.body.status === 'REJECTED' || s.body.status === 'CANCELED' || s.body.status === 'EXPIRED') {
      next.status = s.body.status; next.statusReason = s.body.status === 'REJECTED' ? `rejected by ${s.body.decisions?.find((d) => d.decision === 'reject')?.name ?? 'an approver'}` : null;
    } else return j;
    const r = await this.prisma.actionJob.updateMany({ where: { id: j.id, status: 'AWAITING_APPROVAL' }, data: next as Prisma.ActionJobUpdateManyMutationInput });
    if (r.count) {
      // 0.36: an agent runs this plan only with a revocation statement signed
      // after it was. The next one the relay hands out is asked for now, so
      // the plan's first delivery never waits on a cached, older statement.
      if (next.status === 'APPROVED') this.relay?.invalidate();
      if (next.status !== 'APPROVED') await this.prisma.actionTarget.updateMany({ where: { jobId: j.id, status: 'PENDING' }, data: { status: 'CANCELED', statusReason: next.statusReason ?? next.status!.toLowerCase() } });
      await this.audit.log({ tenantId: j.tenantId ?? undefined, customerId: j.customerId, action: 'ACTION_APPROVAL_UPDATED', resource: 'action_job', resourceId: j.id, meta: { status: next.status, statusReason: next.statusReason ?? null, approvers: (next.approvers as unknown[] | undefined)?.length ?? 0 } });
    }
    return (await this.prisma.actionJob.findUnique({ where: { id: j.id } }))!;
  }

  /**
   * Recompute the job from its targets. Targets nobody reached before the
   * window closed are canceled (the agent would refuse them as expired).
   */
  async rollup(jobId: string, now = new Date()): Promise<JobWithTargets> {
    let j = (await this.prisma.actionJob.findUnique({ where: { id: jobId }, include: { targets: true } }))!;
    if ((j.status === 'APPROVED' || j.status === 'DISPATCHED' || j.status === 'UNKNOWN') && now >= j.notAfter) {
      const swept = await this.prisma.actionTarget.updateMany({ where: { jobId, status: 'PENDING' }, data: { status: 'CANCELED', statusReason: 'window_closed' } });
      if (swept.count) j = (await this.prisma.actionJob.findUnique({ where: { id: jobId }, include: { targets: true } }))!;
    }
    const ts = j.targets;
    const next: Prisma.ActionJobUpdateManyMutationInput = {};
    if (j.status === 'APPROVED' && ts.every((t) => t.status === 'CANCELED')) {
      next.status = ts.every((t) => t.statusReason === 'window_closed') ? 'EXPIRED' : 'CANCELED';
      next.statusReason = ts.length === 1 ? ts[0].statusReason : 'no computer could be delivered to';
    } else if (j.status === 'DISPATCHED' || j.status === 'UNKNOWN') {
      const open = ts.filter((t) => (t.status === 'PENDING' || t.status === 'DISPATCHED'));
      const unknown = ts.filter((t) => t.status === 'UNKNOWN' && !t.reconciledAt);
      const answered = ts.filter((t) => t.result !== null);
      if (unknown.length) next.status = 'UNKNOWN';
      else if (open.length) next.status = 'DISPATCHED';
      else {
        const has = (s: ActionTargetStatus) => ts.some((t) => t.status === s);
        next.status = has('FAILED') ? 'FAILED' : has('REFUSED_BY_ENDPOINT') ? 'REFUSED_BY_ENDPOINT' : has('SUCCEEDED') ? 'SUCCEEDED' : has('UNKNOWN') ? 'UNKNOWN' : 'NOT_EXECUTED';
      }
      if (ts.length === 1) {
        const t = ts[0];
        Object.assign(next, { outcome: t.outcome, result: (t.result ?? Prisma.DbNull) as Prisma.InputJsonValue, resultAt: t.resultAt, reconciledAt: t.reconciledAt, reconciledById: t.reconciledById, reconcileNote: t.reconcileNote });
        if (t.statusReason && t.statusReason !== j.statusReason && t.status !== 'DISPATCHED') next.statusReason = t.statusReason;
      } else {
        const counts = new Map<string, number>();
        for (const t of ts) counts.set(t.outcome ?? t.status.toLowerCase(), (counts.get(t.outcome ?? t.status.toLowerCase()) ?? 0) + 1);
        next.outcome = [...counts].map(([k, n]) => `${n} ${k.replace(/_/g, ' ')}`).join(', ').slice(0, 200);
        if (answered.length === ts.length) next.resultAt = answered.map((t) => t.resultAt!).sort((a, b) => b.getTime() - a.getTime())[0];
        if (unknown.length === 0 && ts.some((t) => t.status === 'UNKNOWN')) {
          const rec = ts.filter((t) => t.reconciledAt).sort((a, b) => b.reconciledAt!.getTime() - a.reconciledAt!.getTime())[0];
          Object.assign(next, { reconciledAt: rec?.reconciledAt ?? null, reconciledById: rec?.reconciledById ?? null, reconcileNote: rec ? `${ts.filter((t) => t.reconciledAt).length} computer(s) reconciled` : null });
        }
      }
    }
    if (Object.keys(next).length) {
      await this.prisma.actionJob.updateMany({ where: { id: jobId, status: j.status }, data: next });
      j = (await this.prisma.actionJob.findUnique({ where: { id: jobId }, include: { targets: true } }))!;
    }
    return j;
  }

  private async scoped(actor: ActorContext, id: string) {
    const j = await this.prisma.actionJob.findUnique({ where: { id }, include: { targets: true } });
    if (!j) throw new NotFoundException('Action not found');
    // 0.214 (§209): the record's own customer first. The per-computer loop below passes vacuously for a record that names no computer, so on its own it let any caller read one.
    if (!actor.isPlatformAdmin && actor.businessId !== j.customerId) throw new NotFoundException('Action not found');
    // Seeing the job needs every computer it names to be in scope: a ring
    // plan is not readable through access to one of its computers.
    for (const t of j.targets) await this.acl.assertEndpointInScope(actor, t.endpointId).catch(() => { throw new NotFoundException('Action not found'); });
    return j;
  }

  async load(id: string): Promise<JobWithTargets> {
    const j = (await this.prisma.actionJob.findUnique({ where: { id } }))!;
    await this.refresh(j);
    return this.rollup(id);
  }

  async get(actor: ActorContext, id: string) { await this.scoped(actor, id); return this.view(await this.load(id), actor); }

  async list(actor: ActorContext, endpointId: string) {
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const rows = await this.prisma.actionJob.findMany({ where: { targets: { some: { endpointId } } }, orderBy: { createdAt: 'desc' }, take: 20, select: { id: true } });
    const out = [];
    for (const r of rows) {
      const j = await this.load(r.id);
      const v = await this.view(j, actor);
      // A ring plan, seen from one computer: that computer's row only.
      // 0.79: with how every computer of the plan stands, counted, so a partial failure shows from any one of them.
      out.push(v.targets.length > 1 ? { ...v, targets: v.targets.filter((t) => t.endpointId === endpointId), ringSize: v.targets.length, ringTally: targetTally(v.targets) } : v);
    }
    return out;
  }

  private mayManage(actor: ActorContext, j: ActionJob) {
    return actor.isPlatformAdmin || j.requestedById === actor.userId || (!actor.technician && actor.businessId === j.customerId && this.acl.isBusinessOwner(actor));
  }

  async cancel(actor: ActorContext, id: string) {
    const j = await this.scoped(actor, id);
    if (!this.mayManage(actor, j)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only the requester, a Business Owner of this customer or a Platform Admin can cancel.' });
    if (j.status === 'AWAITING_APPROVAL') await this.signer.cancel(j.id).catch(() => undefined);
    // Never after delivery: once an agent may have it, only its result decides.
    const r = await this.prisma.actionJob.updateMany({ where: { id, status: { in: ['AWAITING_APPROVAL', 'APPROVED'] } }, data: { status: 'CANCELED', statusReason: `canceled by ${actor.email ?? actor.userId}` } });
    if (!r.count) throw new ConflictException({ code: 'NOT_CANCELABLE', message: `This action is ${j.status.toLowerCase().replace(/_/g, ' ')}; it can no longer be canceled.` });
    await this.prisma.actionTarget.updateMany({ where: { jobId: id, status: 'PENDING' }, data: { status: 'CANCELED', statusReason: 'plan canceled' } });
    await this.audit.log({ tenantId: j.tenantId ?? undefined, customerId: j.customerId, actorId: actor.userId, actorIp: actor.ip, action: 'ACTION_CANCELED', resource: 'action_job', resourceId: id });
    return this.view(await this.load(id), actor);
  }

  /**
   * Record what a person found on one computer after an uncertain outcome.
   * Only once that computer can no longer run this job — it answered from
   * its journal, or the signed window has closed — so a reconciled job can
   * never run alongside a retry.
   */
  async reconcile(actor: ActorContext, id: string, raw: unknown, now = new Date()) {
    const dto = ReconcileDto.safeParse(raw);
    if (!dto.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'found (running | stopped | installed | not_installed | restart_scheduled | no_restart_scheduled | other) and a note of at least 3 characters are required.' });
    const j = await this.scoped(actor, id);
    if (!this.mayManage(actor, j)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Only the requester, a Business Owner of this customer or a Platform Admin can reconcile.' });
    const t = dto.data.endpointId ? j.targets.find((x) => x.endpointId === dto.data.endpointId) : j.targets.length === 1 ? j.targets[0] : undefined;
    if (!t) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Name the device to reconcile (endpointId): this plan names several.' });
    if (t.status !== 'UNKNOWN' || t.reconciledAt) throw new ConflictException({ code: 'NOT_RECONCILABLE', message: `This device's result is ${t.status.toLowerCase().replace(/_/g, ' ')}${t.reconciledAt ? ' and already reconciled' : ''}; only an uncertain outcome is reconciled.` });
    if (t.result === null && now < j.notAfter) {
      throw new ConflictException({ code: 'AGENT_MAY_STILL_RUN', message: 'The device has not answered yet and its approval window is still open, so it could still run this. Wait for its answer or for the window to close.' });
    }
    const r = await this.prisma.actionTarget.updateMany({
      where: { id: t.id, status: 'UNKNOWN', reconciledAt: null },
      data: { reconciledAt: now, reconciledById: actor.userId, reconcileNote: `found ${dto.data.found}: ${dto.data.note}` },
    });
    if (!r.count) throw new ConflictException({ code: 'NOT_RECONCILABLE', message: 'Already reconciled.' });
    await this.audit.log({ tenantId: j.tenantId ?? undefined, customerId: j.customerId, actorId: actor.userId, actorIp: actor.ip, action: 'ACTION_RECONCILED', resource: 'action_job', resourceId: id, meta: { endpointId: t.endpointId, found: dto.data.found, note: dto.data.note, agentAnswered: t.result !== null } });
    return this.view(await this.rollup(id, now), actor);
  }

  // ── Heartbeat ─────────────────────────────────────────────────────────────

  /**
   * Envelopes for this computer's authenticated heartbeat. The first delivery
   * to each computer re-checks everything that could have changed since
   * approval; re-deliveries (for reconciliation, or while a long action runs)
   * are the same envelope, which the agent answers from its journal or its
   * lock and never runs twice.
   */
  async forHeartbeat(endpointId: string, now = new Date(), channel: 'agent' | 'linux_worker' = 'agent'): Promise<{ jobId: string; envelope: unknown; script?: { content: string } }[]> {
    // 0.256 (§258): the signed agent's heartbeat is handed every action but the
    // Linux worker's; the Linux worker's own poll (forWorker) only those. The
    // read-only sh agent is handed none: its heartbeat is never on the signed channel.
    const kind = channel === 'linux_worker' ? { startsWith: 'linux.' } : { not: { startsWith: 'linux.' } };
    const rows = await this.prisma.actionTarget.findMany({
      where: { endpointId, status: { in: OPEN_TARGET }, result: { equals: Prisma.DbNull }, reconciledAt: null, job: { status: { in: LIVE_JOB }, actionId: kind } },
      orderBy: { createdAt: 'asc' }, take: 10,
    });
    const out: { jobId: string; envelope: unknown; script?: { content: string } }[] = [];
    for (const t of rows) {
      if (out.length >= MAX_DELIVER) break;
      const job = await this.refresh((await this.prisma.actionJob.findUnique({ where: { id: t.jobId } }))!);
      if (job.status === 'AWAITING_APPROVAL') continue;
      if (!['APPROVED', 'DISPATCHED', 'UNKNOWN'].includes(job.status)) { await this.rollup(job.id, now); continue; }
      const action = catalogEntry(job.actionId, job.actionVersion);
      // v0.28: while actions are paused for this business (or everywhere),
      // nothing is handed over — not a first delivery, not a re-delivery. A
      // pending plan waits, and expires unrun if its window closes first. The
      // deadline below still runs, so a plan already delivered can still be
      // marked uncertain.
      const held = !!(await this.containment.blocking('actions', job.customerId));
      if (t.status === 'PENDING') {
        if (held) continue;
        // 0.117 (§111): a blackout holds the first delivery of a plan it covers. It waits, and expires unrun if its window closes first.
        if (job.blackoutHeld && await this.blackouts.activeFor(job.customerId, now)) continue;
        if (now < job.notBefore) continue; // not yet; nothing to say
        const blocked = now >= job.notAfter ? 'window_closed' : await this.dispatchBlock(job, endpointId);
        if (blocked) {
          await this.prisma.actionTarget.updateMany({ where: { id: t.id, status: 'PENDING' }, data: { status: 'CANCELED', statusReason: blocked } });
          await this.audit.log({ tenantId: job.tenantId ?? undefined, customerId: job.customerId, actorId: job.requestedById, action: 'ACTION_DISPATCH_BLOCKED', resource: 'action_job', resourceId: job.id, meta: { stage: 'dispatch', endpointId, reason: blocked } });
          await this.rollup(job.id, now);
          continue;
        }
        const r = await this.prisma.actionTarget.updateMany({ where: { id: t.id, status: 'PENDING' }, data: { status: 'DISPATCHED', dispatchedAt: now, deliveries: { increment: 1 }, lastDeliveredAt: now } });
        if (!r.count) continue;
        await this.prisma.actionJob.updateMany({ where: { id: job.id, status: 'APPROVED' }, data: { status: 'DISPATCHED', dispatchedAt: now } });
        await this.prisma.actionJob.update({ where: { id: job.id }, data: { deliveries: { increment: 1 }, lastDeliveredAt: now } });
        await this.audit.log({ tenantId: job.tenantId ?? undefined, customerId: job.customerId, actorId: job.requestedById, action: 'ACTION_DISPATCHED', resource: 'action_job', resourceId: job.id, meta: { endpointId } });
        out.push({ jobId: job.id, envelope: job.envelope, ...(await this.scriptFor(job)) });
      } else {
        const deadline = (action?.resultDeadlineMinutes ?? 30) * 60_000;
        // 0.250: a started removal has its own deadline, from its start (sweepSilentRemovals).
        if (t.status === 'DISPATCHED' && t.dispatchedAt && !t.removalStartedAt && now.getTime() - t.dispatchedAt.getTime() > deadline) {
          await this.prisma.actionTarget.updateMany({ where: { id: t.id, status: 'DISPATCHED' }, data: { status: 'UNKNOWN', statusReason: `no result from the computer within ${Math.round(deadline / 60_000)} minutes; reconciling from its journal` } });
          await this.rollup(job.id, now);
        }
        if (held) continue;
        // 0.250 (§251): once a removal said it was starting, its plan is never
        // handed over again. The removal deleted the journal that would answer
        // a re-delivery, so a surviving agent would run it a second time.
        if (t.removalStartedAt) continue;
        await this.prisma.actionTarget.update({ where: { id: t.id }, data: { deliveries: { increment: 1 }, lastDeliveredAt: now } });
        await this.prisma.actionJob.update({ where: { id: job.id }, data: { deliveries: { increment: 1 }, lastDeliveredAt: now } });
        out.push({ jobId: job.id, envelope: job.envelope, ...(await this.scriptFor(job)) });
      }
    }
    return out;
  }

  /** 0.256 (§258): what the Linux worker's poll is handed — Linux actions only, through the one delivery path above. */
  async forWorker(endpointId: string, now = new Date()) {
    return this.forHeartbeat(endpointId, now, 'linux_worker');
  }

  /**
   * 0.34: the script content handed to the agent beside a script run's
   * envelope. The portal is only a courier here: the agent hashes these bytes
   * and refuses them unless they are exactly the signed SHA-256. The version
   * row is immutable (migration 0035's trigger), so this is what was approved.
   */
  private async scriptFor(job: ActionJob): Promise<{ script?: { content: string } }> {
    // 0.269 (§272): an application-control plan's AppLocker policy travels the
    // same way. It is composed again here from the signed plan's own rule rows
    // (applocker-policy.ts), never stored or taken from anywhere else, and
    // handed over only when it hashes to the plan's policySha256; the agent
    // refuses it otherwise, and checks it against its own strict allowlist.
    if (job.actionId === APPLOCKER_APPLY.id || job.actionId === APPLOCKER_ENFORCE.id) {
      const p = ((job.plan as unknown as Plan | null)?.params ?? {}) as { collections?: unknown; rules?: unknown; enforce?: unknown; policySha256?: unknown };
      const c = Array.isArray(p.collections) && Array.isArray(p.rules)
        ? composePolicy(p.collections as string[], p.rules, job.actionId === APPLOCKER_ENFORCE.id && Array.isArray(p.enforce) ? p.enforce as string[] : [])
        : null;
      return c?.ok && c.sha256 === p.policySha256 ? { script: { content: Buffer.from(c.xml, 'utf8').toString('base64') } } : {};
    }
    if (!isScriptRunAction(job.actionId)) return {};
    const id = (job.params as { scriptVersionId?: unknown } | null)?.scriptVersionId;
    const v = typeof id === 'string' ? await this.prisma.scriptVersion.findUnique({ where: { id }, select: { content: true } }) : null;
    return v ? { script: { content: Buffer.from(v.content, 'utf8').toString('base64') } } : {};
  }

  /**
   * 0.36: a script run whose allowlist entry, or a software install whose
   * catalog entry, was revoked after the plan was signed. Not handed over: it
   * would only be refused. This is the portal's convenience, not the control
   * — a plan already delivered is refused by the agent itself, from the
   * signer's signed revocation statement, whatever the portal does.
   */
  private async revokedSinceSigning(j: ActionJob): Promise<boolean> {
    const plan = j.plan as unknown as Plan | null;
    if (isScriptRunAction(j.actionId) && plan?.script?.allowlistId) {
      const e = await this.prisma.scriptAllowlistEntry.findUnique({ where: { id: plan.script.allowlistId }, select: { status: true } });
      return e?.status === 'REVOKED';
    }
    if (j.actionId === SOFTWARE_INSTALL.id && plan?.display?.software?.entryId) {
      const e = await this.prisma.softwareCatalogEntry.findUnique({ where: { id: plan.display.software.entryId }, select: { archivedAt: true } });
      return !e || !!e.archivedAt;
    }
    return false;
  }

  /**
   * 0.192.2 (R05, sec.r05-race-retry-revoke): a plan signed under a patch
   * policy or an automation schedule (a restart window is one) is handed over
   * only while that policy is still in force here. Revoking marks the policy
   * REVOKED, cancels the plans it can see, then tells the signer; a sweep
   * already inside createPlan could get a plan signed in between, after the
   * cancel looked. Without this it was delivered and run. Null when the plan
   * names no policy.
   */
  private async policyNotInForce(j: ActionJob): Promise<string | null> {
    const id = (j.plan as unknown as Plan | null)?.display?.policy?.id;
    if (typeof id !== 'string') return null;
    const pp = await this.prisma.patchPolicy.findUnique({ where: { id }, select: { status: true } });
    if (pp) return pp.status === 'ACTIVE' ? null : pp.status === 'REVOKED' ? 'policy_revoked' : 'policy_not_in_force';
    const ap = await this.prisma.automationPolicy.findUnique({ where: { id }, select: { status: true, pausedAt: true } });
    if (ap) return ap.status === 'REVOKED' ? 'policy_revoked' : ap.status !== 'ACTIVE' || ap.pausedAt ? 'policy_not_in_force' : null;
    // 0.266 (§269): a remediation rule's plan is delivered only while the rule is ACTIVE and live; revoked, expired or back to a dry run, nothing more reaches a device.
    const rr = await this.prisma.autoRemediationRule.findUnique({ where: { id }, select: { status: true, mode: true } });
    if (rr) return rr.status === 'REVOKED' ? 'policy_revoked' : rr.status !== 'ACTIVE' || rr.mode !== 'live' ? 'policy_not_in_force' : null;
    // 0.317 (§328): a third-party update policy's plan is delivered only while that revision is ACTIVE and not revoked here.
    const tp = await this.prisma.thirdPartySignedPolicy.findUnique({ where: { id }, select: { status: true, revokedAt: true } });
    if (tp) return tp.revokedAt || tp.status === 'REVOKED' ? 'policy_revoked' : tp.status !== 'ACTIVE' ? 'policy_not_in_force' : null;
    return 'policy_not_in_force';
  }

  /** Everything that could have changed for this computer between approval and its first delivery. */
  private async dispatchBlock(j: ActionJob, endpointId: string): Promise<string | null> {
    if (await this.revokedSinceSigning(j)) return 'revoked';
    const policy = await this.policyNotInForce(j);
    if (policy) return policy;
    const ep = await this.endpointFor(endpointId);
    if (!ep || !ep.customerId || ep.customerId !== j.customerId || ep.status === 'ARCHIVED' || !ep.customer?.isActive || ep.customer.isArchived) return 'computer_no_longer_in_business';
    const plan = j.plan as unknown as Plan;
    const t = plan.targets.find((x) => x.endpointId === endpointId);
    if (!t) return 'computer_not_in_plan';
    if (bindingDigest(ep.rustdeskNode) !== t.deviceSecretSha256 || (ep.rustdeskNode?.rustdeskId ?? '') !== t.rustdeskId) return 'device_identity_changed';
    // 0.256 (§258): a headless computer's management ID is part of its identity too.
    if (t.managementId !== undefined && ep.rustdeskNode?.managementId !== t.managementId) return 'device_identity_changed';
    if (ep.deviceClass !== t.deviceClass) return 'device_class_changed';
    const live = await this.actors.contextFor(j.requestedById, ep.tenantId ?? '', j.customerId);
    if (!live || (live.businessId !== j.customerId && !live.isPlatformAdmin)) return 'requester_no_longer_authorized';
    if (!(await this.acl.canReachEndpoint(live, ep))) return 'requester_no_longer_authorized';
    const d = await this.policy.evaluateAction(live, ep, plan.policy.risk);
    if (!d.ok) return d.reason === 'identity_paused' ? 'requester_paused' : d.reason === 'protected_device_class' ? 'protected_device_class' : d.reason === 'contained' ? 'contained' : 'requester_no_longer_authorized';
    if (!this.mayRead(live, catalogEntry(j.actionId, j.actionVersion), [ep.id])) return 'requester_lost_capability';
    if (plan.targets.length === 1) {
      const admitted = await this.abuse.admit({ identity: `user:${j.requestedById}`, tier: d.tier, kind: 'WRITE', endpointId: ep.id, customerId: ep.customerId, entryPoint: j.via === 'clientst0r' ? 'integration' : 'ui' });
      if (!admitted.ok) return admitted.reason;
    }
    return null;
  }

  /** Results the agent reported on an authenticated heartbeat. Returns the ids to acknowledge. */
  async recordResults(endpointId: string, raw: unknown): Promise<string[]> {
    if (!Array.isArray(raw)) return [];
    const acks: string[] = [];
    for (const item of raw.slice(0, 10)) {
      // 0.250 (§251): a removal's starting report is recorded, never a result.
      const start = AgentRemovalStart.safeParse(item);
      if (start.success) {
        if (await this.recordRemovalStart(endpointId, start.data)) acks.push(start.data.jobId);
        continue;
      }
      const p = AgentResult.safeParse(item);
      if (!p.success) continue;
      const r = p.data;
      // Never another computer's result — and no ack, so it is not hidden either.
      const t = await this.prisma.actionTarget.findUnique({ where: { jobId_endpointId: { jobId: r.jobId, endpointId } }, include: { job: { select: { actionId: true, plan: true, notAfter: true, tenantId: true, customerId: true } } } });
      if (!t) continue;
      // 0.268 (§271): a local administrator escrow only from its own action;
      // stored (sealed) before anything else, and the ciphertext never kept
      // in the result. If it cannot be stored, nothing is acknowledged.
      let escrowRef: Awaited<ReturnType<NonNullable<ActionsService['localAdminHook']>>> = null;
      if (r.localAdmin && t.job.actionId !== LOCAL_ADMIN_ROTATE.id) r.localAdmin = undefined;
      if (r.localAdmin && t.result === null && ['DISPATCHED', 'UNKNOWN'].includes(t.status)) {
        if (!this.localAdminHook && r.localAdmin.escrow) continue;
        try { escrowRef = this.localAdminHook ? await this.localAdminHook(r.jobId, endpointId, r) : null; } catch (e) { this.log.warn(`local administrator escrow for ${r.jobId}/${endpointId} not stored, not acknowledged: ${(e as Error).message}`); continue; }
      }
      // 0.309 (§313): the same for linux.rustdesk.rotate's escrow.
      let rdRef: Awaited<ReturnType<NonNullable<ActionsService['rustdeskHook']>>> = null;
      // 0.315.1 (§325): and for linux.rustdesk.reinstall's.
      if (r.rustdesk && t.job.actionId !== LINUX_RUSTDESK_ROTATE.id && t.job.actionId !== LINUX_RUSTDESK_REINSTALL.id) r.rustdesk = undefined;
      if (r.rustdesk && t.result === null && ['DISPATCHED', 'UNKNOWN'].includes(t.status)) {
        if (!this.rustdeskHook && r.rustdesk.escrow) continue;
        try { rdRef = this.rustdeskHook ? await this.rustdeskHook(r.jobId, endpointId, r) : null; } catch (e) { this.log.warn(`RustDesk escrow for ${r.jobId}/${endpointId} not stored, not acknowledged: ${(e as Error).message}`); continue; }
      }
      acks.push(r.jobId);
      if (t.result !== null || !['DISPATCHED', 'UNKNOWN'].includes(t.status)) continue;
      // Collected text only for the action that collects it, redacted again
      // here (the agent's redaction is not trusted) and capped.
      if (r.logs) r.logs = t.job.actionId === 'windows.logs.collect' ? sanitizeLogs(r.logs) : undefined;
      // 0.256: health facts only from the Linux health check.
      if (r.linuxHealth && t.job.actionId !== LINUX_HEALTH_CHECK.id) r.linuxHealth = undefined;
      // 0.259: package facts only from the Linux package actions.
      // 0.315 (pm.linux-new-package-install): and from linux.software.*, kept on the job only.
      if (r.linuxPackages && !isLinuxPackageAction(t.job.actionId) && !isLinuxSoftwareAction(t.job.actionId)) r.linuxPackages = undefined;
      // 0.275: Proxmox facts only from the Proxmox actions.
      if (r.pve && !t.job.actionId.startsWith('linux.pve.')) r.pve = undefined;
      // A restart report only from an update plan whose signed rule allowed one.
      const planReboot = (t.job.plan as unknown as Plan | null)?.params?.reboot;
      if (r.restart && !(t.job.actionId === UPDATE_INSTALL.id && planReboot === 'if_required_in_window')) r.restart = undefined;
      // 0.34: a script's output only for a script run, redacted again here,
      // and stored apart (ScriptRunOutput, 90 days); the result keeps a summary.
      const script = r.script && isScriptRunAction(t.job.actionId) ? r.script : null;
      const stored = { ...r, script: script ? scriptSummary(script) : undefined };
      // 0.268 (§271): the escrow's hash and commitment only; the ciphertext is stored sealed apart.
      if (r.localAdmin) (stored as { localAdmin?: unknown }).localAdmin = { ...r.localAdmin, escrow: escrowRef ?? undefined };
      if (r.rustdesk) (stored as { rustdesk?: unknown }).rustdesk = { set: r.rustdesk.set, escrow: rdRef ?? undefined, ...(r.rustdesk.installed ? { installed: r.rustdesk.installed } : {}) };
      // 0.288 (§295): the result and its ACTION_RESULT row are one
      // transaction. A row that cannot be written leaves the result
      // unrecorded and unacknowledged, so the agent sends it again; a
      // result already recorded is acknowledged with no second row.
      let u: { count: number };
      try {
        u = await this.prisma.$transaction(async (tx) => {
          const w = await tx.actionTarget.updateMany({
            where: { id: t.id, status: { in: ['DISPATCHED', 'UNKNOWN'] }, result: { equals: Prisma.DbNull } },
            data: { status: STATUS_FOR[r.outcome], outcome: r.outcome, statusReason: r.reason ?? null, result: stored as unknown as Prisma.InputJsonValue, resultAt: new Date() },
          });
          if (w.count) {
            await tx.activityLog.create({ data: this.audit.entry({ tenantId: t.job.tenantId ?? undefined, customerId: t.job.customerId, action: 'ACTION_RESULT', resource: 'action_job', resourceId: r.jobId, meta: { endpointId, outcome: r.outcome, reason: r.reason ?? null, observed: r.observed ?? null, restart: r.restart ?? null, ...(r.observed?.sessionOverride === 'true' ? { sessionOverride: true, remoteSessions: r.observed.remoteSessions ?? null } : {}), updates: r.updates?.map((x) => `${x.kb ?? x.updateId}:${x.state}`) ?? null, logs: r.logs?.map((x) => `${x.source}:${x.text.length}${x.truncated ? '+' : ''}`) ?? null, script: script ? { exitCode: script.exitCode, timedOut: script.timedOut, contentSha256: script.contentSha256, stdoutBytes: script.stdoutBytes, stderrBytes: script.stderrBytes } : null } }) });
          }
          return w;
        });
      } catch (e) {
        acks.pop();
        this.log.warn(`result for ${r.jobId}/${endpointId} not recorded, not acknowledged: ${(e as Error).message}`);
        continue;
      }
      if (u.count && r.restart?.state === 'scheduled' && r.restart.scheduledFor) {
        // The canary's proof is a scan after the restart: ask for one once the
        // restart is due (patchScanDue waits until then), never later than
        // the plan's window allows the restart to have been.
        const at = new Date(Date.parse(r.restart.scheduledFor) + 2 * 60_000);
        if (at.getTime() > Date.now() - 3_600_000 && at.getTime() <= t.job.notAfter.getTime() + 2 * 60_000) {
          await this.prisma.endpoint.update({ where: { id: endpointId }, data: { patchScanRequestedAt: at } });
        }
      }
      // 0.52: a restart scheduled on its own (the Patches tab's "Schedule
      // restart" after an install that needs one). The update list changes
      // only after it, so ask for a scan due just after it, as above. Only a
      // read is requested; a restart the agent skipped (an open session)
      // reports not_executed and asks for nothing.
      const rebootAt = t.job.actionId === REBOOT_SCHEDULE.id && r.outcome === 'succeeded' ? Date.parse(r.observed?.scheduledFor ?? '') : NaN;
      if (u.count && Number.isFinite(rebootAt) && rebootAt > Date.now() - 3_600_000 && rebootAt < Date.now() + 25 * 3_600_000) {
        await this.prisma.endpoint.update({ where: { id: endpointId }, data: { patchScanRequestedAt: new Date(rebootAt + 2 * 60_000) } });
      }
      if (u.count && script) {
        const o = sanitizeScriptOutput(script);
        const job = await this.prisma.actionJob.findUnique({ where: { id: r.jobId }, select: { customerId: true, params: true } });
        await this.prisma.scriptRunOutput.create({ data: {
          targetId: t.id, jobId: r.jobId, endpointId, customerId: job!.customerId, scriptVersionId: String((job!.params as { scriptVersionId?: unknown }).scriptVersionId ?? ''), contentSha256: script.contentSha256,
          exitCode: o.exitCode, timedOut: o.timedOut, durationMs: o.durationMs, stdout: o.stdout.text, stderr: o.stderr.text,
          stdoutBytes: o.stdoutBytes, stderrBytes: o.stderrBytes, stdoutTruncated: o.stdout.truncated, stderrTruncated: o.stderr.truncated,
        } }).catch((e) => this.log.warn(`script output for ${r.jobId}/${endpointId} not stored: ${(e as Error).message}`));
      }
      if (u.count && isLinuxPackageAction(t.job.actionId) && this.linuxPackagesHook) {
        await this.linuxPackagesHook(r.jobId, endpointId, r).catch((e) => this.log.warn(`linux package result for ${r.jobId}/${endpointId} not recorded: ${(e as Error).message}`));
      }
      if (u.count) await this.rollup(r.jobId);
    }
    return acks;
  }

  /**
   * 0.250 (§251): record that this computer is starting to remove its agent
   * for this job, with what it said it will remove. True when it is (or
   * already was) recorded, so the heartbeat acknowledges it and the agent
   * goes ahead; false acknowledges nothing and the agent removes nothing.
   * The record and its audit row land together or not at all.
   */
  async recordRemovalStart(endpointId: string, r: z.infer<typeof AgentRemovalStart>): Promise<boolean> {
    const t = await this.prisma.actionTarget.findUnique({ where: { jobId_endpointId: { jobId: r.jobId, endpointId } }, include: { job: { select: { actionId: true, tenantId: true, customerId: true } } } });
    if (!t || t.job.actionId !== AGENT_REMOVE.id) return false;
    if (t.removalStartedAt) return true;
    if (t.result !== null || t.status !== 'DISPATCHED') return false;
    const now = new Date();
    const plan = (r.observed ?? {}) as Prisma.InputJsonValue;
    try {
      return await this.prisma.$transaction(async (tx) => {
        const u = await tx.actionTarget.updateMany({ where: { id: t.id, status: 'DISPATCHED', result: { equals: Prisma.DbNull }, removalStartedAt: null }, data: { removalStartedAt: now, removalPlan: plan, statusReason: 'removal started; waiting for the agent\'s last report' } });
        if (!u.count) return false;
        await tx.activityLog.create({ data: this.audit.entry({ tenantId: t.job.tenantId ?? undefined, customerId: t.job.customerId, action: 'ACTION_RESULT', resource: 'action_job', resourceId: r.jobId, meta: { endpointId, outcome: 'removal_started', plan: r.observed ?? null, final: false } }) });
        return true;
      });
    } catch (e) {
      this.log.warn(`removal start for ${r.jobId} not recorded: ${(e as Error).message}`);
      return false;
    }
  }

  /**
   * 0.250 (§251): the agent's last report named this approved removal. The
   * outcome is what that report says (failed items make it partial), and it
   * is recorded only for a removal this computer said it was starting.
   * Returns whether it matched; the caller writes AGENT_REMOVED_AT_DEVICE
   * either way, in the same transaction (tx).
   */
  async recordRemovalReport(tx: Prisma.TransactionClient, endpointId: string, rep: RemovalReport): Promise<{ matched: boolean; jobId: string }> {
    const t = await tx.actionTarget.findUnique({ where: { jobId_endpointId: { jobId: rep.jobId, endpointId } }, include: { job: { select: { actionId: true } } } });
    if (!t || t.job.actionId !== AGENT_REMOVE.id || !t.removalStartedAt || t.result !== null || t.reconciledAt) return { matched: false, jobId: rep.jobId };
    const outcome = rep.failed > 0 ? 'partial' : 'succeeded';
    const result = {
      jobId: rep.jobId, outcome, ...(rep.failed > 0 ? { reason: 'removal_incomplete' } : {}),
      detail: rep.failed > 0 ? `the agent's last report: ${rep.failed} item(s) could not be removed` : 'the agent\'s last report: it removed itself',
      observed: { rustdesk: rep.rustdesk, leftovers: String(rep.leftovers), failed: String(rep.failed), via: 'last_report' },
    };
    const u = await tx.actionTarget.updateMany({
      where: { id: t.id, status: { in: ['DISPATCHED', 'UNKNOWN'] }, result: { equals: Prisma.DbNull }, reconciledAt: null },
      data: { status: STATUS_FOR[outcome], outcome, statusReason: result.reason ?? null, result: result as unknown as Prisma.InputJsonValue, resultAt: new Date() },
    });
    return { matched: u.count > 0, jobId: rep.jobId };
  }

  /**
   * 0.250 (§251): POST /enrollment/agent-removed naming an approved removal,
   * after the device secret was checked (EnrollmentService.agentRemoved).
   * The AGENT_REMOVED_AT_DEVICE row the command's report writes, with the
   * job named, and when this computer had said it was starting that job,
   * its outcome and an ACTION_RESULT row, and (0.303) the device secret the
   * report came with retired: all in one transaction, or 503
   * AUDIT_UNAVAILABLE and nothing recorded, so the agent is never told a
   * record exists that does not.
   */
  async recordRemovalFromDevice(
    dev: { endpointId: string; tenantId: string | null },
    ep: { customerId: string | null; hostname: string | null } | null,
    dto: { rustdeskId: string; operator: string | null; rustdesk: RemovalReport['rustdesk']; leftovers: number; failed: number; jobId: string },
    secretHash: string,
  ): Promise<{ recorded: true; jobMatched: boolean }> {
    let matched: boolean;
    try {
      matched = await this.prisma.$transaction(async (tx) => {
        const m = await this.recordRemovalReport(tx, dev.endpointId, { jobId: dto.jobId, rustdesk: dto.rustdesk, leftovers: dto.leftovers, failed: dto.failed });
        await tx.activityLog.create({ data: this.audit.entry({
          tenantId: dev.tenantId ?? undefined, customerId: ep?.customerId ?? undefined,
          action: 'AGENT_REMOVED_AT_DEVICE', resource: 'endpoint', resourceId: dev.endpointId,
          meta: { rustdeskId: dto.rustdeskId, hostname: ep?.hostname ?? null, reportedBy: 'device', operator: dto.operator, rustdesk: dto.rustdesk, leftovers: dto.leftovers, failed: dto.failed, jobId: dto.jobId, via: 'approved_action', jobMatched: m.matched },
        }) });
        // 0.303 (§236, the owner's decision of 2026-12-27): the secret the report came with is retired with it.
        await retireRemovedSecret(tx, dev.endpointId, secretHash);
        if (m.matched) {
          await tx.activityLog.create({ data: this.audit.entry({
            tenantId: dev.tenantId ?? undefined, customerId: ep?.customerId ?? undefined, action: 'ACTION_RESULT', resource: 'action_job', resourceId: dto.jobId,
            meta: { endpointId: dev.endpointId, outcome: dto.failed > 0 ? 'partial' : 'succeeded', via: 'last_report', rustdesk: dto.rustdesk, leftovers: dto.leftovers, failed: dto.failed, final: true },
          }) });
        }
        return m.matched;
      });
    } catch (e) {
      this.log.error(`agent-removed for job ${dto.jobId} not recorded: ${(e as Error).message}`);
      throw new ServiceUnavailableException({ code: 'AUDIT_UNAVAILABLE', message: 'This was not done: the audit log could not be written. Try again shortly.' });
    }
    if (matched) await this.rollup(dto.jobId);
    return { recorded: true, jobMatched: matched };
  }

  /**
   * 0.250 (§251): a removal whose computer said it was starting and then
   * sent no last report within AGENT_REMOVE_SILENCE_MINUTES is recorded as
   * unknown, never as removed; one that never even said it was starting is
   * unknown after the action's own deadline (an agent that stops
   * heartbeating gets no heartbeat-time deadline). Run every minute with the
   * stale sweep, and before the device page reads it.
   */
  async sweepSilentRemovals(now = new Date(), endpointId?: string): Promise<number> {
    const startedBefore = new Date(now.getTime() - AGENT_REMOVE_SILENCE_MINUTES * 60_000);
    const dispatchedBefore = new Date(now.getTime() - AGENT_REMOVE.resultDeadlineMinutes * 60_000);
    const rows = await this.prisma.actionTarget.findMany({
      where: {
        ...(endpointId ? { endpointId } : {}), status: 'DISPATCHED', result: { equals: Prisma.DbNull }, job: { actionId: AGENT_REMOVE.id },
        OR: [{ removalStartedAt: { lt: startedBefore } }, { removalStartedAt: null, dispatchedAt: { lt: dispatchedBefore } }],
      },
      select: { id: true, jobId: true, removalStartedAt: true }, take: 100,
    });
    let n = 0;
    for (const t of rows) {
      const reason = t.removalStartedAt ? REMOVAL_SILENT_REASON : `no result from the computer within ${AGENT_REMOVE.resultDeadlineMinutes} minutes; it never said it was starting the removal`;
      const u = await this.prisma.actionTarget.updateMany({ where: { id: t.id, status: 'DISPATCHED', result: { equals: Prisma.DbNull } }, data: { status: 'UNKNOWN', statusReason: reason } });
      if (u.count) { n++; await this.rollup(t.jobId, now); }
    }
    return n;
  }
}

/** A run's stored output as the portal shows it; pruned after 90 days. */
function scriptOutputView(o: { exitCode: number | null; timedOut: boolean; durationMs: number | null; stdout: string; stderr: string; stdoutBytes: number; stderrBytes: number; stdoutTruncated: boolean; stderrTruncated: boolean; createdAt: Date } | undefined, resultAt: Date | null) {
  if (!o) return resultAt ? { pruned: true } : null;
  return { exitCode: o.exitCode, timedOut: o.timedOut, durationMs: o.durationMs, stdout: o.stdout, stderr: o.stderr, stdoutBytes: o.stdoutBytes, stderrBytes: o.stderrBytes, stdoutTruncated: o.stdoutTruncated, stderrTruncated: o.stderrTruncated, recordedAt: o.createdAt };
}
