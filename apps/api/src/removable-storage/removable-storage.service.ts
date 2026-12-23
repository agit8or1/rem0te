import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { AccessPolicyService } from '../security-controls/access-policy.service';
import { assertFresh } from '../security-controls/review';
import { ActionsService } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { REMOVABLE_STORAGE, REMOVABLE_STORAGE_REFUSALS, REMOVABLE_STORAGE_UNPROVEN, STORAGE_CLASSES, STORAGE_CLASS_INFO, STORAGE_MODES } from '../actions/catalog';
import { DEFAULT_FRESHNESS_MS, deviceControlReport } from '../security-center/controls';
import { SecurityPoliciesService } from '../security-center/security-policies.service';
import { assertAssigned } from '../common/unassigned';
import { isWindowsPlatform } from '../common/platform';
import { appliedRun, restoreParams, storageView, type AppliedRun } from './removable-storage';

/**
 * Removable storage (0.267, §270, sec.removable-storage):
 * windows.storage.removable@1, from the device's Security tab.
 *
 * The request is a plan like any other, made only by ActionsService.createPlan
 * (access, readiness, containment and the actions pause, one at a time) and
 * signed only by the approval signer after two distinct approvers. It is not
 * requested in direct mode (said here as a reason; the agent refuses a direct
 * plan too). A fresh confirmation is asked when the confirm policy asks for
 * storage.removable (off by default).
 *
 * The device decides, from its own registry, whether it may write: it refuses
 * where an MDM or Group Policy sets removable-storage policy, or a value was
 * set by anything but Rem0te, and succeeds only when every value reads back as
 * written. Here, a request is refused before any plan where the newest report
 * already shows an MDM setting it. A restore names exactly the values a
 * recorded run read before it wrote; nothing else can be restored.
 *
 * A security policy may require one mode (controls.ts, policy only). The
 * device page shows it and its compliance; applying it is this same request,
 * made by a person. Nothing applies a policy on its own.
 */

const Reason = z.string().trim().min(3).max(500);
const WindowHours = z.number().int().min(1).max(8).default(2);
const Classes = z.array(z.enum(STORAGE_CLASSES)).min(1).max(STORAGE_CLASSES.length);
const SetDto = z.object({ mode: z.enum(STORAGE_MODES), classes: Classes, reason: Reason, windowHours: WindowHours }).strict();
const RestoreDto = z.object({ jobId: z.string().regex(/^[a-f0-9]{32}$/), reason: Reason, windowHours: WindowHours }).strict();

type Ep = NonNullable<Awaited<ReturnType<ActionsService['endpointFor']>>>;
export interface StorageAvailability { offered: boolean; possible: boolean; reason: string | null; fix: string | null }

@Injectable()
export class RemovableStorageService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly policy: AccessPolicyService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
    private readonly securityPolicies: SecurityPoliciesService,
  ) {}

  private async endpoint(actor: ActorContext, endpointId: string): Promise<Ep> {
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.actions.endpointFor(endpointId);
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    return ep;
  }

  /** Whether this person can ask for it on this device now, and why not. createPlan checks all of it again. */
  async availability(actor: ActorContext, ep: Ep, approval: 'direct' | 'signed' | null): Promise<StorageAvailability> {
    const full = await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { platform: true, isOnline: true } });
    // Not drawn: a device that is not Windows, or someone whose access has no higher-risk requests on it.
    if (!isWindowsPlatform(full?.platform)) return { offered: false, possible: false, reason: null, fix: null };
    const d = await this.policy.evaluateAction(actor, ep, 'high');
    if (!d.ok && d.reason === 'action_not_granted') return { offered: false, possible: false, reason: null, fix: null };
    const no = (reason: string, fix: string | null = null): StorageAvailability => ({ offered: true, possible: false, reason, fix });
    if (!d.ok) return no(d.message);
    const notReady = this.actions.readiness(ep, `${REMOVABLE_STORAGE.id}@${REMOVABLE_STORAGE.version}`);
    if (notReady) return no(notReady, /does not report support/i.test(notReady) ? 'Update it to a signed agent build from 0.267.' : /legacy agent/i.test(notReady) ? 'Switch this device to the signed channel first.' : null);
    if (!full?.isOnline) return no('The device is offline. A plan is only delivered while it checks in.', 'Wait until it is online.');
    if (!this.signer.configured()) return no('The approval signer is not set up on this server, so nothing can be approved.', 'Install the approval signer and set APPROVAL_SIGNER_INTERNAL_URL (Patching setup, steps 3–5).');
    if (approval === 'direct') return no('This customer is in direct mode on the approval signer. Changing removable-storage access always needs two approvers, so it is not requested in direct mode.', 'Ask the signer\'s operator to put this customer in signed mode.');
    const blocking = await this.actions.blocking(ep.id, REMOVABLE_STORAGE.id);
    if (blocking) return no(blocking.status === 'UNKNOWN' ? 'An earlier removable-storage change on this device has an uncertain outcome.' : `A removable-storage change on this device is still ${blocking.status.toLowerCase().replace(/_/g, ' ')}.`, blocking.status === 'UNKNOWN' ? 'Check the device and reconcile it on the Actions tab first.' : 'Wait for it to finish, or cancel it on the Actions tab.');
    return { offered: true, possible: true, reason: null, fix: null };
  }

  /** The newest completed security_baseline, the device-control report and its time. */
  private async baseline(endpointId: string) {
    const r = await this.prisma.diagnosticRun.findFirst({
      where: { endpointId, key: 'security_baseline', status: 'COMPLETED', completedAt: { not: null } },
      orderBy: { completedAt: 'desc' }, select: { result: true, completedAt: true },
    });
    return r?.completedAt ? { report: deviceControlReport(r.result), at: r.completedAt.getTime() } : null;
  }

  /** This action's jobs on the device, newest first, and the newest run that applied values. */
  private async runs(endpointId: string) {
    const targets = await this.prisma.actionTarget.findMany({
      where: { endpointId, job: { actionId: REMOVABLE_STORAGE.id } }, orderBy: { createdAt: 'desc' }, take: 20,
      select: { jobId: true, status: true, statusReason: true, outcome: true, result: true, resultAt: true, createdAt: true, reconciledAt: true, job: { select: { status: true, params: true } } },
    });
    let last: AppliedRun | null = null;
    for (const t of targets) {
      const run = t.status === 'SUCCEEDED' ? appliedRun(t.jobId, (t.resultAt ?? t.createdAt).getTime(), t.job.params, t.result) : null;
      if (run && run.changed > 0) { last = run; break; }
    }
    return { targets, last };
  }

  /** What the Security tab needs: whether to draw the control, whether it works now, the state read, the policy's requirement, the restore and the jobs. */
  async overview(actor: ActorContext, endpointId: string, now = Date.now()) {
    const ep = await this.endpoint(actor, endpointId);
    const approval = await this.actions.approvalModeFor(actor, endpointId);
    const avail = await this.availability(actor, ep, approval);
    const { targets, last } = await this.runs(endpointId);
    if (!avail.offered && targets.length === 0) return { ...avail, approval: null, report: null, policy: null, restore: null, jobs: [] };
    const base = await this.baseline(endpointId);
    const report = base
      ? { collected: base.report.reported, checkedAt: new Date(base.at).toISOString(), stale: now - base.at > DEFAULT_FRESHNESS_MS, ...storageView(base.report, base.at, last) }
      : null;
    // A security policy's requirement, only for someone who may see the Security & Compliance Center on this device.
    const policy = this.acl.canOnEndpoint(actor, endpointId, [CAP.SECURITY_VIEW]) ? await this.securityPolicies.storageRequirement(endpointId, now) : null;
    const rp = last ? restoreParams(last) : null;
    return {
      ...avail, approval,
      action: { title: REMOVABLE_STORAGE.title, warnings: REMOVABLE_STORAGE.warnings, acknowledge: REMOVABLE_STORAGE.acknowledge, doesNotProve: REMOVABLE_STORAGE.doesNotProve },
      unproven: REMOVABLE_STORAGE_UNPROVEN,
      classes: STORAGE_CLASSES.map((id) => ({ id, label: STORAGE_CLASS_INFO[id].label })),
      report, policy,
      restore: rp && last ? { jobId: last.jobId, at: new Date(last.at).toISOString(), mode: last.mode, classes: rp.classes, previous: rp.previous } : null,
      jobs: targets.slice(0, 10).map((t) => {
        const r = (t.result ?? null) as { reason?: string; detail?: string } | null;
        const p = (t.job.params ?? {}) as { mode?: unknown; classes?: unknown };
        return {
          jobId: t.jobId, jobStatus: t.job.status, status: t.status, outcome: t.outcome, reason: r?.reason ?? t.statusReason ?? null,
          detail: r?.detail ?? null, explanation: r?.reason ? REMOVABLE_STORAGE_REFUSALS[r.reason] ?? null : null,
          mode: typeof p.mode === 'string' ? p.mode : null, classes: Array.isArray(p.classes) ? p.classes.filter((c): c is string => typeof c === 'string') : [],
          at: t.resultAt ?? t.createdAt, reconciledAt: t.reconciledAt,
        };
      }),
    };
  }

  private async preflight(actor: ActorContext, endpointId: string, freshMethod: string | null) {
    assertFresh(freshMethod, { action: 'storage.removable', message: 'Confirm it is you to ask for removable-storage access to be changed on this device.' });
    const ep = await this.endpoint(actor, endpointId);
    const approval = await this.actions.approvalModeFor(actor, endpointId);
    const st = await this.availability(actor, ep, approval);
    if (!st.offered) throw new ForbiddenException({ code: 'ACTION_NOT_GRANTED', message: 'Changing removable-storage access is not available to you on this device: it needs a Windows device and permission to request higher-risk actions on it.' });
    if (!st.possible) throw new ConflictException({ code: 'REMOVABLE_STORAGE_NOT_POSSIBLE', message: st.reason ?? 'Changing removable-storage access is not available for this device.', fix: st.fix });
    // Refused before any plan where the newest report shows an MDM setting it: never fought.
    const base = await this.baseline(endpointId);
    if (base && storageView(base.report, base.at, null).mdmSets) {
      throw new ConflictException({ code: 'STORAGE_MANAGED_ELSEWHERE', message: REMOVABLE_STORAGE_REFUSALS.mdm_managed });
    }
    return ep;
  }

  /** Ask for a mode (block, read-only, allow) for the chosen classes. */
  async request(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    // Scope first: a device this person cannot see is the same 404 whatever the body.
    await this.endpoint(actor, endpointId);
    const p = SetDto.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: p.error.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
    await this.preflight(actor, endpointId, freshMethod);
    // The catalog's order, each class once: the same rule the device applies.
    const classes = STORAGE_CLASSES.filter((c) => p.data.classes.includes(c));
    if (classes.length !== p.data.classes.length) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'classes: each class once.' });
    const job = await this.actions.createPlan(actor, {
      action: REMOVABLE_STORAGE, endpointIds: [endpointId], params: { mode: p.data.mode, classes },
      reason: p.data.reason, startsInMinutes: 0, windowHours: p.data.windowHours, freshMethod,
    });
    return { job: await this.actions.view(job, actor) };
  }

  /** Put back the values one recorded run read before it wrote: the newest such run only. */
  async restore(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    await this.endpoint(actor, endpointId);
    const p = RestoreDto.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: p.error.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
    await this.preflight(actor, endpointId, freshMethod);
    const { last } = await this.runs(endpointId);
    const params = last && last.jobId === p.data.jobId ? restoreParams(last) : null;
    if (!params) throw new ConflictException({ code: 'NOTHING_TO_RESTORE', message: 'Only the newest change Rem0te made on this device can be restored, and only when it wrote something and its values were read back.' });
    const job = await this.actions.createPlan(actor, {
      action: REMOVABLE_STORAGE, endpointIds: [endpointId], params,
      reason: p.data.reason, startsInMinutes: 0, windowHours: p.data.windowHours, freshMethod,
    });
    return { job: await this.actions.view(job, actor) };
  }
}
