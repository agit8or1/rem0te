import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { AccessPolicyService } from '../security-controls/access-policy.service';
import { assertFresh } from '../security-controls/review';
import { ActionsService } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { UNINSTALL_KB_RE, UPDATE_UNINSTALL, UPDATE_UNINSTALL_REFUSALS, UPDATE_UNINSTALL_UNPROVEN } from '../actions/catalog';
import { Posture } from '../patching/posture';
import { assertAssigned } from '../common/unassigned';
import { isWindowsPlatform } from '../common/platform';

/**
 * Uninstalling an installed Windows update (0.252, §253, pm.update-rollback):
 * windows.update.uninstall@1, from the device's Patches tab, where its
 * update history is shown.
 *
 * The request is a plan like any other, made only by ActionsService.createPlan
 * (access, readiness, containment, one at a time) and signed only by the
 * approval signer after two distinct approvers. It is not requested in
 * direct mode (said here as a reason; the agent refuses a direct plan too).
 * A fresh confirmation is asked when the confirm policy asks for
 * update.uninstall (off by default).
 *
 * What is offered comes from the device's own Windows Update history: a KB
 * whose latest entry there is a successful install. That is a list to pick
 * from, not a decision: the device decides from its servicing stack whether
 * Windows allows the update to be removed, and refuses it otherwise.
 * Updates that are not Windows servicing packages at all (Defender
 * definitions, the Malicious Software Removal Tool, Office) are shown with
 * that reason and no button.
 */

const Dto = z.object({
  kb: z.string().regex(UNINSTALL_KB_RE),
  reason: z.string().trim().min(3).max(500),
  windowHours: z.number().int().min(1).max(8).default(2),
}).strict();

/** Titles of updates that are not Windows servicing packages: the device would only refuse them (not_found). */
const NOT_SERVICING: { re: RegExp; why: string }[] = [
  { re: /security intelligence update|defender antivirus|antimalware platform/i, why: 'A Microsoft Defender definition or platform update is not a Windows servicing package; Defender replaces it itself and it is not uninstalled.' },
  { re: /malicious software removal tool/i, why: 'The Malicious Software Removal Tool is not installed as a Windows package; there is nothing to uninstall.' },
  { re: /\b(microsoft (office|365)|outlook|excel|word|onenote|visio|project)\b/i, why: 'An Office update is not a Windows servicing package; this action cannot remove it.' },
];

type Ep = NonNullable<Awaited<ReturnType<ActionsService['endpointFor']>>>;
export interface UninstallAvailability { offered: boolean; possible: boolean; reason: string | null; fix: string | null }

export interface InstalledUpdate { kb: string; title: string; installedAt: string | null; removable: boolean; why: string | null }

/** The KBs whose latest Windows Update history entry is a successful install, newest first. */
export function installedFromHistory(history: Posture['history']): InstalledUpdate[] {
  const latest = new Map<string, Posture['history'][number]>();
  for (const h of history) {
    if (!h.kb || !UNINSTALL_KB_RE.test(h.kb)) continue;
    const prev = latest.get(h.kb);
    if (!prev || (Date.parse(h.date) || 0) > (Date.parse(prev.date) || 0)) latest.set(h.kb, h);
  }
  const out: InstalledUpdate[] = [];
  for (const [kb, h] of latest) {
    if (h.operation !== 'install' || (h.result !== 'succeeded' && h.result !== 'succeeded_with_errors')) continue;
    const not = NOT_SERVICING.find((n) => n.re.test(h.title));
    out.push({ kb, title: h.title, installedAt: h.date || null, removable: !not, why: not?.why ?? null });
  }
  return out.sort((a, b) => (Date.parse(b.installedAt ?? '') || 0) - (Date.parse(a.installedAt ?? '') || 0));
}

@Injectable()
export class UpdateUninstallService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly policy: AccessPolicyService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
  ) {}

  private async endpoint(actor: ActorContext, endpointId: string): Promise<Ep> {
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.actions.endpointFor(endpointId);
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    return ep;
  }

  private async installed(endpointId: string): Promise<InstalledUpdate[]> {
    const inv = await this.prisma.endpointInventory.findUnique({ where: { endpointId }, select: { patchPosture: true } });
    const p = Posture.safeParse(inv?.patchPosture);
    return p.success ? installedFromHistory(p.data.history) : [];
  }

  /** Whether this person can ask for it on this device now, and why not. createPlan checks all of it again. */
  async availability(actor: ActorContext, ep: Ep, approval: 'direct' | 'signed' | null): Promise<UninstallAvailability> {
    const full = await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { platform: true, isOnline: true } });
    // Not drawn: a device that is not Windows, or someone whose access has no higher-risk requests on it.
    if (!isWindowsPlatform(full?.platform)) return { offered: false, possible: false, reason: null, fix: null };
    const d = await this.policy.evaluateAction(actor, ep, 'high');
    if (!d.ok && d.reason === 'action_not_granted') return { offered: false, possible: false, reason: null, fix: null };
    const no = (reason: string, fix: string | null = null): UninstallAvailability => ({ offered: true, possible: false, reason, fix });
    if (!d.ok) return no(d.message);
    const notReady = this.actions.readiness(ep, `${UPDATE_UNINSTALL.id}@${UPDATE_UNINSTALL.version}`);
    if (notReady) return no(notReady, /does not report support/i.test(notReady) ? 'Update it to a signed agent build from 0.252.' : /legacy agent/i.test(notReady) ? 'Switch this device to the signed channel first.' : null);
    if (!full?.isOnline) return no('The device is offline. A plan is only delivered while it checks in.', 'Wait until it is online.');
    if (!this.signer.configured()) return no('The approval signer is not set up on this server, so nothing can be approved.', 'Install the approval signer and set APPROVAL_SIGNER_INTERNAL_URL (Patching setup, steps 3–5).');
    if (approval === 'direct') return no('This customer is in direct mode on the approval signer. Uninstalling an update always needs two approvers, so it is not requested in direct mode.', 'Ask the signer\'s operator to put this customer in signed mode.');
    const blocking = await this.actions.blocking(ep.id, UPDATE_UNINSTALL.id);
    if (blocking) return no(blocking.status === 'UNKNOWN' ? 'An earlier update uninstall on this device has an uncertain outcome.' : `An update uninstall on this device is still ${blocking.status.toLowerCase().replace(/_/g, ' ')}.`, blocking.status === 'UNKNOWN' ? 'Check the device and reconcile it on the Actions tab first.' : 'Wait for it to finish, or cancel it on the Actions tab.');
    return { offered: true, possible: true, reason: null, fix: null };
  }

  /** What the Patches tab needs: whether to draw the control, whether it works now, the installed updates and each one's latest uninstall. */
  async overview(actor: ActorContext, endpointId: string) {
    const ep = await this.endpoint(actor, endpointId);
    const approval = await this.actions.approvalModeFor(actor, endpointId);
    const avail = await this.availability(actor, ep, approval);
    const targets = await this.prisma.actionTarget.findMany({
      where: { endpointId, job: { actionId: UPDATE_UNINSTALL.id } }, orderBy: { createdAt: 'desc' }, take: 50,
      select: { jobId: true, status: true, statusReason: true, outcome: true, result: true, resultAt: true, createdAt: true, reconciledAt: true, job: { select: { status: true, params: true } } },
    });
    const latest = new Map<string, (typeof targets)[number]>();
    for (const t of targets) {
      const kb = (t.job.params as { kb?: unknown } | null)?.kb;
      if (typeof kb === 'string' && !latest.has(kb)) latest.set(kb, t);
    }
    if (!avail.offered && latest.size === 0) return { ...avail, approval: null, updates: [], jobs: [] };
    const view = (t: (typeof targets)[number]) => {
      const r = (t.result ?? null) as { reason?: string; detail?: string; observed?: Record<string, string> } | null;
      return {
        jobId: t.jobId, jobStatus: t.job.status, status: t.status, outcome: t.outcome, reason: r?.reason ?? t.statusReason ?? null,
        detail: r?.detail ?? null, explanation: r?.reason ? UPDATE_UNINSTALL_REFUSALS[r.reason] ?? null : null,
        at: t.resultAt ?? t.createdAt, reconciledAt: t.reconciledAt,
      };
    };
    const installed = await this.installed(endpointId);
    return {
      ...avail, approval,
      action: { title: UPDATE_UNINSTALL.title, warnings: UPDATE_UNINSTALL.warnings, acknowledge: UPDATE_UNINSTALL.acknowledge, doesNotProve: UPDATE_UNINSTALL.doesNotProve },
      unproven: UPDATE_UNINSTALL_UNPROVEN,
      updates: avail.offered ? installed.map((u) => ({ ...u, latest: latest.has(u.kb) ? view(latest.get(u.kb)!) : null })) : [],
      // Every KB asked for here, including ones no longer in the history (removed, or the history moved on).
      jobs: [...latest.entries()].map(([kb, t]) => ({ kb, ...view(t) })),
    };
  }

  /**
   * Ask for the uninstall. A fresh confirmation when the confirm policy asks
   * for update.uninstall, then that the KB is one this device's history shows
   * installed, then createPlan's own checks, which the signer and the agent
   * make again.
   */
  async request(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    // Scope first: a device this person cannot see is the same 404 whatever the body.
    const ep = await this.endpoint(actor, endpointId);
    const p = Dto.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: p.error.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
    assertFresh(freshMethod, { action: 'update.uninstall', message: 'Confirm it is you to ask for this update to be uninstalled from the device. Its security fixes are removed with it.' });
    const approval = await this.actions.approvalModeFor(actor, endpointId);
    const st = await this.availability(actor, ep, approval);
    if (!st.offered) throw new ForbiddenException({ code: 'ACTION_NOT_GRANTED', message: 'Uninstalling an update is not available to you on this device: it needs a Windows device and permission to request higher-risk actions on it.' });
    if (!st.possible) throw new ConflictException({ code: 'UPDATE_UNINSTALL_NOT_POSSIBLE', message: st.reason ?? 'Uninstalling an update is not available for this device.', fix: st.fix });
    const u = (await this.installed(endpointId)).find((x) => x.kb === p.data.kb);
    if (!u) throw new ConflictException({ code: 'UPDATE_NOT_INSTALLED', message: `${p.data.kb} is not an installed update in this device's latest Windows Update history. Scan the device, and ask again if it is listed.` });
    if (!u.removable) throw new ConflictException({ code: 'UPDATE_NOT_REMOVABLE', message: u.why ?? 'This update is not a Windows servicing package.' });
    const job = await this.actions.createPlan(actor, {
      action: UPDATE_UNINSTALL, endpointIds: [endpointId], params: { kb: p.data.kb },
      reason: p.data.reason, startsInMinutes: 0, windowHours: p.data.windowHours, freshMethod,
    });
    return { job: await this.actions.view(job, actor) };
  }
}
