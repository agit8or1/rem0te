import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, technicianGrantAllows, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { AccessPolicyService } from '../security-controls/access-policy.service';
import { assertFresh } from '../security-controls/review';
import { ActionsService } from '../actions/actions.service';
import { SignerClient } from '../actions/signer.client';
import { AGENT_REMOVE, AGENT_REMOVE_SILENCE_MINUTES, AGENT_REMOVE_UNPROVEN } from '../actions/catalog';
import { assertAssigned } from '../common/unassigned';
import { isWindowsPlatform } from '../common/platform';

/**
 * Removing the signed Windows agent from the console (0.250, §251,
 * dm.windows-agent-removal-console): windows.agent.remove@1, from the
 * device page's Agent card.
 *
 * The request is a plan like any other, made only by ActionsService.createPlan
 * (access, readiness, containment, one at a time) and signed only by the
 * approval signer after two distinct approvers; it is refused in direct mode
 * (catalog `neverDirect`). On top of that, the request needs
 * `computers:remove` (the permission that archives a device) and a fresh
 * confirmation when the confirm policy asks for `agent.remove` (off by
 * default, like every key the owner did not set to ask). The agent runs it
 * as SYSTEM from the heartbeat; `rem0te-agent.exe uninstall` at the computer
 * keeps refusing SYSTEM (§236), and the two entries share only the removal.
 *
 * Nothing that cannot work is drawn: a device that is not Windows, or a
 * person without the permission, is not offered the button at all
 * (`offered: false`). Anything else that stops it now is said as a reason.
 */

const Dto = z.object({
  rustdesk: z.enum(['keep', 'remove']),
  reason: z.string().trim().min(3).max(500),
  windowHours: z.number().int().min(1).max(4).default(2),
}).strict();

type Ep = NonNullable<Awaited<ReturnType<ActionsService['endpointFor']>>>;
export interface RemovalAvailability { offered: boolean; possible: boolean; reason: string | null; fix: string | null }

@Injectable()
export class AgentRemovalService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly policy: AccessPolicyService,
    private readonly actions: ActionsService,
    private readonly signer: SignerClient,
  ) {}

  /** May this person remove agents from this device at all: computers:remove, through the grant on this device for a technician. */
  private mayRemove(actor: ActorContext, endpointId: string): boolean {
    if (actor.isPlatformAdmin) return true;
    if (actor.technician) return technicianGrantAllows(actor.technician, CAP.COMPUTERS_REMOVE, endpointId);
    return this.acl.can(actor, CAP.COMPUTERS_REMOVE);
  }

  private async endpoint(actor: ActorContext, endpointId: string): Promise<Ep> {
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.actions.endpointFor(endpointId);
    if (ep) assertAssigned(ep);
    if (!ep?.customerId) throw new NotFoundException('Computer not found');
    return ep;
  }

  /** Whether this person can ask for it on this device now, and why not. createPlan checks all of it again. */
  async availability(actor: ActorContext, ep: Ep, approval: 'direct' | 'signed' | null): Promise<RemovalAvailability> {
    const full = await this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { platform: true, isOnline: true } });
    // Not drawn: a device that is not Windows (no signed agent there), or someone who may not remove agents.
    if (!isWindowsPlatform(full?.platform) || !this.mayRemove(actor, ep.id)) return { offered: false, possible: false, reason: null, fix: null };
    const d = await this.policy.evaluateAction(actor, ep, 'high');
    if (!d.ok && d.reason === 'action_not_granted') return { offered: false, possible: false, reason: null, fix: null };
    const no = (reason: string, fix: string | null = null): RemovalAvailability => ({ offered: true, possible: false, reason, fix });
    if (!d.ok) return no(d.message);
    const notReady = this.actions.readiness(ep, `${AGENT_REMOVE.id}@${AGENT_REMOVE.version}`);
    if (notReady) return no(notReady, /does not report support/i.test(notReady) ? 'Update it to a signed agent build from 0.250.' : /legacy agent/i.test(notReady) ? 'Switch this device to the signed channel first, or remove the standard agent at the device.' : null);
    if (!full?.isOnline) return no('The device is offline. A plan is only delivered while it checks in.', 'Wait until it is online.');
    if (!this.signer.configured()) return no('The approval signer is not set up on this server, so nothing can be approved.', 'Install the approval signer and set APPROVAL_SIGNER_INTERNAL_URL (Patching setup, steps 3–5).');
    if (approval === 'direct') return no('This customer is in direct mode on the approval signer. Removing the agent always needs two approvers, so it is not requested in direct mode.', 'Ask the signer\'s operator to put this customer in signed mode.');
    const blocking = await this.actions.blocking(ep.id, AGENT_REMOVE.id);
    if (blocking) return no(blocking.status === 'UNKNOWN' ? 'An earlier removal on this device has an uncertain outcome.' : `An earlier removal on this device is still ${blocking.status.toLowerCase().replace(/_/g, ' ')}.`, blocking.status === 'UNKNOWN' ? 'Check the device and reconcile it on the Actions tab first.' : 'Wait for it to finish, or cancel it on the Actions tab.');
    return { offered: true, possible: true, reason: null, fix: null };
  }

  /** What the Agent card needs: whether to draw the control, whether it works now, and the latest removal's progress. */
  async overview(actor: ActorContext, endpointId: string) {
    const ep = await this.endpoint(actor, endpointId);
    // A started removal that went silent is said so before it is read.
    await this.actions.sweepSilentRemovals(new Date(), endpointId);
    const approval = await this.actions.approvalModeFor(actor, endpointId);
    const avail = await this.availability(actor, ep, approval);
    const latest = await this.prisma.actionTarget.findFirst({
      where: { endpointId, job: { actionId: AGENT_REMOVE.id } }, orderBy: { createdAt: 'desc' },
      select: { jobId: true, status: true, statusReason: true, outcome: true, result: true, resultAt: true, removalStartedAt: true, removalPlan: true, createdAt: true, reconciledAt: true, job: { select: { status: true, params: true, approvalUrl: true } } },
    });
    // Nothing at all for someone who is not offered it and has no removal to follow.
    if (!avail.offered && !latest) return { ...avail, approval: null, latest: null };
    return {
      ...avail, approval,
      action: { title: AGENT_REMOVE.title, warnings: AGENT_REMOVE.warnings, acknowledge: AGENT_REMOVE.acknowledge, doesNotProve: AGENT_REMOVE.doesNotProve },
      unproven: AGENT_REMOVE_UNPROVEN, silenceMinutes: AGENT_REMOVE_SILENCE_MINUTES,
      latest: latest ? {
        jobId: latest.jobId, jobStatus: latest.job.status, status: latest.status, reason: latest.statusReason, outcome: latest.outcome,
        rustdesk: (latest.job.params as { rustdesk?: string } | null)?.rustdesk ?? null,
        startedAt: latest.removalStartedAt, plan: latest.removalPlan, result: latest.result, at: latest.resultAt ?? latest.createdAt,
        reconciledAt: latest.reconciledAt,
      } : null,
    };
  }

  /**
   * Ask for the removal. The permission, then a fresh confirmation when the
   * confirm policy asks for agent.remove, then createPlan's own checks, which the
   * signer and the agent make again.
   */
  async request(actor: ActorContext, endpointId: string, raw: unknown, freshMethod: string | null) {
    // Scope first: a device this person cannot see is the same 404 whatever the body.
    const ep = await this.endpoint(actor, endpointId);
    const p = Dto.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: p.error.issues.slice(0, 4).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
    if (!this.mayRemove(actor, endpointId)) throw new ForbiddenException({ code: 'ACTION_NOT_GRANTED', message: 'Removing the agent from a device needs the Remove/revoke devices permission (computers:remove) for it.' });
    assertFresh(freshMethod, { action: 'agent.remove', message: 'Confirm it is you to ask for the agent to be removed from this device. Once it runs, nothing in the console can reach the device again.' });
    const approval = await this.actions.approvalModeFor(actor, endpointId);
    const st = await this.availability(actor, ep, approval);
    if (!st.offered) throw new ForbiddenException({ code: 'ACTION_NOT_GRANTED', message: 'Removing the agent is not available to you on this device: it needs a Windows device and permission to request higher-risk actions on it.' });
    if (!st.possible) throw new ConflictException({ code: 'AGENT_REMOVAL_NOT_POSSIBLE', message: st.reason ?? 'Removing the agent is not available for this device.', fix: st.fix });
    const job = await this.actions.createPlan(actor, {
      action: AGENT_REMOVE, endpointIds: [endpointId], params: { rustdesk: p.data.rustdesk },
      reason: p.data.reason, startsInMinutes: 0, windowHours: p.data.windowHours, freshMethod,
    });
    return { job: await this.actions.view(job, actor) };
  }
}
