import { confirmRequired } from '../security-controls/review';
import { Body, Controller, Delete, ForbiddenException, Get, Param, Put, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { ClientUpdatesService, FreshAuthNeeded, type Fresh } from './client-updates.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

const biz = (q: Record<string, unknown>) => (typeof q.businessId === 'string' && q.businessId ? q.businessId : undefined);

/**
 * Scheduled RustDesk client updates (0.32). See ClientUpdatesService for who
 * may do what. Turning a policy on needs fresh authentication; turning it off
 * does not.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered', 'owner')
@Controller('client-updates')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class ClientUpdatesController {
  constructor(private readonly svc: ClientUpdatesService, private readonly stepUp: StepUpService) {}

  /**
   * 0.49: per catalog key — the write may go ahead when the confirm policy
   * has that key off (confirmRequired, which asks until the policy is read),
   * or the request carries a fresh step-up.
   */
  private isFresh(req: Request): Fresh {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    const stepped = !!(u?.sub && this.stepUp.read(req, u.sub, u.iat)?.method);
    return (key) => stepped || !confirmRequired(key);
  }

  /**
   * The service decides whether this write needs fresh authentication (only
   * after it has checked the person may make it at all, so a refusal is never
   * disguised as a step-up prompt). This turns its answer into the standard
   * STEP_UP_REQUIRED refusal, which the console answers with its step-up
   * dialog and a retry; the action names what is being confirmed.
   */
  private async fresh<T>(fn: () => Promise<T>): Promise<T> {
    try { return await fn(); } catch (e) {
      if (e instanceof FreshAuthNeeded) {
        throw new ForbiddenException(e.key === 'agent.autoupdate.business' ? {
          code: 'STEP_UP_REQUIRED', action: 'agent.autoupdate.business',
          message: 'Confirm it is you to continue: turning on automatic agent updates lets the server re-run the installer on this customer’s outdated devices without anyone clicking Update agent.',
        } : {
          code: 'STEP_UP_REQUIRED', action: 'updates.schedule',
          message: 'Confirm it is you to continue: turning on automatic client updates lets the server install software on this customer’s devices without anyone clicking Update.',
        });
      }
      throw e;
    }
  }

  @Get('policy')
  async policy(@Actor() a: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.getPolicy(a, biz(q)) };
  }

  @StepUp('agent.autoupdate.business', 'updates.schedule')
  @Put('policy')
  async putPolicy(@Actor() a: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.fresh(() => this.svc.putPolicy(a, body, this.isFresh(req))) };
  }

  /**
   * 0.46: the business page's "Automatic agent updates" selector — the
   * business policy's agentMode only, never the RustDesk `enabled`. Same
   * people and rules as PUT policy: anything but OFF needs fresh authentication.
   */
  @StepUp('agent.autoupdate.business')
  @Put('policy/agent-mode')
  async putAgentMode(@Actor() a: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.fresh(() => this.svc.putAgentMode(a, body, this.isFresh(req))) };
  }

  @StepUp('updates.schedule')
  @Delete('policy/sites/:siteId')
  async deleteOverride(@Actor() a: ActorContext, @Param('siteId') siteId: string, @Query() q: Record<string, unknown>, @Req() req: Request) {
    return { success: true, data: await this.fresh(() => this.svc.deleteSiteOverride(a, biz(q), siteId, this.isFresh(req))) };
  }

  @Get('computers')
  async computers(@Actor() a: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.computers(a, biz(q)) };
  }

  /** 0.35. Removing a group's policy can hand its computers to an enabled one: fresh authentication. */
  @StepUp('updates.schedule')
  @Delete('policy/groups/:groupId')
  async deleteGroupPolicy(@Actor() a: ActorContext, @Param('groupId') groupId: string, @Query() q: Record<string, unknown>, @Req() req: Request) {
    return { success: true, data: await this.fresh(() => this.svc.deleteGroupPolicy(a, biz(q), groupId, this.isFresh(req))) };
  }

  /** 0.35. The effective policy for one computer and why. Capability: computers:view on that computer (checked in the service). */
  @ObjectScope('endpoint', 'filtered')
  @Get('computers/:endpointId/policy')
  async endpointPolicy(@Actor() a: ActorContext, @Param('endpointId') endpointId: string) {
    return { success: true, data: await this.svc.endpointPolicy(a, endpointId) };
  }
}
