import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { AgentRemovalService } from './agent-removal.service';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Removing the agent from the console (0.250, §251): windows.agent.remove@1.
 * Both routes need computers:view; the request also needs computers:remove,
 * a fresh confirmation when the policy asks (agent.remove) and AccessPolicyService.evaluateAction
 * at high risk, and becomes a plan two approvers sign. There is no approve
 * or sign route, and no route that removes anything itself.
 */
@StepUp('agent.remove', 'actions.direct')
@SignedApproval('plan')
@ObjectScope('endpoint', 'owner')
@Controller()
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class AgentRemovalController {
  constructor(private readonly svc: AgentRemovalService, private readonly stepUp: StepUpService) {}

  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @NoStepUp()
  @NoSignedApproval()
  @Get('endpoints/:id/agent-removal')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async overview(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.overview(actor, id) };
  }

  /** windows.agent.remove@1: ask for the agent to be removed (RustDesk kept or removed). */
  @Post('endpoints/:id/agent-removal')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async request(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.request(actor, id, body, this.fresh(req)) };
  }
}
