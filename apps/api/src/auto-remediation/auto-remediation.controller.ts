import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { AutoRemediationService } from './auto-remediation.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Automatic remediation (0.266, §269). Proposing, reading, switching dry run
 * and live, revoking, and a customer's on/off switch. There is no approve
 * route: a rule is approved on the approval signer's own origin, with
 * passkeys, and every plan under it is signed there. Creating a rule, going
 * live and turning a customer on need a fresh sign-in (catalog key
 * automation.policy; actions.direct as well in direct mode); going back to a
 * dry run, turning a customer off and revoking only narrow.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'endpoint', 'owner')
@Controller()
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class AutoRemediationController {
  constructor(private readonly svc: AutoRemediationService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Get('automation/remediation-rules')
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.list(actor, businessId) };
  }

  @StepUp('actions.direct', 'automation.policy')
  @ObjectScope('customer', 'endpoint', 'owner')
  @Post('automation/remediation-rules')
  @RateLimit(10)
  async create(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.create(actor, body, this.freshMethod(req)) };
  }

  @StepUp('automation.policy')
  @ObjectScope('customer', 'owner')
  @Post('automation/remediation-settings')
  @HttpCode(HttpStatus.OK)
  @RateLimit(20)
  async setting(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.setEnabled(actor, body, this.freshMethod(req)) };
  }

  /** The attempts on one alert, by the alert's own visibility. */
  @ObjectScope('filtered')
  @Get('automation/remediation-attempts/alert/:alertId')
  async forAlert(@Actor() actor: ActorContext, @Param('alertId') alertId: string) {
    return { success: true, data: await this.svc.forAlert(actor, alertId) };
  }

  @Get('automation/remediation-rules/:id')
  async detail(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.detail(actor, id) };
  }

  @StepUp('automation.policy')
  @Post('automation/remediation-rules/:id/mode')
  @HttpCode(HttpStatus.OK)
  async mode(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.setMode(actor, id, body, this.freshMethod(req)) };
  }

  @Post('automation/remediation-rules/:id/revoke')
  @HttpCode(HttpStatus.OK)
  async revoke(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.revoke(actor, id, body) };
  }
}
