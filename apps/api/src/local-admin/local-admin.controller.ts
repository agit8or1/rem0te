import { Body, Controller, Get, Header, HttpCode, HttpStatus, Param, Post, Put, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { CurrentUser } from '../common/decorators/current-user.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import type { JwtPayload } from '../auth/strategies/jwt.strategy';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { LocalAdminService } from './local-admin.service';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Local administrator passwords (0.268, §271, sec.local-admin-passwords).
 * Every device route needs computers:view and the device in the caller's
 * scope. A rotation also needs AccessPolicyService.evaluateAction at high
 * risk and becomes a plan two approvers sign (never direct); a fresh
 * confirmation is asked when the policy asks for localadmin.manage (off by
 * default). A reveal needs computers:local_admin_reveal, a reason, MFA when
 * the person has it, a fresh confirmation when the policy asks for
 * localadmin.reveal (off by default), the rate limit and a daily budget,
 * and is audited before anything is opened. There is no route that sets a
 * password, approves or signs, and none that lists passwords.
 */
@StepUp('localadmin.manage', 'actions.direct')
@SignedApproval('plan')
@ObjectScope('endpoint', 'owner')
@Controller()
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class LocalAdminController {
  constructor(private readonly svc: LocalAdminService, private readonly stepUp: StepUpService) {}

  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @NoStepUp()
  @NoSignedApproval()
  @Get('endpoints/:id/local-admin')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async overview(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.overview(actor, id) };
  }

  /** windows.localadmin.rotate@1 now, with the customer's policy's parameters. */
  @Post('endpoints/:id/local-admin/rotate')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async rotate(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.requestRotation(actor, id, body, this.fresh(req)) };
  }

  /** The escrowed password, once, to a person who holds computers:local_admin_reveal. Never cached. */
  @StepUp('localadmin.reveal')
  @NoSignedApproval()
  @ObjectScope('endpoint')
  @Post('endpoints/:id/local-admin/reveal')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @RequireCapability(CAP.COMPUTERS_LOCAL_ADMIN_REVEAL)
  @RateLimit(5)
  async reveal(@Actor() actor: ActorContext, @CurrentUser() u: JwtPayload, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.reveal(actor, u, id, body, this.fresh(req)) };
  }

  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('customer')
  @Get('businesses/:id/local-admin-policy')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async policy(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.policyView(actor, id) };
  }

  @StepUp('localadmin.manage')
  @NoSignedApproval()
  @ObjectScope('customer')
  @Put('businesses/:id/local-admin-policy')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(10)
  async setPolicy(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.setPolicy(actor, id, body, this.fresh(req)) };
  }
}
