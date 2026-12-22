import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, Post, Put, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { AppControlService } from './app-control.service';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Application control (0.269, §272, sec.application-control): AppLocker on
 * Windows, audit mode by default.
 *
 * Customer routes (Security → Application control) need security:view to
 * read and security:configure with access to the whole customer to change
 * the rule set; the would-have-been-blocked events also need
 * computers:event_logs. Device routes need computers:view on the device; a
 * request also needs security:configure for the whole customer,
 * AccessPolicyService.evaluateAction at high risk, a fresh confirmation when
 * the policy asks (appcontrol.apply / appcontrol.enforce, off by default),
 * and becomes a plan two approvers sign. There is no approve or sign route,
 * and no route that writes anything to a device itself.
 */
@NoStepUp()
@NoSignedApproval()
@Controller()
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class AppControlController {
  constructor(private readonly svc: AppControlService, private readonly stepUp: StepUpService) {}

  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  // ── The customer's rule set ───────────────────────────────────────────────

  @ObjectScope('filtered', 'owner')
  @Get('security/application-control')
  @RequireCapability(CAP.SECURITY_VIEW)
  async overview(@Actor() actor: ActorContext, @Query('customerId') customerId?: string) {
    return { success: true, data: await this.svc.overview(actor, customerId || undefined) };
  }

  @StepUp('appcontrol.rules')
  @ObjectScope('owner')
  @Put('security/application-control/rule-set')
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(10)
  async saveRuleSet(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.saveRuleSet(actor, body, this.fresh(req)) };
  }

  @StepUp('appcontrol.rules')
  @ObjectScope('owner')
  @Post('security/application-control/rules')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async addRule(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.addRule(actor, body, this.fresh(req)) };
  }

  /** An allow rule from a device's would-have-been-blocked event, read again from the device's newest audit. */
  @StepUp('appcontrol.rules')
  @ObjectScope('endpoint', 'owner')
  @Post('security/application-control/rules/from-event')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async ruleFromEvent(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.ruleFromEvent(actor, body, this.fresh(req)) };
  }

  @StepUp('appcontrol.rules')
  @ObjectScope('owner')
  @Delete('security/application-control/rules/:ruleId')
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async removeRule(@Actor() actor: ActorContext, @Param('ruleId') ruleId: string, @Req() req: Request) {
    return { success: true, data: await this.svc.removeRule(actor, ruleId, this.fresh(req)) };
  }

  // ── One device ────────────────────────────────────────────────────────────

  @ObjectScope('endpoint', 'owner')
  @Get('endpoints/:id/application-control')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async device(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.device(actor, id) };
  }

  /** windows.applocker.apply@1: the customer's rule set, every collection AuditOnly. */
  @StepUp('appcontrol.apply', 'actions.direct')
  @SignedApproval('plan')
  @ObjectScope('endpoint', 'owner')
  @Post('endpoints/:id/application-control/apply')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async apply(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.apply(actor, id, body, this.fresh(req)) };
  }

  /** windows.applocker.apply@1 with the enforced run's own policy: back to audit mode. */
  @StepUp('appcontrol.apply', 'actions.direct')
  @SignedApproval('plan')
  @ObjectScope('endpoint', 'owner')
  @Post('endpoints/:id/application-control/audit-mode')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async auditMode(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.auditMode(actor, id, body, this.fresh(req)) };
  }

  /** A person's review of the would-have-been-blocked events, recorded once the audit period is over. */
  @StepUp('appcontrol.enforce')
  @ObjectScope('endpoint', 'owner')
  @Post('endpoints/:id/application-control/review')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async review(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.review(actor, id, body, this.fresh(req)) };
  }

  /** windows.applocker.enforce@1: only after the audit period and a recorded review. */
  @StepUp('appcontrol.enforce', 'actions.direct')
  @SignedApproval('plan')
  @ObjectScope('endpoint', 'owner')
  @Post('endpoints/:id/application-control/enforce')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async enforce(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.enforce(actor, id, body, this.fresh(req)) };
  }
}
