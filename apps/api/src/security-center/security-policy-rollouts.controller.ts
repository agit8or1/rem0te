import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { SecurityPolicyRolloutsService } from './security-policy-rollouts.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Security policy rollouts in audit mode (0.170, sec.policy-rollout, §160;
 * docs/security-policies.md). Reading needs security:view; previewing,
 * proposing and deciding need security:configure, and the service checks the
 * policy's reach again. Proposing, approving and widening may ask to confirm
 * it is you (security.policy); previewing, declining and rolling back never
 * do. Nothing here sends anything to a device: approval and rollout are audit
 * trails, never enforcement.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered', 'owner')
@Controller('security/policy-rollouts')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityPolicyRolloutsController {
  constructor(private readonly svc: SecurityPolicyRolloutsService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  /** One policy's rollouts (`policyId`), newest first. */
  @Get()
  @RequireCapability(CAP.SECURITY_VIEW)
  async list(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.list(actor, q) };
  }

  /** One rollout, its prediction and, once applied, predicted against observed. */
  @Get(':id')
  @RequireCapability(CAP.SECURITY_VIEW)
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.get(actor, id) };
  }

  /** The effect of a change on compliance before anything is saved. Writes nothing. */
  @Post('preview')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(30)
  async preview(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.preview(actor, body) };
  }

  /** Propose a revision or an assignment (optionally through a pilot group), with its prediction. */
  @StepUp('security.policy')
  @Post()
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async propose(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.propose(actor, body, this.freshMethod(req)) };
  }

  /** A second person approves a pending rollout; it is applied. */
  @StepUp('security.policy')
  @Post(':id/approve')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async approve(@Actor() actor: ActorContext, @Param('id') id: string, @Req() req: Request) {
    return { success: true, data: await this.svc.approve(actor, id, this.freshMethod(req)) };
  }

  /** Withdraw (the proposer) or reject (anyone else) a pending rollout. Never asks. */
  @Post(':id/decline')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async decline(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.decline(actor, id) };
  }

  /** A staged rollout from its pilot group to its target, optionally scheduled. */
  @StepUp('security.policy')
  @Post(':id/widen')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async widen(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.widen(actor, id, body, this.freshMethod(req)) };
  }

  /** End what an assignment rollout added. Never asks. */
  @Post(':id/rollback')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async rollback(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.rollback(actor, id) };
  }
}
