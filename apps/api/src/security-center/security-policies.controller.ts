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
import { SecurityPoliciesService } from './security-policies.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Security policies in audit mode (0.127, sec.policy-engine, §120;
 * docs/security-policies.md). Reading needs security:view; creating,
 * revising, assigning and removing an assignment need security:configure.
 * The service checks the capability again, then the business and the
 * visibility rule (the Center's scope()). There is no edit or delete route:
 * a policy gets new revisions, an assignment is removed. No route takes a
 * mode: every policy is audit only. Creating, revising and assigning may ask
 * to confirm it is you (security.policy); removing an assignment never does.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered', 'owner')
@Controller('security/policies')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityPoliciesController {
  constructor(private readonly svc: SecurityPoliciesService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  /** The policies this person may read: their customer's and the global ones. */
  @Get()
  @RequireCapability(CAP.SECURITY_VIEW)
  async list(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.list(actor, q) };
  }

  /** The controls a policy may name, the templates and the closed lists. */
  @ObjectScope('none')
  @Get('catalog')
  @RequireCapability(CAP.SECURITY_VIEW)
  catalog() {
    return { success: true, data: this.svc.catalog() };
  }

  /** Devices compliant, not compliant, unknown, excepted and in conflict, per policy (and one policy's devices with `policyId`). */
  @ObjectScope('filtered')
  @Get('compliance')
  @RequireCapability(CAP.SECURITY_VIEW)
  async compliance(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.compliance(actor, q) };
  }

  /** The effective policy on one device: per control, the winning setting or a conflict, the reason and its compliance. */
  @ObjectScope('filtered')
  @Get('devices/:endpointId/effective')
  @RequireCapability(CAP.SECURITY_VIEW)
  async effective(@Actor() actor: ActorContext, @Param('endpointId') endpointId: string) {
    return { success: true, data: await this.svc.effective(actor, endpointId) };
  }

  @Get(':id')
  @RequireCapability(CAP.SECURITY_VIEW)
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.get(actor, id) };
  }

  /** One revision as a JSON document, to import elsewhere as a new revision. */
  @Get(':id/revisions/:number/export')
  @RequireCapability(CAP.SECURITY_VIEW)
  async exportRevision(@Actor() actor: ActorContext, @Param('id') id: string, @Param('number') number: string) {
    return { success: true, data: await this.svc.exportRevision(actor, id, number) };
  }

  /** Create a policy with its first revision: a name, a document, a reason, and (a Platform Admin) a customer or none for global. */
  @StepUp('security.policy')
  @Post()
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async create(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.create(actor, body, this.freshMethod(req)) };
  }

  /** Save a new revision (an edit, or an imported document). */
  @StepUp('security.policy')
  @Post(':id/revisions')
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async revise(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.revise(actor, id, body, this.freshMethod(req)) };
  }

  /** Assign the policy to a scope, or exclude it there (`exclude: true`). */
  @StepUp('security.policy')
  @Post(':id/assignments')
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async assign(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.assign(actor, id, body, this.freshMethod(req)) };
  }

  /** Remove one assignment or exclusion. Never asks to confirm it is you. */
  @Post('assignments/:assignmentId/remove')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async unassign(@Actor() actor: ActorContext, @Param('assignmentId') assignmentId: string) {
    return { success: true, data: await this.svc.unassign(actor, assignmentId) };
  }
}
