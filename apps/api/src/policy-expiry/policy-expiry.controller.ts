import { Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { PolicyExpiryService } from './policy-expiry.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * 0.188 (§178): never-expiring signed policies and their reviews. A list and
 * one write. Recording a review asks "confirm it is you" (policy.neverexpire)
 * inside the service, after who-may-review; replacing a policy is the
 * policy's own create, approved as before.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered', 'owner')
@Controller()
@UseGuards(JwtAuthGuard)
// 0.176 (§166): authorized in the service (mayReview: a Platform Admin or the
// customer's own Business Owner), reviewed in route-access.ts.
@AuthorizedInHandler('service')
export class PolicyExpiryController {
  constructor(private readonly svc: PolicyExpiryService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @Get('policy-reviews')
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.list(actor, businessId) };
  }

  @StepUp('policy.neverexpire')
  @ObjectScope('customer', 'owner')
  @Post('policy-reviews/:kind/:id/reviewed')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async reviewed(@Actor() actor: ActorContext, @Param('kind') kind: string, @Param('id') id: string, @Req() req: Request) {
    return { success: true, data: await this.svc.review(actor, kind, id, this.freshMethod(req)) };
  }
}
