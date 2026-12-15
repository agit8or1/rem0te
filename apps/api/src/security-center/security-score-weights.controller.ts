import { Body, Controller, Get, Put, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { SecurityScoreWeightsService } from './security-score-weights.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * A customer's security score weights (0.141, sec.score-weights, §133;
 * docs/security-scores.md). Reading needs security:view (the Center's
 * scope); changing them needs security:configure over every device of the
 * customer, may ask to confirm it is you (security.weights), and is audited.
 * There is no delete: putting the defaults back is a new revision.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered', 'owner')
@Controller('security/score-weights')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityScoreWeightsController {
  constructor(private readonly svc: SecurityScoreWeightsService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  /** One customer's weights in force, its last revisions and the rules. */
  @Get()
  @RequireCapability(CAP.SECURITY_VIEW)
  async view(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.view(actor, q) };
  }

  /** Save a new revision: `{ customerId?, categories, criticalCap, expectedRevision }`, or `{ customerId?, default: true, expectedRevision }`. */
  @StepUp('security.weights')
  @Put()
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(10)
  async set(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.set(actor, body, this.freshMethod(req)) };
  }
}
