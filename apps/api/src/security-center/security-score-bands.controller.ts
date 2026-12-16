import { Controller, Get, Param, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { SecurityScoreBandsService } from './security-score-bands.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * A computer's security score band changes (0.136,
 * sec.score-band-history-view, §128): the SecurityScoreBandChange rows the
 * score sweep recorded (0.134), the last 90 days, newest first, at most 100.
 * Read-only, with no write twin. A separate controller so §115's one score
 * GET is unchanged; the same guard and scope as that route: computers:view,
 * then SecurityScoreBandsService's assertEndpointInScope and
 * endpointVisibilityWhere.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered')
@Controller('endpoints/:id/security-score/band-changes')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityScoreBandsController {
  constructor(private readonly svc: SecurityScoreBandsService) {}

  @Get()
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forDevice(actor, id) };
  }
}
