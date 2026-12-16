import { Controller, Get, Param, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { SecurityKevHistoryService } from './security-kev-history.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * A computer's KEV exposure history (0.137, sec.kev-exposure-history-view,
 * §129): the SecurityKevExposureChange rows recorded for it, the last 90
 * days, newest first, at most 100, with whether recording is held right now.
 * Read-only, with no write twin. A separate controller so §118's device
 * vulnerabilities GET is unchanged; the same guard and scope as that route:
 * computers:view, then SecurityKevHistoryService's assertEndpointInScope and
 * endpointVisibilityWhere.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered')
@Controller('endpoints/:id/security-vulnerabilities/kev-history')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityKevHistoryController {
  constructor(private readonly svc: SecurityKevHistoryService) {}

  @Get()
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forDevice(actor, id) };
  }
}
