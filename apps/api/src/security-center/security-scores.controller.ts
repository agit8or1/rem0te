import { Controller, Get, Param, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { SecurityScoresService } from './security-scores.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * A computer's Security Posture and Endpoint Health scores (0.122, §115).
 * Read-only: computed live from the stored findings and health facts, with
 * the last 90 daily rows. The same guard and scope as its findings
 * (security-findings.controller.ts): computers:view, then the service's
 * assertEndpointInScope and endpointVisibilityWhere. 0.123 added `security:view`
 * for the Center's cross-device pages (security-compliance.controller.ts) and
 * left this route on computers:view on purpose: an existing route gets no new
 * restriction (sec.security-device-routes).
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered')
@Controller('endpoints/:id/security-score')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityScoresController {
  constructor(private readonly svc: SecurityScoresService) {}

  @Get()
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forDevice(actor, id) };
  }
}
