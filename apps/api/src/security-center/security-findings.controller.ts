import { Controller, Get, Param, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { SecurityFindingsService } from './security-findings.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * A computer's stored security findings (0.120, §114). Read-only: there is
 * no write route. Assessing now is the Diagnostics tab's "Run all security
 * checks", a POST to /endpoints/:id/diagnostics/runs under the person's own
 * access; its results are judged when they arrive.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered', 'owner')
@Controller('endpoints/:id/security-findings')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityFindingsController {
  constructor(private readonly svc: SecurityFindingsService) {}

  @Get()
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async list(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forDevice(actor, id) };
  }
}
