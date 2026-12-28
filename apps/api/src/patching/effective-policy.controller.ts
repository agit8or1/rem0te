import { Controller, Get, Param, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { EffectivePatchPolicyService } from './effective-policy.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * One device's effective patch policy (0.169, patch.effective-policy, §159):
 * read-only, with no write twin. computers:view, then the service's
 * assertEndpointInScope. A separate controller so the 0.50 patch-policy
 * routes are unchanged.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered')
@Controller('endpoints/:id/effective-patch-policy')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class EffectivePatchPolicyController {
  constructor(private readonly svc: EffectivePatchPolicyService) {}

  @Get()
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forDevice(actor, id) };
  }
}
