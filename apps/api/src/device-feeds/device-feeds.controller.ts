import { Controller, Get, Param, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { DeviceFeedsService } from './device-feeds.service';

/**
 * Local feeds of one device (0.286, §293): three GETs, no write twin here
 * (accepting a class suggestion is POST security-controls/endpoints/:id/
 * device-class/accept-suggestion, a Platform Admin's). Each is computers:view,
 * then assertEndpointInScope and endpointVisibilityWhere AND the id in the
 * service; the backup group also needs backups:view, asked as the reader.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered')
@Controller('endpoints/:id')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class DeviceFeedsController {
  constructor(private readonly svc: DeviceFeedsService) {}

  // The backup group asks BackupsService.assetWhere, whose Business Owner branch is the owner scope.
  @ObjectScope('endpoint', 'filtered', 'owner')
  @Get('protection-summary')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async protection(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.protection(actor, id) };
  }

  @Get('network-facts')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async networkFacts(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.networkFacts(actor, id) };
  }

  @Get('device-class-suggestion')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async classSuggestion(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.classSuggestion(actor, id) };
  }
}
