import { Controller, Get, HttpCode, HttpStatus, Param, Post, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { SecurityShareService } from './security-share.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * A device's security summary sent to ClientSt0r (0.154, cs.security;
 * PROPOSED P17). Two routes on their own controller, so the device's
 * security-findings and security-score routes are unchanged. The service
 * resolves scope first: another business's device is a 404.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered', 'peer')
@Controller('endpoints')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityShareController {
  constructor(private readonly svc: SecurityShareService) {}

  /** Whether a summary can be sent, why not, and exactly what would leave rem0te. */
  @Get(':id/security-share')
  @RequireCapability(CAP.SECURITY_VIEW)
  async status(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.status(actor, id) };
  }

  /** Send it, once. Also needs computers:edit, checked after scope. */
  @Post(':id/security-share')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(10)
  @HttpCode(HttpStatus.OK)
  async share(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.share(actor, id) };
  }
}
