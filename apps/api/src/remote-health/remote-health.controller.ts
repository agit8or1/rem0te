import { Controller, Get, Param, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { RemoteHealthService } from './remote-health.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * Remote support and agent health (0.171, §161): two GETs, no write twin.
 *
 *   GET endpoints/:id/remote-health   one computer's check-in, relay and
 *       transport, each with its age, and the local repair steps (text).
 *       computers:view, then assertEndpointInScope and
 *       endpointVisibilityWhere AND the id in the service.
 *   GET remote-health/relay           this server's relay, for the device
 *       list's header. computers:view; it names no computer.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('none')
@Controller()
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class RemoteHealthController {
  constructor(private readonly svc: RemoteHealthService) {}

  @ObjectScope('endpoint', 'filtered')
  @Get('endpoints/:id/remote-health')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async device(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forDevice(actor, id) };
  }

  @Get('remote-health/relay')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async relay() {
    return { success: true, data: await this.svc.relayView() };
  }
}
