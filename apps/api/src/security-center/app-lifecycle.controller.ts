import { Controller, Get, Param, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { AppLifecycleService, parseLifecycleQuery } from './app-lifecycle.service';

/**
 * Installed-application end of support across the visible devices (0.242,
 * sec.app-lifecycle, §238; docs/vulnerabilities.md, "Application end of
 * support"), on the Vulnerabilities page. One GET under `security:view`; the
 * service starts in the Center's scope(), as the third-party CVE view does.
 * Read-only, no write twin, no outside service.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@Controller('security/compliance/application-lifecycle')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class AppLifecycleController {
  constructor(private readonly svc: AppLifecycleService) {}

  /** Product lines past or near end of support, or the devices by state, with counts by state and the table's sources. */
  @Get()
  @RequireCapability(CAP.SECURITY_VIEW)
  async list(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.list(actor, parseLifecycleQuery(q)) };
  }
}

/**
 * One computer's recognised applications and their end of support (0.242,
 * §238), for its Security tab: `computers:view`, then AppLifecycleService
 * .forDevice's assertEndpointInScope and endpointVisibilityWhere AND the id,
 * as the device's third-party route. Read-only.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered')
@Controller('endpoints/:id/application-lifecycle')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class DeviceAppLifecycleController {
  constructor(private readonly svc: AppLifecycleService) {}

  @Get()
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forDevice(actor, id) };
  }
}
