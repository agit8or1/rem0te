import { Controller, Get, Param, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { VulnAppsService, parseAppsQuery } from './vuln-apps.service';

/**
 * Possible CVEs for third-party applications in the Security & Compliance
 * Center (0.148, sec.vuln-third-party, §140; docs/vulnerabilities.md). One
 * GET under `security:view`; the service starts in the Center's scope(). Its
 * own controller, so §118's six vulnerability routes are unchanged. No write
 * route: the feed is switched on the vulnerability feed settings.
 */
@Controller('security/compliance/third-party-vulnerabilities')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class VulnAppsController {
  constructor(private readonly svc: VulnAppsService) {}

  /** Possible matches by product or by device, with counts by state and the feed's state. */
  @Get()
  @RequireCapability(CAP.SECURITY_VIEW)
  async list(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.list(actor, parseAppsQuery(q)) };
  }
}

/**
 * One computer's possible third-party CVEs (0.148, §140), for its Security
 * tab: `computers:view`, then VulnAppsService.forDevice's
 * assertEndpointInScope and endpointVisibilityWhere AND the id, as the
 * device's vulnerabilities route. Read-only, with no write twin.
 */
@Controller('endpoints/:id/security-vulnerabilities/third-party')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class DeviceVulnAppsController {
  constructor(private readonly svc: VulnAppsService) {}

  @Get()
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forDevice(actor, id) };
  }
}
