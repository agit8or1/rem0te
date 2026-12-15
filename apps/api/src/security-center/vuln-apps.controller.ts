import { Controller, Get, Param, Query, Res, UseGuards } from '@nestjs/common';
import type { Response } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { RateLimit } from '../common/throttling';
import { parseFormat } from './security-compliance.service';
import { VulnAppsService, parseAppsQuery, type AppExport } from './vuln-apps.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * Possible CVEs for third-party applications in the Security & Compliance
 * Center (0.148, sec.vuln-third-party, §140; docs/vulnerabilities.md). One
 * GET under `security:view`; the service starts in the Center's scope(). Its
 * own controller, so §118's six vulnerability routes are unchanged. No write
 * route: the feed is switched on the vulnerability feed settings.
 *
 * 0.152 (sec.vuln-third-party-exports, §144): two exports, by product and by
 * device, CSV or JSON, under the same capability, rate-limited, every row
 * labelled "possible", refused above EXPORT_MAX_ROWS and audited
 * (REPORT_EXPORTED with logOrFail) before they leave.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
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

  /** The possible matches by product as CSV or JSON, audited before it leaves. */
  @Get('export')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(10)
  async exportProducts(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    await this.send(res, actor, 'security-third-party', q);
  }

  /** The devices with their third-party state as CSV or JSON, audited before it leaves. */
  @Get('devices/export')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(10)
  async exportDevices(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    await this.send(res, actor, 'security-third-party-devices', q);
  }

  private async send(res: Response, actor: ActorContext, report: AppExport, q: Record<string, unknown>) {
    const out = await this.svc.export(actor, report, parseAppsQuery(q), parseFormat(q.format));
    res.setHeader('Content-Type', out.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${out.filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Rows', String(out.rows));
    res.send(out.body);
  }
}

/**
 * One computer's possible third-party CVEs (0.148, §140), for its Security
 * tab: `computers:view`, then VulnAppsService.forDevice's
 * assertEndpointInScope and endpointVisibilityWhere AND the id, as the
 * device's vulnerabilities route. Read-only, with no write twin.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered')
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
