import { Body, Controller, Get, Param, Put, Query, Req, Res, UseGuards } from '@nestjs/common';
import type { Request, Response } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { PlatformAdminGuard } from '../common/guards/platform-admin.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { parseCenterQuery, parseFormat } from './security-compliance.service';
import { SecurityVulnerabilitiesService, parseKevChangesQuery, parseVulnQuery, type VulnReport } from './security-vulnerabilities.service';
import { VulnFeedService } from './feeds/vuln-feed.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Vulnerabilities in the Security & Compliance Center (0.125,
 * sec.vulnerabilities, §118; docs/vulnerabilities.md). Read-only GETs, each
 * under `security:view`; the service starts every read in the Center's
 * scope() (the business, endpointVisibilityWhere and a grant carrying
 * security:view). Another business's id is a 404. The two exports are
 * audited (REPORT_EXPORTED, ids and counts) before they leave.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@Controller('security/compliance/vulnerabilities')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityVulnerabilitiesController {
  constructor(private readonly svc: SecurityVulnerabilitiesService) {}

  /** The CVEs the visible computers' pending updates name, ranked, with counts by device state and the feeds' state. */
  @Get()
  @RequireCapability(CAP.SECURITY_VIEW)
  async list(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.list(actor, parseVulnQuery(q)) };
  }

  /** One page of computers with their exposure (exposed, unknown with its reason, none reported, not assessed). */
  @Get('devices')
  @RequireCapability(CAP.SECURITY_VIEW)
  async devices(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.devices(actor, parseVulnQuery(q)) };
  }

  /** One CVE and the computers it is reported on. */
  @ObjectScope('filtered', 'owner')
  @Get('cve/:cve')
  @RequireCapability(CAP.SECURITY_VIEW)
  async cve(@Actor() actor: ActorContext, @Param('cve') cve: string, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.cve(actor, cve, parseCenterQuery(q)) };
  }

  /** 0.143 (sec.kev-exposure-center-view): recorded KEV exposure changes across the visible devices, newest first, bounded, with what is held. */
  @Get('kev-changes')
  @RequireCapability(CAP.SECURITY_VIEW)
  async kevChanges(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.kevChanges(actor, parseKevChangesQuery(q)) };
  }

  /** The ranked CVE list as CSV or JSON, audited before it leaves. */
  @Get('export')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(10)
  async exportCves(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    await this.send(res, actor, 'security-vulnerabilities', q);
  }

  /** The device exposure list as CSV or JSON, audited before it leaves. */
  @Get('devices/export')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(10)
  async exportDevices(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    await this.send(res, actor, 'security-vulnerable-devices', q);
  }

  private async send(res: Response, actor: ActorContext, report: VulnReport, q: Record<string, unknown>) {
    const out = await this.svc.export(actor, report, parseVulnQuery(q), parseFormat(q.format));
    res.setHeader('Content-Type', out.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${out.filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Rows', String(out.rows));
    res.send(out.body);
  }
}

/**
 * A computer's vulnerability exposure, for its Security tab (0.125). The
 * same guard and scope as its findings and score: computers:view, then the
 * service's assertEndpointInScope and endpointVisibilityWhere. No write twin.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered', 'owner')
@Controller('endpoints/:id/security-vulnerabilities')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class DeviceVulnerabilitiesController {
  constructor(private readonly svc: SecurityVulnerabilitiesService) {}

  @Get()
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forDevice(actor, id) };
  }
}

/**
 * Settings → Vulnerability feeds (0.125). Platform Admin only (the class
 * guard, then the service). Owner decision D2: each feed is off until
 * switched on here. Switching one on asks to confirm it is you
 * (security.feeds); switching it off never does. Both are audited.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('platform')
@Controller('security/vulnerability-feeds')
@UseGuards(PlatformAdminGuard)
export class VulnFeedSettingsController {
  constructor(private readonly feeds: VulnFeedService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @Get()
  async get(@Actor() actor: ActorContext) {
    return { success: true, data: await this.feeds.settings(actor) };
  }

  @StepUp('security.appfeed', 'security.feeds', 'security.osvfeed')
  @Put(':feed')
  @RateLimit(20)
  async put(@Actor() actor: ActorContext, @Param('feed') feed: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.feeds.setEnabled(actor, feed, body, this.freshMethod(req)) };
  }
}
