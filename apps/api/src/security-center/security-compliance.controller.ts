import { Controller, Get, Query, Res, UseGuards } from '@nestjs/common';
import type { Response } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import {
  SecurityComplianceService, parseFindingsQuery, parseFormat, parseLevelQuery, type SecurityReport,
} from './security-compliance.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * The Security & Compliance Center (0.123, §116; docs/security-center.md).
 * Read-only GETs, each under `security:view` (the guard, then the service's
 * scope(): the business, endpointVisibilityWhere and a grant carrying
 * security:view). Another business's id is a 404. The two exports are
 * audited (REPORT_EXPORTED, ids and counts) before they leave.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@Controller('security/compliance')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityComplianceController {
  constructor(private readonly svc: SecurityComplianceService) {}

  /** One level's roll-up (organisation, a Platform Admin's tenant (0.141), customer or site), its 90-day trend and its children. */
  @Get('summary')
  @RequireCapability(CAP.SECURITY_VIEW)
  async summary(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.summary(actor, parseLevelQuery(q)) };
  }

  /** One roll-up row per customer the caller can see. */
  @Get('customers')
  @RequireCapability(CAP.SECURITY_VIEW)
  async customers(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.customers(actor, parseLevelQuery(q)) };
  }

  /** One page of devices with their latest daily scores. */
  @Get('devices')
  @RequireCapability(CAP.SECURITY_VIEW)
  async devices(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.devices(actor, q) };
  }

  /** One page of findings across devices, filtered by status, severity, category, control, customer and site. */
  @ObjectScope('filtered', 'owner')
  @Get('findings')
  @RequireCapability(CAP.SECURITY_VIEW)
  async findings(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.findings(actor, parseFindingsQuery(q)) };
  }

  /** The findings list as CSV or JSON (`format`), every row, audited before it leaves. */
  @Get('findings/export')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(10)
  async findingsExport(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    await this.send(res, actor, 'security-findings', q);
  }

  /** The device score list as CSV or JSON (`format`), every row, audited before it leaves. */
  @Get('devices/export')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(10)
  async devicesExport(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    await this.send(res, actor, 'security-devices', q);
  }

  private async send(res: Response, actor: ActorContext, report: SecurityReport, q: Record<string, unknown>) {
    const out = await this.svc.export(actor, report, parseFindingsQuery(q), parseFormat(q.format));
    res.setHeader('Content-Type', out.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${out.filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Rows', String(out.rows));
    res.send(out.body);
  }
}
