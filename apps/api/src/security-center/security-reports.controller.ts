import { Controller, Get, Query, Res, UseGuards } from '@nestjs/common';
import type { Response } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { parseLevelQuery } from './security-compliance.service';
import { SecurityReportsService } from './security-reports.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * The Security & Compliance report as a PDF (0.131, sec.reports, §123). One
 * GET under security:view; the service reads through the Center's scope()
 * and audits the export (REPORT_EXPORTED, logOrFail) before it is sent.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@Controller('security/compliance/report')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityReportsController {
  constructor(private readonly svc: SecurityReportsService) {}

  /** The PDF for one level: every customer, a Platform Admin's tenant (`tenantId`, 0.146), a customer (`customerId`) or a site (`siteId`). */
  @Get('pdf')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(6)
  async pdf(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    const out = await this.svc.exportPdf(actor, parseLevelQuery(q));
    res.setHeader('Content-Type', out.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${out.filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Rows', String(out.rows));
    res.send(out.body);
  }
}
