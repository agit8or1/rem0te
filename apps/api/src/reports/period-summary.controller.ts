import { Controller, Get, Query, Res, UseGuards } from '@nestjs/common';
import type { Response } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { PeriodSummaryService } from './period-summary.service';

/**
 * The period summary (0.284, §291, rep.period-summary): one customer's
 * figures over a period of whole UTC days, each with its source, newest
 * evidence, completeness and unknowns. Data only, read with computers:view
 * and scoped as the reports are (PeriodSummaryService); the figures that
 * need more are left out for a reader without it. The JSON file is audited
 * as REPORT_EXPORTED before it is sent.
 *
 *   GET /reports/period-summary?businessId=&from=YYYY-MM-DD&to=YYYY-MM-DD
 *   GET /reports/period-summary/export.json?…   the same, as a file
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'filtered')
@Controller('reports/period-summary')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class PeriodSummaryController {
  constructor(private readonly periods: PeriodSummaryService) {}

  @Get()
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async summary(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.periods.summary(actor, q) };
  }

  @Get('export.json')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(10)
  async exportJson(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    const out = await this.periods.exportJson(actor, q);
    res.setHeader('Content-Type', out.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${out.filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.send(out.body);
  }
}
