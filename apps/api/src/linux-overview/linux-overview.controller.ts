import { Controller, Get, Query, Res, UseGuards } from '@nestjs/common';
import type { Response } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { LinuxOverviewService } from './linux-overview.service';

/**
 * The Linux patching overview (0.277, §283, §284): read-only GETs, each
 * decided in LinuxOverviewService.scope (computers:view, the business,
 * endpointVisibilityWhere and the technician's restriction, as the device
 * list is). The report is audited (REPORT_EXPORTED, logOrFail) before it
 * leaves, as a CSV or JSON download or as the print view's read.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'filtered')
@Controller('linux-overview')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class LinuxOverviewController {
  constructor(private readonly svc: LinuxOverviewService) {}

  @ObjectScope('filtered')
  @Get('summary')
  @RateLimit(60)
  async summary(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.svc.summary(actor, businessId) };
  }

  @Get('calendar')
  @RateLimit(30)
  async calendar(@Actor() actor: ActorContext, @Query('businessId') businessId: string, @Query('days') days: string) {
    return { success: true, data: await this.svc.calendar(actor, businessId, days) };
  }

  @ObjectScope('filtered')
  @Get('notices')
  @RateLimit(60)
  async notices(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.svc.notices(actor, businessId) };
  }

  @ObjectScope('filtered')
  /** CSV or JSON (`format`), or the print view's read (`purpose=print`, JSON in the usual envelope); every one audited first. */
  @Get('report')
  @RateLimit(10)
  async report(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    const out = await this.svc.report(actor, q);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Rows', String(out.rows));
    if (out.kind === 'json' && q.purpose === 'print') { res.json({ success: true, data: out.data }); return; }
    res.setHeader('Content-Disposition', `attachment; filename="${out.filename}"`);
    if (out.kind === 'json') { res.setHeader('Content-Type', 'application/json; charset=utf-8'); res.send(JSON.stringify(out.data, null, 2)); return; }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.send(out.body);
  }
}
