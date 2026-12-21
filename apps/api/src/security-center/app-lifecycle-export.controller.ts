import { Controller, Get, Query, Res, UseGuards } from '@nestjs/common';
import type { Response } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { RateLimit } from '../common/throttling';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { parseFormat } from './security-compliance.service';
import { AppLifecycleService, parseLifecycleQuery, type LifecycleExport } from './app-lifecycle.service';

/**
 * The End of support view's two exports (0.251, sec.app-lifecycle-exports,
 * §252; docs/vulnerabilities.md, "Exporting and scheduling it"): by product
 * line and by device, CSV or JSON, under the view's own capability
 * (security:view), rate-limited, through the view's own parser
 * (parseLifecycleQuery: the business, site, a Platform Admin's tenant and the
 * device state, never the page), refused above EXPORT_MAX_ROWS and audited
 * (REPORT_EXPORTED with logOrFail) before they leave.
 *
 * A controller of its own, beside AppLifecycleController, so §238's two
 * read routes are unchanged. Read-only: no write twin.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@Controller('security/compliance/application-lifecycle')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class AppLifecycleExportController {
  constructor(private readonly svc: AppLifecycleService) {}

  /** The product lines past or near end of support as CSV or JSON, audited before it leaves. */
  @Get('export')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(10)
  async exportProducts(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    await this.send(res, actor, 'security-app-lifecycle', q);
  }

  /** The devices with their end-of-support state as CSV or JSON, audited before it leaves. */
  @Get('devices/export')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(10)
  async exportDevices(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    await this.send(res, actor, 'security-app-lifecycle-devices', q);
  }

  private async send(res: Response, actor: ActorContext, report: LifecycleExport, q: Record<string, unknown>) {
    const out = await this.svc.export(actor, report, parseLifecycleQuery(q), parseFormat(q.format));
    res.setHeader('Content-Type', out.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${out.filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Rows', String(out.rows));
    res.send(out.body);
  }
}
