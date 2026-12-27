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
import { parseFormat } from '../security-center/security-compliance.service';
import { EventLogSearchService } from './event-log-search.service';
import { parseEventSearchQuery } from './query';

/**
 * Central event-log search (0.265, mon.event-log-search, §268;
 * docs/event-log-search.md): the stored event records of every device the
 * caller may read event logs on, in one search. Two GETs under
 * `computers:event_logs`, both rate-limited; the export is refused above
 * EXPORT_MAX_ROWS and audited (REPORT_EXPORTED, logOrFail) before it leaves.
 * No write route, and nothing here asks a device for anything.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'filtered')
@Controller('event-logs/search')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class EventLogSearchController {
  constructor(private readonly svc: EventLogSearchService) {}

  @Get()
  @RequireCapability(CAP.COMPUTERS_EVENT_LOGS)
  @RateLimit(60)
  async search(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.search(actor, parseEventSearchQuery(q)) };
  }

  @Get('export')
  @RequireCapability(CAP.COMPUTERS_EVENT_LOGS)
  @RateLimit(10)
  async export(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    const out = await this.svc.export(actor, parseEventSearchQuery(q), parseFormat(q.format));
    res.setHeader('Content-Type', out.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${out.filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Rows', String(out.rows));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    res.end(Buffer.from(out.body, 'utf8'));
  }
}
