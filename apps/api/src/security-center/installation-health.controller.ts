import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, Res, UseGuards } from '@nestjs/common';
import type { Request, Response } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { InstallationHealthService, parseIhQuery } from './installation-health.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Installation health (0.319, sec.installation-health, §331;
 * docs/installation-health.md), a part of the Security & Compliance Center
 * kept apart from endpoint compliance, policy scores and customer findings.
 *
 * The three reads are GETs under security:view, and the service's scope()
 * decides the rest: a Platform Admin (the whole installation, host details
 * included, or one business) or a Business Owner (their own business only;
 * another is a 404). A Business User, a technician and an API key are
 * refused. The read routes ask no step-up and submit nothing for signing;
 * those two declarations are on the reads only. Granting an exception names
 * its step-up keys; ending one never asks, as ending a security exception.
 */
@ObjectScope('owner')
@Controller('security/compliance/installation-health')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class InstallationHealthController {
  constructor(private readonly svc: InstallationHealthService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  /** The checks at the scope, masked, with exceptions and limitations. `refresh=1` re-reads (rate limited). Audited. */
  @NoStepUp()
  @NoSignedApproval()
  @Get()
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(30)
  async view(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.view(actor, parseIhQuery(q)) };
  }

  /** The printable report's data: the same redacted body, audited as an export before it leaves. */
  @NoStepUp()
  @NoSignedApproval()
  @Get('report')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(10)
  async report(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    const out = await this.svc.export(actor, parseIhQuery(q), 'report');
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, data: out.body });
  }

  /** The machine-readable export (JSON), redacted, audited before it leaves. */
  @NoStepUp()
  @NoSignedApproval()
  @Get('export')
  @RequireCapability(CAP.SECURITY_VIEW)
  @RateLimit(10)
  async export(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>, @Res() res: Response) {
    const out = await this.svc.export(actor, parseIhQuery(q), 'json');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${out.filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.send(JSON.stringify(out.body, null, 2));
  }

  /** Grant one: a check, a reason, an owner and an expiry in days (1–365, required). */
  @StepUp('security.exception', 'server.security')
  @ObjectScope('owner', 'platform')
  @NoSignedApproval()
  @Post('exceptions')
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async grant(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.grant(actor, body, this.freshMethod(req)) };
  }

  /** End one early. Never asks to confirm it is you. */
  @NoStepUp()
  @NoSignedApproval()
  @Post('exceptions/:id/revoke')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async revoke(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.revoke(actor, id) };
  }
}
