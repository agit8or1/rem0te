import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { VulnExceptionsService } from './vuln-exceptions.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Vulnerability exceptions (0.143, sec.vuln-exceptions, §135;
 * docs/vulnerabilities.md). Listing needs security:view; granting and
 * ending need security:configure. The service checks the capability again,
 * then the business and the visibility rule. There is no edit or delete
 * route: an exception is granted, and may be ended early, never changed.
 * Granting may ask to confirm it is you (vulnerability.exception); ending
 * never does.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered', 'owner')
@Controller('security/vulnerability-exceptions')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class VulnExceptionsController {
  constructor(private readonly svc: VulnExceptionsService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  /** The exceptions this person may read: active (default), ended, or all. */
  @Get()
  @RequireCapability(CAP.SECURITY_VIEW)
  async list(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.list(actor, q) };
  }

  /**
   * Grant one: a computer and a CVE it is exposed to now, the source
   * (windows_update or build_match), a scope (endpoint, group or customer),
   * a reason, an expiry in days (default 90, at most 365) and, for a CVE
   * that is or may be known exploited, acknowledgeKev: true.
   */
  @StepUp('vulnerability.exception')
  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post()
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async create(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.create(actor, body, this.freshMethod(req)) };
  }

  /** End one early. Never asks to confirm it is you. */
  @Post(':id/revoke')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async revoke(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.revoke(actor, id) };
  }
}
