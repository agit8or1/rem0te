import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, Patch, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { SecurityWebhooksService } from './security-webhooks.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Security event webhooks (0.132, sec.webhooks, §124; docs/security-webhooks.md).
 * Every route needs security:configure; the service checks it again, then
 * the business and whole-business reach. Creating or changing one may ask
 * to confirm it is you (security.webhook); switching one off, deleting one
 * and sending a test never do. Nothing here returns a URL or a secret.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('owner')
@Controller('security/webhooks')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityWebhooksController {
  constructor(private readonly svc: SecurityWebhooksService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  /** A business's webhooks (a Platform Admin without customerId: every business's), with their health and queue counts. */
  @ObjectScope('filtered', 'owner')
  @Get()
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  async list(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.list(actor, q) };
  }

  /** The newest deliveries of one webhook (never their bodies). */
  @Get(':id/deliveries')
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  async deliveries(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.deliveries(actor, id) };
  }

  /** Create one: a public HTTPS URL, a signing secret, the events, an optional label. */
  @StepUp('security.webhook')
  @ObjectScope('filtered', 'owner')
  @Post()
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async create(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.create(actor, body, this.freshMethod(req)) };
  }

  /** Change one. `{ "enabled": false }` alone never asks to confirm it is you. */
  @StepUp('security.webhook')
  @Patch(':id')
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async update(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.update(actor, id, body, this.freshMethod(req)) };
  }

  /** Delete one: the URL and the secret are dropped, the row and its delivery log are kept. Never asks. */
  @Delete(':id')
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(20)
  async remove(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.remove(actor, id) };
  }

  /** Send one signed webhook.test now. Audited; held by the integration and notifications pauses. */
  @Post(':id/test')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(6)
  async test(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.test(actor, id) };
  }

  /**
   * 0.134 (sec.webhooks-replay, §126): resend one final delivery (failed or
   * expired) as a new attempt series — the same event id and body, signed
   * afresh when the sweep sends it. Audited; never asks; at most three per
   * delivery; held by the pauses like every delivery.
   */
  @Post(':id/deliveries/:deliveryId/resend')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(10)
  async resend(@Actor() actor: ActorContext, @Param('id') id: string, @Param('deliveryId') deliveryId: string) {
    return { success: true, data: await this.svc.resend(actor, id, deliveryId) };
  }
}
