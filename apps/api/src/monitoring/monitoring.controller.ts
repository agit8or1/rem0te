import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, Patch, Post, Put, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { assertFresh } from '../security-controls/review';
import { MonitoringAdminService } from './monitoring-admin.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

const biz = (q: Record<string, unknown>) => (typeof q.businessId === 'string' && q.businessId ? q.businessId : undefined);

/**
 * Monitoring (v0.29). Read-side throughout: nothing here reaches a computer.
 * Changing who is notified needs fresh authentication; setting monitors and
 * maintenance windows does not, but both are audited.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@Controller('monitoring')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class MonitoringController {
  constructor(private readonly svc: MonitoringAdminService, private readonly stepUp: StepUpService) {}

  private fresh(req: Request) {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    assertFresh(u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null, { action: 'monitoring.notify' });
  }

  @Get('summary')
  async summary(@Actor() a: ActorContext, @Query() q: Record<string, unknown>) { return { success: true, data: await this.svc.summary(a, biz(q)) }; }

  @Get('alerts')
  async alerts(@Actor() a: ActorContext, @Query() q: Record<string, unknown>) { return { success: true, data: await this.svc.listAlerts(a, q, biz(q)) }; }

  /** 0.274 (§277): ClientSt0r tickets correlated over Agit8or Connect with the alerts of one computer or business ({ enabled: false } with Connect off). */
  @Get('connect-tickets')
  async connectTickets(@Actor() a: ActorContext, @Query() q: Record<string, unknown>) { return { success: true, data: await this.svc.connectTickets(a, q, biz(q)) }; }

  @Get('alerts/:id')
  async alert(@Actor() a: ActorContext, @Param('id') id: string, @Query() q: Record<string, unknown>) { return { success: true, data: await this.svc.getAlert(a, id, biz(q)) }; }

  @Post('alerts/:id/acknowledge')
  @HttpCode(HttpStatus.OK)
  async ack(@Actor() a: ActorContext, @Param('id') id: string, @Body() body: unknown, @Query() q: Record<string, unknown>) { return { success: true, data: await this.svc.acknowledge(a, id, body, biz(q)) }; }

  @Post('alerts/:id/resolve')
  @HttpCode(HttpStatus.OK)
  async resolve(@Actor() a: ActorContext, @Param('id') id: string, @Body() body: unknown, @Query() q: Record<string, unknown>) { return { success: true, data: await this.svc.resolveAlert(a, id, body, biz(q)) }; }

  /** 0.70: resolve every open alert on one computer ("Clear", until the next check). */
  @Post('endpoints/:endpointId/alerts/clear')
  @HttpCode(HttpStatus.OK)
  async clear(@Actor() a: ActorContext, @Param('endpointId') endpointId: string, @Body() body: unknown, @Query() q: Record<string, unknown>) { return { success: true, data: await this.svc.clearForComputer(a, endpointId, body, biz(q)) }; }

  @Get('rules')
  async rules(@Actor() a: ActorContext, @Query() q: Record<string, unknown>) { return { success: true, data: await this.svc.listRules(a, biz(q)) }; }

  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post('rules')
  async createRule(@Actor() a: ActorContext, @Body() body: unknown) { return { success: true, data: await this.svc.createRule(a, body) }; }

  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post('rules/recommended')
  async recommended(@Actor() a: ActorContext, @Body() body: unknown) { return { success: true, data: await this.svc.addRecommended(a, body) }; }

  /** 0.81: a backup agent's monitor template (opt-in; each rule through createRule). */
  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post('rules/templates')
  async template(@Actor() a: ActorContext, @Body() body: unknown) { return { success: true, data: await this.svc.addTemplate(a, body) }; }

  /** 0.109: a monitoring profile — preview (a read), then add exactly what was previewed. */
  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post('rules/profiles/preview')
  @HttpCode(HttpStatus.OK)
  async previewProfile(@Actor() a: ActorContext, @Body() body: unknown) { return { success: true, data: await this.svc.previewProfile(a, body) }; }

  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post('rules/profiles')
  async addProfile(@Actor() a: ActorContext, @Body() body: unknown) { return { success: true, data: await this.svc.addProfile(a, body) }; }

  @ObjectScope('endpoint', 'filtered', 'owner')
  @Patch('rules/:id')
  async updateRule(@Actor() a: ActorContext, @Param('id') id: string, @Body() body: unknown) { return { success: true, data: await this.svc.updateRule(a, id, body) }; }

  @ObjectScope('endpoint', 'filtered', 'owner')
  @Delete('rules/:id')
  async deleteRule(@Actor() a: ActorContext, @Param('id') id: string) { return { success: true, data: await this.svc.deleteRule(a, id) }; }

  @Get('suppressions')
  async suppressions(@Actor() a: ActorContext, @Query() q: Record<string, unknown>) { return { success: true, data: await this.svc.listSuppressions(a, biz(q)) }; }

  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post('suppressions')
  async suppress(@Actor() a: ActorContext, @Body() body: unknown) { return { success: true, data: await this.svc.createSuppression(a, body) }; }

  @ObjectScope('filtered', 'owner')
  @Post('suppressions/:id/revoke')
  @HttpCode(HttpStatus.OK)
  async revoke(@Actor() a: ActorContext, @Param('id') id: string) { return { success: true, data: await this.svc.revokeSuppression(a, id) }; }

  @ObjectScope('filtered', 'owner')
  @Get('notify-policy')
  async policy(@Actor() a: ActorContext, @Query() q: Record<string, unknown>) { return { success: true, data: await this.svc.getPolicy(a, biz(q)) }; }

  @StepUp('monitoring.notify')
  @ObjectScope('filtered', 'owner')
  @Put('notify-policy')
  async putPolicy(@Actor() a: ActorContext, @Body() body: unknown, @Req() req: Request) {
    this.fresh(req);
    return { success: true, data: await this.svc.putPolicy(a, body) };
  }

  // 0.55: automatic PSA tickets from alerts. Changing the rule (or removing
  // one, which can hand a business back to the platform rule) needs fresh
  // authentication under its own catalog key.
  private freshTicket(req: Request) {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    assertFresh(u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null, { action: 'monitoring.autoticket' });
  }

  @ObjectScope('filtered', 'owner')
  @Get('ticket-policy')
  async ticketPolicy(@Actor() a: ActorContext, @Query() q: Record<string, unknown>) { return { success: true, data: await this.svc.getTicketPolicy(a, biz(q)) }; }

  @StepUp('monitoring.autoticket')
  @ObjectScope('filtered', 'owner')
  @Put('ticket-policy')
  async putTicketPolicy(@Actor() a: ActorContext, @Body() body: unknown, @Req() req: Request) {
    this.freshTicket(req);
    return { success: true, data: await this.svc.putTicketPolicy(a, body) };
  }

  @StepUp('monitoring.autoticket')
  @ObjectScope('owner')
  @Delete('ticket-policy')
  async removeTicketPolicy(@Actor() a: ActorContext, @Query() q: Record<string, unknown>, @Req() req: Request) {
    this.freshTicket(req);
    return { success: true, data: await this.svc.removeTicketPolicy(a, q.scope === 'global' ? 'global' : 'business', biz(q)) };
  }

  @ObjectScope('endpoint', 'filtered')
  @Get('endpoints/:id')
  async endpoint(@Actor() a: ActorContext, @Param('id') id: string) { return { success: true, data: await this.svc.endpointView(a, id) }; }
}
