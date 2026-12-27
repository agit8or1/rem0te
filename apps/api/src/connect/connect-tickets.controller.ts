import { Body, Controller, Get, Header, HttpCode, Param, Post, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { IsOptional, IsString, Length } from 'class-validator';
import { StrictBoolean } from '../common/strict-boolean';
import { PlatformAdminGuard } from '../common/guards/platform-admin.guard';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';
import { RateLimit } from '../common/throttling';
import { StepUpService } from '../auth/step-up.service';
import { ConnectService, type ConnectActor } from './connect.service';
import { ConnectTicketsService } from './connect-tickets.service';
import { adminError } from './connect-errors';

class RouteDto { @IsString() @Length(8, 64) customerId!: string }
/** 0.295 (§302, P31): switching a business ticket-rmm-v1 also maps needs this acknowledgement. */
class SwitchDto extends RouteDto { @IsOptional() @StrictBoolean() acknowledgeTicketRmmPairing?: boolean }
/**
 * The acknowledgement is the JSON value `true` in the request as sent, read from the raw body: the global
 * ValidationPipe converts implicitly, so "yes" or "false" would arrive at the DTO as true.
 */
const acknowledged = (req: Request) => (req.body as { acknowledgeTicketRmmPairing?: unknown } | undefined)?.acknowledgeTicketRmmPairing === true;

/**
 * Connected Applications → a connection → Alerts and tickets (0.274, §277,
 * K4). Platform Admins of the connection's operator tenant only (another
 * tenant's connection is not found). 404 while Connect is off. Switching a
 * business's alerts to Agit8or Connect asks `connect.pair` (it changes where
 * that business's tickets come from); going back to ticket-rmm-v1 restores
 * the default and asks the usual session. Both are audited.
 */
@ObjectScope('platform')
@NoSignedApproval()
@Controller('admin/connect/connections/:id')
@UseGuards(PlatformAdminGuard)
export class ConnectTicketsController {
  constructor(private readonly connect: ConnectService, private readonly tickets: ConnectTicketsService, private readonly stepUp: StepUpService) {}

  private static actor(a: ActorContext): ConnectActor { return { userId: a.userId, tenantId: a.tenantId }; }
  private static async run<T>(fn: () => Promise<T>): Promise<{ success: true; data: T }> {
    try { return { success: true, data: await fn() }; } catch (e) { throw adminError(e); }
  }

  @Get('alerts')
  @NoStepUp()
  @Header('Cache-Control', 'no-store')
  summary(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectTicketsController.run(() => this.tickets.summary(ConnectTicketsController.actor(a), id)); }

  @Post('alerts/switch')
  @StepUp('connect.pair')
  @HttpCode(200)
  @RateLimit(30)
  async switchToConnect(@Req() req: Request, @Actor() a: ActorContext, @Param('id') id: string, @Body() b: SwitchDto) {
    this.connect.assertEnabled();
    await this.stepUp.assert(req, 'connect.pair');
    return ConnectTicketsController.run(() => this.tickets.switchToConnect(ConnectTicketsController.actor(a), id, b.customerId, acknowledged(req)));
  }

  @Post('alerts/revert')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(30)
  revert(@Actor() a: ActorContext, @Param('id') id: string, @Body() b: RouteDto) {
    return ConnectTicketsController.run(() => this.tickets.revertToLegacy(ConnectTicketsController.actor(a), id, b.customerId));
  }
}
