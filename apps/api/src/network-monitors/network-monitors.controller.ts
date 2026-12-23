import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, Patch, Post, Put, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { StepUpService } from '../auth/step-up.service';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';
import { NetworkMonitorsService } from './network-monitors.service';

/**
 * 0.270 (§273, mon.snmp-network): basic network monitors. Read-side: nothing
 * here changes a computer. Configuring needs monitoring:configure for the
 * whole customer (MonitoringAdminService.assertConfigure); an agent check
 * also needs computers:connect on the computer that runs it; the server
 * allowlist is a Platform Admin's, and changing it asks them to confirm it is
 * them (network.allowlist, on by default). No route probes anything itself.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@Controller('network-monitors')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class NetworkMonitorsController {
  constructor(private readonly svc: NetworkMonitorsService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @Get()
  async list(@Actor() a: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.list(a, typeof businessId === 'string' && businessId ? businessId : undefined) };
  }

  @ObjectScope('platform')
  @AuthorizedInHandler('platform-admin')
  @Get('settings')
  async settings(@Actor() a: ActorContext) { return { success: true, data: await this.svc.getSettings(a) }; }

  @ObjectScope('platform')
  @AuthorizedInHandler('platform-admin')
  @StepUp('network.allowlist')
  @Put('settings')
  @RateLimit(10)
  async setSettings(@Actor() a: ActorContext, @Body() body: unknown, @Req() req: Request) { return { success: true, data: await this.svc.setSettings(a, body, this.freshMethod(req)) }; }

  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post()
  @RateLimit(20)
  async create(@Actor() a: ActorContext, @Body() body: unknown) { return { success: true, data: await this.svc.create(a, body) }; }

  @ObjectScope('endpoint', 'filtered')
  @Patch(':id')
  @RateLimit(20)
  async update(@Actor() a: ActorContext, @Param('id') id: string, @Body() body: unknown) { return { success: true, data: await this.svc.update(a, id, body) }; }

  @Delete(':id')
  @RateLimit(20)
  async remove(@Actor() a: ActorContext, @Param('id') id: string) { return { success: true, data: await this.svc.remove(a, id) }; }

  @Post(':id/check')
  @HttpCode(HttpStatus.OK)
  @RateLimit(20)
  async check(@Actor() a: ActorContext, @Param('id') id: string) { return { success: true, data: await this.svc.checkNow(a, id) }; }
}
