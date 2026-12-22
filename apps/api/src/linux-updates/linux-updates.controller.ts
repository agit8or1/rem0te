import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Put, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { Public } from '../common/decorators/public.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { LinuxUpdatesService } from './linux-updates.service';

/**
 * Linux update inventory, approval rules and package approvals (0.258, §260).
 * Every route is decided in LinuxUpdatesService: computers:view on the device
 * to read it, actions:request on the device to request an approval, approver
 * reach over the whole customer to approve, deny, defer, revoke or change the
 * rules (never one's own request). No route installs, scans or restarts
 * anything: those arrive with the management worker's signed plans.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint')
@Controller()
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class LinuxUpdatesController {
  constructor(private readonly svc: LinuxUpdatesService) {}

  // 0.258.1: 'filtered' too: the CVE context reads the device's third-party view (VulnAppsService.forDevice, endpointVisibilityWhere).
  @ObjectScope('endpoint', 'filtered', 'owner')
  @Get('endpoints/:id/linux-updates')
  async endpoint(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.endpointView(actor, id) };
  }

  @Post('endpoints/:id/linux-updates/forget-key')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async forgetKey(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forgetKey(actor, id) };
  }

  @ObjectScope('customer', 'filtered', 'owner')
  @Get('linux-updates/pending')
  @RateLimit(60)
  async pending(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.svc.pending(actor, businessId) };
  }

  @ObjectScope('none')
  @AuthorizedInHandler('signed-in')
  @Get('linux-updates/rule-templates')
  templates() {
    return { success: true, data: this.svc.templates() };
  }

  @ObjectScope('customer', 'owner')
  @Get('linux-updates/rules')
  async rules(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.svc.rulesView(actor, businessId) };
  }

  @ObjectScope('customer', 'owner')
  @Put('linux-updates/rules')
  @RateLimit(10)
  async setRules(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.setRules(actor, body) };
  }

  @ObjectScope('endpoint', 'owner')
  @Post('linux-updates/decisions')
  @HttpCode(HttpStatus.OK)
  @RateLimit(30)
  async decide(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.decide(actor, body) };
  }

  @ObjectScope('endpoint', 'owner')
  @Post('linux-updates/revoke')
  @HttpCode(HttpStatus.OK)
  @RateLimit(30)
  async revoke(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.revoke(actor, body) };
  }
}

/**
 * The Linux management worker's signed scan statement (0.258, §260). Public:
 * the device secret authenticates the computer, and the statement's signature
 * is checked under the key pinned for its enrolment identity.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('credential')
@Controller('linux-updates')
export class LinuxUpdatesDeviceController {
  constructor(private readonly svc: LinuxUpdatesService) {}

  @Post('scan')
  @Public()
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async scan(@Body() body: unknown) {
    return { success: true, data: await this.svc.ingest(body) };
  }
}
