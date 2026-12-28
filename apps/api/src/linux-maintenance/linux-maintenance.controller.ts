import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, Post, Put, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { LinuxMaintenanceService } from './linux-maintenance.service';

/**
 * Linux maintenance schedules (0.260, §262). Every route is decided in
 * LinuxMaintenanceService: computers:view inside the customer to read
 * (assertEndpointInScope for one device), the Linux approvers' reach over
 * the whole customer to write. No route installs, scans or restarts
 * anything: the patch policy sweep asks for plans, inside the windows these
 * routes set, through the package-action releases' dispatchers.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'owner')
@Controller()
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class LinuxMaintenanceController {
  constructor(private readonly svc: LinuxMaintenanceService) {}

  @ObjectScope('none')
  @AuthorizedInHandler('signed-in')
  @Get('linux-maintenance/templates')
  templates() {
    return { success: true, data: this.svc.templates() };
  }

  @ObjectScope('customer', 'filtered', 'owner')
  @Get('linux-maintenance/policies')
  @RateLimit(60)
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.svc.list(actor, businessId) };
  }

  @Post('linux-maintenance/policies')
  @RateLimit(20)
  async create(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.create(actor, body) };
  }

  @Put('linux-maintenance/policies/:id')
  @RateLimit(20)
  async update(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.update(actor, id, body) };
  }

  /** 0.304: send the schedule to the approval signer, where two other people approve it. */
  @Post('linux-maintenance/policies/:id/sign')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async sign(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.proposeToSigner(actor, id) };
  }

  @Post('linux-maintenance/policies/:id/delete')
  @HttpCode(HttpStatus.OK)
  @RateLimit(20)
  async remove(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.remove(actor, id, body) };
  }

  @Put('linux-maintenance/timezone')
  @RateLimit(20)
  async timezone(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.setTimezone(actor, body) };
  }

  @ObjectScope('customer', 'endpoint', 'owner')
  @Post('linux-maintenance/assignments')
  @HttpCode(HttpStatus.OK)
  @RateLimit(30)
  async assign(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.assign(actor, body) };
  }

  @Delete('linux-maintenance/assignments/:id')
  @RateLimit(30)
  async unassign(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.unassign(actor, id) };
  }

  @ObjectScope('customer', 'filtered')
  @Get('linux-maintenance/calendar')
  @RateLimit(60)
  async calendar(@Actor() actor: ActorContext, @Query('businessId') businessId: string, @Query('days') days: string) {
    return { success: true, data: await this.svc.calendar(actor, businessId, days) };
  }

  @ObjectScope('endpoint')
  @Get('endpoints/:id/linux-maintenance')
  @RateLimit(120)
  async device(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.effectiveForDevice(actor, id) };
  }
}
