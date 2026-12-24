import { Controller, Get, HttpCode, HttpStatus, Param, Post, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { PlatformAdminGuard } from '../common/guards/platform-admin.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { DeviceDuplicatesService } from './duplicates.service';

/**
 * 0.283 (§290, dm.duplicate-detection): suggested duplicate computers.
 *
 *   GET  /device-duplicates?businessId=&state=  the review list (computers:view;
 *                                               both computers visible to the caller)
 *   POST /device-duplicates/:id/confirm          retire the older as replaced and link it
 *                                               (computers:remove; audited, one transaction)
 *   POST /device-duplicates/:id/dismiss          dismiss for good (computers:edit; audited)
 *   GET  /endpoints/:id/duplicates              the device page's notice and lineage (computers:view)
 *
 * Every refusal of another business's suggestion or computer is a 404.
 */
@NoStepUp()
@NoSignedApproval()
@Controller()
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class DeviceDuplicatesController {
  constructor(private readonly svc: DeviceDuplicatesService) {}

  @ObjectScope('filtered')
  @Get('device-duplicates')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId?: string, @Query('state') state?: string) {
    return { success: true, data: await this.svc.list(actor, { businessId, state }) };
  }

  @ObjectScope('endpoint')
  @Post('device-duplicates/:id/confirm')
  @RequireCapability(CAP.COMPUTERS_REMOVE)
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async confirm(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.confirm(actor, id) };
  }

  @ObjectScope('endpoint')
  @Post('device-duplicates/:id/dismiss')
  @RequireCapability(CAP.COMPUTERS_EDIT)
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async dismiss(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.dismiss(actor, id) };
  }

  @ObjectScope('endpoint', 'filtered')
  @Get('endpoints/:id/duplicates')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async forEndpoint(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forEndpoint(actor, id) };
  }
}

/** POST /admin/device-duplicates/scan: a Platform Admin runs a sweep pass now (the guard, and again in the service). */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('platform')
@Controller('admin/device-duplicates')
@UseGuards(PlatformAdminGuard)
export class DeviceDuplicatesAdminController {
  constructor(private readonly svc: DeviceDuplicatesService) {}

  @Post('scan')
  @RateLimit(10)
  @HttpCode(HttpStatus.OK)
  async scan(@Actor() actor: ActorContext) {
    return { success: true, data: await this.svc.scanNow(actor) };
  }
}
