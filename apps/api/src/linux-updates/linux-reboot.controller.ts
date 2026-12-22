import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Put, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { Public } from '../common/decorators/public.decorator';
import { RateLimit } from '../common/throttling';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { LinuxRebootService } from './linux-reboot.service';
import { LinuxRingsService } from './linux-rings.service';

/**
 * A Linux computer's reboot and service restart (0.261, §263). Reading needs
 * computers:view; a request needs AccessPolicyService.evaluateAction at high
 * risk and actions:request on the device, and becomes a plan its approvers
 * sign (linux.reboot@1 or linux.services.restart@1). No route reboots or
 * restarts anything itself.
 */
@StepUp('actions.direct')
@SignedApproval('plan')
@ObjectScope('endpoint', 'owner')
@Controller()
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class LinuxRebootController {
  constructor(private readonly svc: LinuxRebootService, private readonly stepUp: StepUpService) {}

  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @NoStepUp()
  @NoSignedApproval()
  @Get('endpoints/:id/linux-reboot')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async view(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.deviceView(actor, id) };
  }

  /** linux.reboot@1: ask for a reboot of this computer. */
  @Post('endpoints/:id/linux-reboot')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async reboot(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.requestReboot(actor, id, body, this.fresh(req)) };
  }

  /** linux.services.restart@1: ask for services the latest scan listed to be restarted. */
  @Post('endpoints/:id/linux-services/restart')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async restart(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.requestRestart(actor, id, body, this.fresh(req)) };
  }
}

/**
 * A customer's Linux reboot policy and reboots, and Linux deployment rings
 * (0.261, §263). Every route is decided in its service: the customer in
 * scope to read (and only the devices this person sees), approver reach over
 * the whole customer to change the policy, record a recovery or manage a
 * deployment. Nothing here requests a plan.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'owner')
@Controller('linux-updates')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class LinuxRolloutController {
  constructor(private readonly reboots: LinuxRebootService, private readonly rings: LinuxRingsService) {}

  @Get('reboot-policy')
  async policy(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.reboots.policyView(actor, businessId) };
  }

  @Put('reboot-policy')
  @RateLimit(10)
  async setPolicy(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.reboots.setPolicy(actor, body) };
  }

  @ObjectScope('customer', 'filtered')
  @Get('reboots')
  @RateLimit(60)
  async rebootList(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.reboots.customerView(actor, businessId) };
  }

  @ObjectScope('endpoint', 'owner')
  @Post('reboots/:id/resolve')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async resolve(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.reboots.resolve(actor, id, body) };
  }

  @ObjectScope('customer', 'endpoint', 'owner')
  @Get('deployments')
  async deployments(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.rings.list(actor, businessId) };
  }

  @ObjectScope('customer', 'endpoint', 'owner')
  @Post('deployments')
  @RateLimit(10)
  async create(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.rings.create(actor, body) };
  }

  @ObjectScope('endpoint', 'owner')
  @Get('deployments/:id')
  async deployment(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.rings.detail(actor, id) };
  }

  @ObjectScope('endpoint', 'owner')
  @Post('deployments/:id/advance')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async advance(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.rings.advance(actor, id) };
  }

  @ObjectScope('endpoint', 'owner')
  @Post('deployments/:id/pause')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async pause(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.rings.setStatus(actor, id, 'pause', body) };
  }

  @ObjectScope('endpoint', 'owner')
  @Post('deployments/:id/resume')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async resume(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.rings.setStatus(actor, id, 'resume', body) };
  }

  @ObjectScope('endpoint', 'owner')
  @Post('deployments/:id/cancel')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async cancel(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.rings.setStatus(actor, id, 'cancel', body) };
  }
}

/**
 * The Linux management worker's signed check after a reboot it scheduled
 * (0.261, §263). Public: the device secret authenticates the computer, and
 * the check must name it and verify under the key pinned for its enrolment
 * identity.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('credential')
@Controller('linux-updates')
export class LinuxRebootDeviceController {
  constructor(private readonly svc: LinuxRebootService) {}

  @Post('reboot-check')
  @Public()
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async rebootCheck(@Body() body: unknown) {
    return { success: true, data: await this.svc.ingestCheck(body) };
  }
}
