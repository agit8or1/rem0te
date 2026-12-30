import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';
import { LinuxPackagesService } from './linux-packages.service';
import { LinuxSoftwareService } from './linux-software.service';

/**
 * The Linux package actions (0.259, §261): scan, refresh, preview, download,
 * install, verify and retry, each a signed plan the approval signer signs and
 * the management worker verifies, made by ActionsService.createPlan. There is
 * no approve route here: approval happens on the signer. Reads need View
 * devices on the device; requests are decided per device by createPlan
 * (access level, containment, worker readiness, one at a time).
 */
@StepUp('actions.direct')
@SignedApproval('plan')
@ObjectScope('endpoint', 'owner')
@Controller()
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class LinuxPackagesController {
  constructor(private readonly svc: LinuxPackagesService, private readonly stepUp: StepUpService, private readonly sw: LinuxSoftwareService) {}

  /** Direct mode (0.40) needs a fresh sign-in; ActionsService.createPlan checks it. */
  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @NoStepUp()
  @NoSignedApproval()
  @Get('endpoints/:id/linux-packages')
  async endpoint(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.endpointView(actor, id) };
  }

  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('endpoint')
  @Get('endpoints/:id/linux-packages/history')
  async history(@Actor() actor: ActorContext, @Param('id') id: string, @Query('name') name?: string, @Query('arch') arch?: string) {
    return { success: true, data: await this.svc.history(actor, id, name, arch) };
  }

  @Post('endpoints/:id/linux-packages/scan')
  @RateLimit(10)
  async scan(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.scan(actor, id, body, this.fresh(req)) };
  }

  @Post('endpoints/:id/linux-packages/refresh')
  @RateLimit(10)
  async refresh(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.refresh(actor, id, body, this.fresh(req)) };
  }

  @Post('endpoints/:id/linux-packages/preview')
  @RateLimit(10)
  async preview(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.preview(actor, id, body, this.fresh(req)) };
  }

  /** 0.315 (pm.linux-new-package-install): install or remove one package at its exact edition; two approvers on the signer. */
  @Post('endpoints/:id/linux-packages/software')
  @RateLimit(10)
  async software(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.sw.request(actor, id, body, this.fresh(req)) };
  }

  @ObjectScope('customer', 'endpoint', 'owner')
  @Post('linux-packages/preview-many')
  @HttpCode(HttpStatus.OK)
  @RateLimit(5)
  async previewMany(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.previewMany(actor, body, this.fresh(req)) };
  }

  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('customer', 'filtered')
  @Get('linux-packages/transactions')
  @RateLimit(60)
  async forCustomer(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.svc.forCustomer(actor, businessId) };
  }

  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('endpoint')
  @Get('linux-packages/transactions/:id')
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.get(actor, id) };
  }

  @Post('linux-packages/transactions/:id/install')
  @RateLimit(10)
  async install(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.fromPreview(actor, id, body, 'install', this.fresh(req)) };
  }

  @Post('linux-packages/transactions/:id/download')
  @RateLimit(10)
  async download(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.fromPreview(actor, id, body, 'download', this.fresh(req)) };
  }

  @Post('linux-packages/transactions/:id/verify')
  @RateLimit(10)
  async verify(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.verify(actor, id, body, this.fresh(req)) };
  }

  @Post('linux-packages/transactions/:id/retry')
  @RateLimit(10)
  async retry(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.retry(actor, id, body, this.fresh(req)) };
  }
}
