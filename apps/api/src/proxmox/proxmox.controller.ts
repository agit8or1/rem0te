import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { Public } from '../common/decorators/public.decorator';
import { RateLimit } from '../common/throttling';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { ProxmoxService } from './proxmox.service';
import { PveRolloutService } from './pve-rollout.service';

/**
 * Proxmox VE (0.275, §278–§280): clusters, nodes and guests as their nodes'
 * signed discoveries show them, rolling maintenance one node at a time, and
 * LXC Method B. Every route is decided in its service: a cluster is seen
 * through the node devices this person sees; a request is a signed plan made
 * by ActionsService.createPlan (access level, containment, worker readiness,
 * one at a time per device); starting, resuming or canceling a rolling
 * maintenance and linking a container need the Linux approvers' reach over
 * the customer. There is no approve route: approval happens on the signer.
 */
@StepUp('actions.direct')
@SignedApproval('plan')
@ObjectScope('endpoint', 'owner')
@Controller()
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class ProxmoxController {
  constructor(private readonly svc: ProxmoxService, private readonly rollouts: PveRolloutService, private readonly stepUp: StepUpService) {}

  /** Direct mode (0.40) needs a fresh sign-in; ActionsService.createPlan checks it. */
  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('customer', 'filtered')
  @Get('proxmox/clusters')
  @RateLimit(60)
  async clusters(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.svc.clusters(actor, businessId) };
  }

  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('customer', 'filtered', 'owner')
  @Get('proxmox/clusters/:id')
  async cluster(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.cluster(actor, id) };
  }

  /** linux.pve.discover@1 on a node. */
  @Post('endpoints/:id/proxmox/discover')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit(10)
  async discover(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.requestDiscover(actor, id, body, this.fresh(req)) };
  }

  /** Start a rolling maintenance; its steps are plans the sweep asks for, one node at a time. */
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('proxmox/clusters/:id/rollouts')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit(5)
  async createRollout(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.rollouts.create(actor, id, body) };
  }

  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('customer', 'filtered')
  @Get('proxmox/rollouts/:id')
  async rollout(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.rollouts.get(actor, id) };
  }

  /** Move a running rollout on now (the minute sweep does the same); it may ask for the next step's plan. */
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('proxmox/rollouts/:id/advance')
  @HttpCode(HttpStatus.OK)
  @RateLimit(20)
  async advance(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.rollouts.advanceNow(actor, id) };
  }

  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('proxmox/rollouts/:id/resume')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async resume(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.rollouts.resume(actor, id, body) };
  }

  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('proxmox/rollouts/:id/cancel')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async cancel(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.rollouts.cancel(actor, id, body) };
  }

  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('customer', 'endpoint', 'filtered')
  @Get('proxmox/guests/:id')
  async guest(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.guest(actor, id) };
  }

  /** linux.pve.ct.packages.scan@1 mode scan (Method B). */
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('proxmox/guests/:id/scan')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit(10)
  async ctScan(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.ctScan(actor, id, body, this.fresh(req)) };
  }

  /** linux.pve.ct.packages.scan@1 mode preview (Method B). */
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('proxmox/guests/:id/preview')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit(10)
  async ctPreview(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.ctPreview(actor, id, body, this.fresh(req)) };
  }

  /** linux.pve.ct.restart@1 (Method B). */
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('proxmox/guests/:id/restart')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit(5)
  async ctRestart(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.ctRestart(actor, id, body, this.fresh(req)) };
  }

  /** Link a container to the endpoint enrolled inside it (Method A), or unlink it. */
  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('proxmox/guests/:id/link')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async link(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.link(actor, id, body) };
  }

  /** 0.276 (§281): set or clear the cluster's backup policy. The Linux approvers' reach; audited. */
  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('customer', 'filtered', 'owner')
  @Post('proxmox/clusters/:id/backup-policy')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async backupPolicy(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.setBackupPolicy(actor, id, body) };
  }

  /** 0.311 (§317): set or clear one container's approval rule and window (scan and preview only). The Linux approvers' reach; audited. */
  @NoStepUp()
  @NoSignedApproval()
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('proxmox/guests/:id/ct-policy')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async ctPolicy(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.setCtPolicy(actor, id, body) };
  }

  /** 0.276 (§282): linux.pve.snapshot@1 of one guest, before patching. Never a rollback, a deletion or a restore. */
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('proxmox/guests/:id/snapshot')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit(5)
  async snapshot(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.snapshot(actor, id, body, this.fresh(req)) };
  }

  /** linux.pve.ct.packages.install@1 from a completed preview (Method B). */
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('proxmox/ct-txns/:id/install')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit(5)
  async ctInstall(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.ctInstall(actor, id, body, this.fresh(req)) };
  }
}

/**
 * A Proxmox VE node's signed discovery and a container's signed scan from its
 * node (0.275, §278, §280). Public: the device secret authenticates the
 * computer, and the statement must name it and verify under the key pinned
 * for its enrolment identity (its first signed Linux scan's).
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('credential')
@Controller('proxmox')
export class ProxmoxDeviceController {
  constructor(private readonly svc: ProxmoxService) {}

  @Post('discovery')
  @Public()
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async discovery(@Body() body: unknown) {
    return { success: true, data: await this.svc.ingestDiscovery(body) };
  }

  @Post('ct-scan')
  @Public()
  @RateLimit(60)
  @HttpCode(HttpStatus.OK)
  async ctScan(@Body() body: unknown) {
    return { success: true, data: await this.svc.ingestCtScan(body) };
  }
}
