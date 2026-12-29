import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';
import { ThirdPartyPatchingService } from './third-party-patching.service';
import { ThirdPartySignedPolicyService } from './signed-policy.service';

/**
 * Third-party application patching (0.264, §267, pm.third-party-patching).
 *
 *   computers:view    the customer's and a device's view; requesting an
 *                     update, decided per device by AccessPolicyService.
 *                     evaluateAction (high risk) inside createPlan, as every
 *                     software install is
 *   patching:approve  deferring an application's updates; changing the
 *                     setting also needs the customer's software catalog
 *                     (its Business Owner in person, or a Platform Admin)
 *                     and a fresh sign-in (software.catalog)
 *
 * No route approves or signs: an update is a signed plan that waits on the
 * approval signer like any other.
 *
 * 0.317 (§328, pm.third-party-signed-policy): a customer's third-party update
 * policy is proposed here (patching:approve, the customer's software catalog,
 * a fresh sign-in) and approved once on the approval signer by two people;
 * the signer then signs ring plans inside it from the curated version feed it
 * verifies itself. The feed's status and a proposal of the next one are for
 * Platform Admins; publishing it is the release owner's, on the release
 * machine. Nothing here approves, signs or publishes.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'filtered', 'owner')
@Controller()
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class ThirdPartyPatchingController {
  constructor(private readonly svc: ThirdPartyPatchingService, private readonly signed: ThirdPartySignedPolicyService, private readonly stepUp: StepUpService) {}

  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  /** One customer: each curated application's devices by state, its rule, deferrals and automatic requests. */
  @Get('software/third-party')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async customer(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.customerView(actor, businessId) };
  }

  /** Change the customer's setting: on or off, each application's rule, the maintenance window. Revision-checked, audited. */
  @StepUp('software.catalog')
  @Post('software/third-party/settings')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.PATCHING_APPROVE)
  @RateLimit(10)
  async settings(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.saveSettings(actor, body, this.fresh(req)) };
  }

  /** Hold one application's updates for the customer or one device, 1 to 90 days. */
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('software/third-party/deferrals')
  @RequireCapability(CAP.PATCHING_APPROVE)
  @RateLimit(20)
  async defer(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.defer(actor, body) };
  }

  @ObjectScope('customer', 'endpoint', 'filtered')
  @Post('software/third-party/deferrals/:id/end')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.PATCHING_APPROVE)
  @RateLimit(20)
  async endDeferral(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.endDeferral(actor, id) };
  }

  /** Several devices of one customer to the newest version: one signed plan each, a result per device. */
  @StepUp('actions.direct', 'software.catalog')
  @SignedApproval('plan')
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Post('software/third-party/:curatedId/update')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async bulk(@Actor() actor: ActorContext, @Param('curatedId') curatedId: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.bulkUpdate(actor, curatedId, body, this.fresh(req)) };
  }

  /** 0.317 (§328): the customer's third-party update policy on the approval signer, what a new revision would carry, and the feed's state. */
  @ObjectScope('customer', 'filtered', 'owner')
  @Get('software/third-party/signed-policy')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async signedPolicy(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.signed.view(actor, businessId) };
  }

  /** 0.317 (§328): propose a new revision to the approval signer (two people approve it there); the one it replaces is revoked. */
  @StepUp('software.catalog')
  @ObjectScope('customer', 'filtered', 'owner')
  @Post('software/third-party/signed-policy')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.PATCHING_APPROVE)
  @RateLimit(5)
  async proposeSignedPolicy(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.proposeSignedPolicy(actor, body, this.fresh(req)) };
  }

  /** 0.317 (§328): revoke it on the approval signer, one-way. */
  @ObjectScope('customer', 'filtered', 'owner')
  @Post('software/third-party/signed-policy/revoke')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.PATCHING_APPROVE)
  @RateLimit(10)
  async revokeSignedPolicy(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.signed.revoke(actor, body) };
  }

  /** 0.317 (§328): Platform Admin: the curated version feed as published and as the signer verified it. */
  @ObjectScope('platform')
  @Get('software/third-party/curated-feed')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(20)
  async curatedFeed(@Actor() actor: ActorContext) {
    return { success: true, data: await this.signed.feedStatus(actor) };
  }

  /** 0.317 (§328): Platform Admin: a proposal of the next feed, from the winget index and winget-pkgs, for the release owner. Trusted by nothing. */
  @ObjectScope('platform')
  @Get('software/third-party/curated-feed/proposal')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async curatedFeedProposal(@Actor() actor: ActorContext) {
    return { success: true, data: await this.signed.feedProposal(actor) };
  }

  /** One device: each curated application installed, its state, rule, deferral, possible CVEs and updates. */
  @ObjectScope('endpoint', 'filtered', 'owner')
  @Get('endpoints/:id/software/third-party')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async device(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.deviceView(actor, id) };
  }

  /** One device, one application, to exactly the newest version the person saw. */
  @StepUp('actions.direct', 'software.catalog')
  @SignedApproval('plan')
  @ObjectScope('endpoint', 'owner')
  @Post('endpoints/:id/software/third-party/:curatedId/update')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(10)
  async update(@Actor() actor: ActorContext, @Param('id') id: string, @Param('curatedId') curatedId: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.requestUpdate(actor, id, curatedId, body, this.fresh(req)) };
  }
}
