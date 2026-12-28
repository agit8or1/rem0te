import { BadRequestException, Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Put, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { assertFresh } from '../security-controls/review';
import { PatchingService } from './patching.service';
import { PatchPolicyService } from './policies.service';
import { PatchSeriesService } from './series.service';
import { UserNoticeService } from './user-notice.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Staged Windows patching (v0.27). Reading posture, building deployments and
 * requesting rings. Like approved actions, there is no approve route: each
 * ring is approved on the approval signer's own origin.
 *
 * 0.32 adds installing from one computer's Patches tab (a one-computer
 * deployment that still needs two approvals) and patch policies. A policy
 * is approved on the signer too; creating or revoking one here needs a fresh
 * sign-in, and nothing here can approve one or sign under one.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'owner')
@Controller()
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class PatchingController {
  constructor(private readonly patching: PatchingService, private readonly policies: PatchPolicyService, private readonly series: PatchSeriesService, private readonly stepUp: StepUpService, private readonly notices: UserNoticeService) {}

  /** Patch policies (create, revoke): catalog key patching.policy (confirm-catalog.ts). */
  private fresh(req: Request) {
    assertFresh(this.freshMethod(req), { action: 'patching.policy' });
  }

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @Get('endpoints/:id/patches')
  async endpoint(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.patching.endpointPatches(actor, id) };
  }

  /** Two approvals, like any ring: this only builds the one-computer deployment and requests its canary. */
  @StepUp('actions.direct')
  @SignedApproval('plan')
  @Post('endpoints/:id/patches/install')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit(10)
  async install(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.patching.installOnEndpoint(actor, id, body, this.freshMethod(req)) };
  }

  @ObjectScope('platform')
  @Get('patching/preflight')
  async preflight(@Actor() actor: ActorContext) {
    return { success: true, data: await this.policies.preflight(actor) };
  }

  @ObjectScope('endpoint', 'owner')
  @Get('patching/policies')
  async listPolicies(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.policies.list(actor, businessId) };
  }

  @StepUp('patching.policy', 'policy.neverexpire')
  @SignedApproval('policy')
  @Post('patching/policies')
  @RateLimit(10)
  async createPolicy(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    this.fresh(req);
    return { success: true, data: await this.policies.create(actor, body, this.freshMethod(req)) };
  }

  // ── 0.245 (§242): feature upgrade policies — a separate, explicit kind ──
  // Proposed like any policy (a fresh sign-in, the author's reach and the
  // high-risk access decision on every computer, two approvers on the
  // signer), plus each computer's eligibility. Never run in this version: the
  // sweep only judges, and the signer refuses every plan under one. Detail
  // and revoke are the ordinary policy routes.

  @ObjectScope('endpoint', 'owner')
  @Get('patching/feature-upgrades')
  async listFeatureUpgrades(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.policies.listFeatureUpgrades(actor, businessId) };
  }

  @ObjectScope('filtered')
  @Get('patching/feature-upgrades/eligibility')
  @RateLimit(30)
  async featureEligibility(@Actor() actor: ActorContext, @Query('businessId') businessId: string, @Query('release') release: string) {
    return { success: true, data: await this.policies.featureEligibility(actor, { businessId, release }) };
  }

  // policy.neverexpire is declared because admit() can reach the never-expires grant; this route's DTO refuses neverExpires, so it is never asked here.
  @StepUp('patching.policy', 'policy.neverexpire')
  @SignedApproval('policy')
  @Post('patching/feature-upgrades')
  @RateLimit(10)
  async createFeatureUpgrade(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    this.fresh(req);
    return { success: true, data: await this.policies.createFeatureUpgrade(actor, body, this.freshMethod(req)) };
  }

  /** 0.53: a window's description and next openings, by the signer's own functions. Pure: reads and writes nothing. */
  @ObjectScope('none')
  @AuthorizedInHandler('signed-in')
  @Post('patching/window-preview')
  @HttpCode(HttpStatus.OK)
  @RateLimit(120)
  windowPreview(@Body() body: unknown) {
    return { success: true, data: this.policies.previewWindow(body) };
  }

  @Get('patching/policies/:id')
  async getPolicy(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.policies.detail(actor, id) };
  }

  @StepUp('patching.policy')
  @Post('patching/policies/:id/revoke')
  @HttpCode(HttpStatus.OK)
  async revokePolicy(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    this.fresh(req);
    return { success: true, data: await this.policies.revoke(actor, id, body) };
  }

  /** 0.253 (§254): notices to the person at the device and deferral limits. A fresh sign-in, like revoking; the portal's own setting, so no new approval. */
  @StepUp('patching.policy')
  @Put('patching/policies/:id/user-notice')
  @RateLimit(20)
  async setUserNotice(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    this.fresh(req);
    return { success: true, data: await this.policies.setUserNotice(actor, id, body) };
  }

  /** 0.253 (§254): a device's notices and deferrals: who deferred, when, how many remain. */
  @ObjectScope('endpoint')
  @Get('endpoints/:id/patch-notices')
  async endpointNotices(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.notices.forEndpoint(actor, id) };
  }

  // ── 0.50: company-wide and assignable policies, and each computer's setting ──

  @ObjectScope('endpoint', 'filtered')
  @Get('endpoints/:id/patch-policy')
  async endpointPolicy(@Actor() actor: ActorContext, @Param('id') id: string) {
    const eff = await this.series.effective(actor, id);
    // 0.54: what the policy that patches it will do about a restart (scope was checked by effective).
    const pid = eff.effective.policy?.id;
    const restart = pid ? await this.policies.restartPlanFor(pid, id, await this.policies.restartRequired(id)) : null;
    return { success: true, data: { ...eff, restart } };
  }

  /** computers:edit on that computer; the step-up is checked inside, after the change is known (setOverride). */
  @StepUp('patching.override')
  @ObjectScope('endpoint', 'filtered')
  @Put('endpoints/:id/patch-policy')
  @RateLimit(20)
  async setEndpointPolicy(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    const out = await this.series.setOverride(actor, id, body, this.freshMethod(req));
    return { success: true, data: { ...out, ...(await this.series.effective(actor, id, 'computers:edit')) } };
  }

  @ObjectScope('filtered', 'owner')
  @Get('patching/series')
  async listSeries(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.series.list(actor, businessId) };
  }

  @StepUp('patching.policy', 'policy.neverexpire')
  @SignedApproval('policy')
  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post('patching/series')
  @RateLimit(10)
  async createSeries(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    this.fresh(req);
    return { success: true, data: await this.series.create(actor, body, this.freshMethod(req)) };
  }

  @StepUp('patching.policy')
  @ObjectScope('owner')
  @Post('patching/series/:id/retire')
  @HttpCode(HttpStatus.OK)
  async retireSeries(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    this.fresh(req);
    return { success: true, data: await this.series.retire(actor, id, body) };
  }

  /** 0.118: which of the caller's computers are still offered a KB or CVE. Read only, computers:view (§112). */
  @ObjectScope('filtered')
  @Get('patching/references')
  @RateLimit(30)
  async references(@Actor() actor: ActorContext, @Query('q') q: string, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.patching.references(actor, q, businessId) };
  }

  @ObjectScope('filtered')
  @Get('patching/candidates')
  async candidates(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.patching.candidates(actor, businessId) };
  }

  @ObjectScope('endpoint', 'owner')
  @Get('patching/deployments')
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.patching.list(actor, businessId) };
  }

  @Post('patching/deployments')
  @RateLimit(10)
  async create(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.patching.create(actor, body) };
  }

  @ObjectScope('endpoint', 'owner')
  @Get('patching/deployments/:id')
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.patching.detail(actor, id) };
  }

  @StepUp('actions.direct')
  @SignedApproval('plan')
  @Post('patching/deployments/:id/rings/:ring/request')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit(10)
  async requestRing(@Actor() actor: ActorContext, @Param('id') id: string, @Param('ring') ring: string, @Body() body: unknown, @Req() req: Request) {
    if (!/^[0-9]$/.test(ring)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'ring is 0 to 9' });
    return { success: true, data: await this.patching.requestRing(actor, id, Number(ring), body, undefined, this.freshMethod(req)) };
  }

  @Post('patching/deployments/:id/pause')
  @HttpCode(HttpStatus.OK)
  async pause(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.patching.setStatus(actor, id, 'pause', body) };
  }

  @Post('patching/deployments/:id/resume')
  @HttpCode(HttpStatus.OK)
  async resume(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.patching.setStatus(actor, id, 'resume', body) };
  }

  @Post('patching/deployments/:id/cancel')
  @HttpCode(HttpStatus.OK)
  async cancel(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.patching.setStatus(actor, id, 'cancel', body) };
  }
}
