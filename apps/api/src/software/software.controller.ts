import { BadRequestException, Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { SoftwareService } from './software.service';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Software deployment (0.34): the catalog of allowlisted winget packages and
 * deployments of one entry. Every route names its capability:
 *
 *   computers:view   reading the catalog, deployments and a computer's
 *                    managed software; and the deployment routes, whose
 *                    request is then decided per computer by
 *                    AccessPolicyService.evaluateAction (high risk: actions:request,
 *                    or a technician preset allowing higher-risk fixes)
 *   computers:edit   changing the catalog — and the service then requires the
 *                    business's own Business Owner (or a Platform Admin, who
 *                    alone changes global entries) and a fresh sign-in
 *
 * There is no approve or sign route (approval is on the approval signer's own
 * origin), and no upload route: nothing here accepts a file. An installer is
 * downloaded by each computer from winget's source and checked against the
 * pinned SHA-256 there.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'owner')
@Controller()
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SoftwareController {
  constructor(private readonly svc: SoftwareService, private readonly stepUp: StepUpService) {}

  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @ObjectScope('filtered', 'owner')
  @Get('software/catalog')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId?: string, @Query('archived') archived?: string) {
    return { success: true, data: await this.svc.list(actor, businessId, archived === '1') };
  }

  @StepUp('software.catalog')
  @ObjectScope('filtered', 'owner', 'platform')
  @Post('software/catalog')
  @RequireCapability(CAP.COMPUTERS_EDIT)
  @RateLimit(10)
  async create(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.create(actor, body, this.fresh(req)) };
  }

  /** Read a package's installer manifest from winget-pkgs (a bounded GET, no credentials), to pin its hash. */
  @ObjectScope('none')
  @Post('software/manifest-preview')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_EDIT)
  @RateLimit(10)
  async preview(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.previewManifest(actor, body) };
  }

  @Get('software/catalog/:id')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.get(actor, id) };
  }

  @StepUp('software.catalog')
  @ObjectScope('owner')
  @Post('software/catalog/:id')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_EDIT)
  @RateLimit(10)
  async update(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.update(actor, id, body, this.fresh(req)) };
  }

  @StepUp('software.catalog')
  @ObjectScope('owner')
  @Post('software/catalog/:id/archive')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_EDIT)
  @RateLimit(10)
  async archive(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.archive(actor, id, body, this.fresh(req)) };
  }

  @ObjectScope('endpoint', 'filtered', 'owner')
  @Get('software/deployments')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async deployments(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.listDeployments(actor, businessId) };
  }

  /** Bulk: a canary and rings. Each ring is requested separately and approved on the signer. */
  @Post('software/deployments')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(10)
  async createDeployment(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.createDeployment(actor, body) };
  }

  @ObjectScope('endpoint', 'owner')
  @Get('software/deployments/:id')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async deployment(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.detail(actor, id) };
  }

  @StepUp('actions.direct')
  @SignedApproval('plan')
  @Post('software/deployments/:id/rings/:ring/request')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(10)
  async requestRing(@Actor() actor: ActorContext, @Param('id') id: string, @Param('ring') ring: string, @Body() body: unknown, @Req() req: Request) {
    if (!/^[0-9]$/.test(ring)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'ring is 0 to 9' });
    return { success: true, data: await this.svc.requestRing(actor, id, Number(ring), body, this.fresh(req)) };
  }

  @Post('software/deployments/:id/pause')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async pause(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.setStatus(actor, id, 'pause', body) };
  }

  @Post('software/deployments/:id/resume')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async resume(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.setStatus(actor, id, 'resume', body) };
  }

  @Post('software/deployments/:id/cancel')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async cancel(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.setStatus(actor, id, 'cancel', body) };
  }

  /** The catalog as one computer sees it: detection state, last run, and whether Install / Uninstall is possible. */
  @Get('endpoints/:id/software/catalog')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async endpoint(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.endpointSoftware(actor, id) };
  }

  // ── 0.41: the searchable winget catalog, one-click install, removing a program ──

  /**
   * Search the server's copy of the winget community index (refreshed at most daily): ?q=name, publisher or id.
   * 0.43: with ?page= or ?pageSize= (at most 100), one page of the whole index instead — narrowed by q,
   * publisher and letter, sorted by name or relevance, each row marked with the catalogs holding it
   * (global, and ?businessId= or the caller's own business).
   */
  @ObjectScope('owner')
  @Get('software/winget/packages')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async wingetSearch(
    @Actor() actor: ActorContext, @Query('q') q?: string, @Query('page') page?: string, @Query('pageSize') pageSize?: string,
    @Query('sort') sort?: string, @Query('publisher') publisher?: string, @Query('letter') letter?: string, @Query('businessId') businessId?: string,
  ) {
    return { success: true, data: await this.svc.wingetSearch(actor, typeof q === 'string' ? q : undefined, { page, pageSize, sort, publisher, letter, businessId }) };
  }

  /** Read the index now (Platform Admin; refused within an hour of the last read). */
  @ObjectScope('platform')
  @Post('software/winget/refresh')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_EDIT)
  @RateLimit(3)
  async wingetRefresh(@Actor() actor: ActorContext) {
    return { success: true, data: await this.svc.wingetRefresh(actor) };
  }

  /** Add a package from the search to a catalog: installer and detection rule from its manifest; fresh sign-in, audited. */
  @StepUp('software.catalog')
  @ObjectScope('filtered', 'owner', 'platform')
  @Post('software/winget/catalog')
  @RequireCapability(CAP.COMPUTERS_EDIT)
  @RateLimit(10)
  async wingetAdd(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.addFromWinget(actor, body, this.fresh(req)) };
  }

  /**
   * 0.43: add up to 25 packages from the index to one catalog in one request: one fresh sign-in, each package
   * through the same manifest read, installer choice and detection rule as one, audited one entry each, and a
   * result per package. Each package is one bounded manifest fetch, so this is three a minute.
   */
  @StepUp('software.catalog')
  @ObjectScope('owner', 'platform')
  @Post('software/winget/catalog/bulk')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_EDIT)
  @RateLimit(3)
  async wingetAddMany(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.addManyFromWinget(actor, body, this.fresh(req)) };
  }

  /** One click: the package's catalog entry (reused or made) and a one-computer install, in one request. */
  @StepUp('actions.direct', 'software.catalog')
  @SignedApproval('plan')
  @Post('endpoints/:id/software/winget-install')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(10)
  async quickInstall(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.quickInstall(actor, id, body, this.fresh(req)) };
  }

  /** 0.255 (§257): the curated application catalog, each entry with its validation state in words. */
  @ObjectScope('none')
  @Get('software/curated')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async curated(@Actor() actor: ActorContext) {
    return { success: true, data: await this.svc.curatedList(actor) };
  }

  /**
   * 0.255 (§257): install a curated application on one computer — the one-click path, naming a catalog id
   * (never a package id or URL); the computer refuses an installer whose Authenticode signer is not the entry's.
   */
  @StepUp('actions.direct', 'software.catalog')
  @SignedApproval('plan')
  @Post('endpoints/:id/software/curated-install')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(10)
  async curatedInstall(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.curatedInstall(actor, id, body, this.fresh(req)) };
  }

  /** Uninstall a program from the installed-software inventory: windows.software.remove@1, high risk. */
  @StepUp('actions.direct')
  @SignedApproval('plan')
  @Post('endpoints/:id/software/remove-program')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(10)
  async removeProgram(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.removeProgram(actor, id, body, this.fresh(req)) };
  }

  /** One computer: a one-ring deployment whose plan awaits two approvals on the signer. */
  @StepUp('actions.direct')
  @SignedApproval('plan')
  @Post('endpoints/:id/software/:entryId/:operation')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(10)
  async single(@Actor() actor: ActorContext, @Param('id') id: string, @Param('entryId') entryId: string, @Param('operation') operation: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.single(actor, id, entryId, operation, body, this.fresh(req)) };
  }
}
