import { BadRequestException, Body, Controller, Get, Header, HttpCode, Param, Post, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { ArrayMaxSize, IsArray, IsIn, IsOptional, IsString, Length, MaxLength } from 'class-validator';
import { StrictBoolean } from '../common/strict-boolean';
import { PlatformAdminGuard } from '../common/guards/platform-admin.guard';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';
import { RateLimit } from '../common/throttling';
import { StepUpService } from '../auth/step-up.service';
import { ConnectService, KILL_BLOCKED, type ConnectActor } from './connect.service';
import { ConnectKillSwitch } from './connect-kill-switch.service';
import { ConnectAssetLinksService } from './connect-asset-links.service';
import { ConnectSyncService } from './connect-sync.service';
import { ConnectDirectoryService } from './connect-directory.service';
import { ConnectTicketsService } from './connect-tickets.service';
import { adminError } from './connect-errors';

class AddDto {
  @IsString() @Length(1, 80) name!: string;
  @IsString() @Length(8, 512) url!: string;
  @IsOptional() @StrictBoolean() allowPrivate?: boolean;
  @IsOptional() @IsString() @MaxLength(20_000) caPem?: string;
}
class PairCodeDto {
  @IsString() @Length(1, 32) code!: string;
  @IsArray() @ArrayMaxSize(32) @IsString({ each: true }) requestedScopes!: string[];
}
class ScopesDto {
  @IsArray() @ArrayMaxSize(32) @IsString({ each: true }) requestedScopes!: string[];
}
class CallbackDto { @IsString() @Length(1, 12_000) query!: string }
class ReviewDto { @IsString() @Length(1, 4096) invitation!: string }
class DecideDto {
  @IsString() @Length(1, 4096) invitation!: string;
  @IsString() @Length(1, 128) state!: string;
  @IsString() @Length(0, 80) name!: string;
  @StrictBoolean() approve!: boolean;
}
class InviteDto {
  @IsString() @Length(1, 80) name!: string;
  @IsArray() @ArrayMaxSize(8) @IsString({ each: true }) peerEgress!: string[];
}
class IdentityDto {
  @IsOptional() @StrictBoolean() allowPrivate?: boolean;
  @IsOptional() @IsString() @MaxLength(20_000) caPem?: string;
}
class RetryDto {
  @IsOptional() @IsArray() @ArrayMaxSize(500) @IsString({ each: true }) eventIds?: string[];
}
class KillDto { @IsOptional() @IsString() @MaxLength(200) reason?: string }
class AutoRotateDto { @StrictBoolean() autoRotate!: boolean }
class AssetDecisionDto {
  @IsString() @Length(36, 36) assetLinkId!: string;
  @IsIn(['confirm', 'dismiss', 'unlink']) action!: 'confirm' | 'dismiss' | 'unlink';
}
class ApproveDto {
  @StrictBoolean() sasConfirmed!: boolean;
  @IsArray() @ArrayMaxSize(32) @IsString({ each: true }) inboundScopes!: string[];
  @IsOptional() @IsArray() @ArrayMaxSize(32) @IsString({ each: true }) requestedScopes?: string[];
  @IsOptional() @IsArray() @ArrayMaxSize(8) @IsString({ each: true }) peerEgress?: string[];
}

/**
 * Settings → Integrations → Connected Applications (0.271, §274): Platform
 * Admins of an operator tenant, on that tenant's connections only (the
 * service filters every query on the actor's tenant). Pairing, Quick Connect
 * authorisation, invitation codes and approval ask `connect.pair` (the
 * protocol's step-up at pairing; on by default, the owner's decision (2026-12-23) recorded in
 * §274); releasing the kill switch asks `connect.killswitch.release` (0.297,
 * §304, on by default). Every route answers 404 while Connect is off.
 */
@ObjectScope('platform')
@NoSignedApproval()
@Controller('admin/connect')
@UseGuards(PlatformAdminGuard)
export class ConnectAdminController {
  constructor(private readonly connect: ConnectService, private readonly stepUp: StepUpService, private readonly sync: ConnectSyncService, private readonly directory: ConnectDirectoryService, private readonly tickets: ConnectTicketsService, private readonly kill: ConnectKillSwitch, private readonly assets: ConnectAssetLinksService) {}

  private static actor(a: ActorContext): ConnectActor { return { userId: a.userId, tenantId: a.tenantId }; }
  private static async run<T>(fn: () => Promise<T>): Promise<{ success: true; data: T }> {
    try { return { success: true, data: await fn() }; } catch (e) { throw adminError(e); }
  }

  @Get('status')
  @NoStepUp()
  @Header('Cache-Control', 'no-store')
  status(@Actor() a: ActorContext) { return ConnectAdminController.run(() => this.connect.status(ConnectAdminController.actor(a))); }

  @Get('connections')
  @NoStepUp()
  @Header('Cache-Control', 'no-store')
  list(@Actor() a: ActorContext) { return ConnectAdminController.run(() => this.connect.list(ConnectAdminController.actor(a))); }

  @Get('connections/:id')
  @NoStepUp()
  @Header('Cache-Control', 'no-store')
  get(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.detail(ConnectAdminController.actor(a), id)); }

  /**
   * K1's detail plus, from 0.272 (§275, K2), the sync section and its controls: null and none when sync cannot work here;
   * and from 0.273 (§276, K3) the customer directory in brief (null: never negotiated, nothing linked or offered).
   */
  private async detail(actor: ConnectActor, id: string) {
    const d = await this.connect.get(actor, id);
    const c = await this.connect.ownedConnection(actor, id);
    const sync = await this.sync.summary(c);
    const directory = await this.directory.brief(c);
    // 0.274 (§277, K4): rem0te-clientst0r/1 in brief (null: never negotiated, nothing switched or correlated on it).
    const tickets = await this.tickets.brief(c);
    // 0.287 (§294): the compact diagnostics, and no Sync now while the kill switch is engaged.
    const diagnostics = await this.sync.diagnostics(c, sync);
    const assetLinks = await this.assets.brief(c);
    const syncActions = this.sync.actions(c, sync).filter((x) => !diagnostics.killSwitch || !KILL_BLOCKED.has(x));
    return { ...d, sync, directory, tickets, diagnostics, assetLinks, allowedActions: [...d.allowedActions, ...syncActions] };
  }

  @ObjectScope('platform', 'owner')
  @Post('connections')
  @NoStepUp()
  @RateLimit(20)
  add(@Actor() a: ActorContext, @Body() b: AddDto) { return ConnectAdminController.run(() => this.connect.add(ConnectAdminController.actor(a), b)); }

  @Post('connections/:id/pair-code')
  @StepUp('connect.pair')
  @HttpCode(200)
  @RateLimit(10)
  async pairCode(@Req() req: Request, @Actor() a: ActorContext, @Param('id') id: string, @Body() b: PairCodeDto) {
    this.connect.assertEnabled();
    await this.stepUp.assert(req, 'connect.pair');
    return ConnectAdminController.run(() => this.connect.pairWithCode(ConnectAdminController.actor(a), id, b));
  }

  @ObjectScope('platform', 'owner')
  @Post('connections/:id/quick-connect')
  @StepUp('connect.pair')
  @HttpCode(200)
  @RateLimit(10)
  async quickConnect(@Req() req: Request, @Actor() a: ActorContext, @Param('id') id: string, @Body() b: ScopesDto) {
    this.connect.assertEnabled();
    await this.stepUp.assert(req, 'connect.pair');
    return ConnectAdminController.run(() => this.connect.startQuickConnect(ConnectAdminController.actor(a), id, b));
  }

  @Post('quick-connect/callback')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(10)
  callback(@Actor() a: ActorContext, @Body() b: CallbackDto) { return ConnectAdminController.run(() => this.connect.quickConnectCallback(ConnectAdminController.actor(a), b.query)); }

  @Post('quick-connect/review')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(20)
  review(@Actor() a: ActorContext, @Body() b: ReviewDto) { return ConnectAdminController.run(() => this.connect.reviewInvitation(ConnectAdminController.actor(a), b.invitation)); }

  @ObjectScope('platform', 'owner')
  @Post('quick-connect/decide')
  @StepUp('connect.pair')
  @HttpCode(200)
  @RateLimit(10)
  async decide(@Req() req: Request, @Actor() a: ActorContext, @Body() b: DecideDto) {
    this.connect.assertEnabled();
    const actor = ConnectAdminController.actor(a);
    const { invitation, state, name, approve } = b;
    if (approve === false) {
      return ConnectAdminController.run(() => this.connect.decideInvitation(actor, { invitation, state, name }, 'decline'));
    }
    if (approve !== true) throw new BadRequestException('Expected a boolean invitation decision');
    await this.stepUp.assert(req, 'connect.pair');
    return ConnectAdminController.run(() => this.connect.decideInvitation(actor, { invitation, state, name }, 'approve'));
  }

  @ObjectScope('platform', 'owner')
  @Post('invitations')
  @StepUp('connect.pair')
  @HttpCode(200)
  @RateLimit(10)
  async invite(@Req() req: Request, @Actor() a: ActorContext, @Body() b: InviteDto) {
    this.connect.assertEnabled();
    await this.stepUp.assert(req, 'connect.pair');
    return ConnectAdminController.run(() => this.connect.createInvite(ConnectAdminController.actor(a), b));
  }

  @Post('connections/:id/check-status')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(30)
  checkStatus(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.connect.checkStatus(ConnectAdminController.actor(a), id)); }

  @Post('connections/:id/verify-identity')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(10)
  verifyIdentity(@Actor() a: ActorContext, @Param('id') id: string, @Body() b: IdentityDto) { return ConnectAdminController.run(() => this.connect.verifyIdentity(ConnectAdminController.actor(a), id, b)); }

  @ObjectScope('platform', 'owner')
  @Post('connections/:id/grant')
  @StepUp('connect.pair')
  @HttpCode(200)
  @RateLimit(10)
  async approve(@Req() req: Request, @Actor() a: ActorContext, @Param('id') id: string, @Body() b: ApproveDto) {
    this.connect.assertEnabled();
    await this.stepUp.assert(req, 'connect.pair');
    return ConnectAdminController.run(() => this.connect.approve(ConnectAdminController.actor(a), id, b));
  }

  @Post('connections/:id/reject')
  @NoStepUp()
  @HttpCode(200)
  reject(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.connect.reject(ConnectAdminController.actor(a), id)); }

  @Post('connections/:id/test')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(20)
  test(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.connect.test(ConnectAdminController.actor(a), id)); }

  @Post('connections/:id/activate')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(20)
  activate(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.connect.activate(ConnectAdminController.actor(a), id)); }

  @Post('connections/:id/pause')
  @NoStepUp()
  @HttpCode(200)
  pause(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.connect.pause(ConnectAdminController.actor(a), id)); }

  @Post('connections/:id/resume')
  @NoStepUp()
  @HttpCode(200)
  resume(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.connect.resume(ConnectAdminController.actor(a), id)); }

  @Post('connections/:id/rotate-keys')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(10)
  rotate(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.connect.rotate(ConnectAdminController.actor(a), id)); }

  @Post('connections/:id/disconnect')
  @NoStepUp()
  @HttpCode(200)
  disconnect(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.connect.disconnect(ConnectAdminController.actor(a), id)); }

  // ── 0.272 (§275, K2): the sync engine's controls, offered only when they work (allowedActions) ──

  @Post('connections/:id/sync-now')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(10)
  syncNow(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(async () => { await this.sync.syncNow(ConnectAdminController.actor(a), id); return this.detail(ConnectAdminController.actor(a), id); }); }

  @Post('connections/:id/retry-failed')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(10)
  retryFailed(@Actor() a: ActorContext, @Param('id') id: string, @Body() b: RetryDto) {
    return ConnectAdminController.run(async () => { const r = await this.sync.retryFailed(ConnectAdminController.actor(a), id, b.eventIds); return { requeued: r.requeued, connection: await this.detail(ConnectAdminController.actor(a), id) }; });
  }

  @Post('connections/:id/sync-issues/:issueId/review')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(30)
  reviewIssue(@Actor() a: ActorContext, @Param('id') id: string, @Param('issueId') issueId: string) {
    return ConnectAdminController.run(async () => { await this.sync.reviewIssue(ConnectAdminController.actor(a), id, issueId); return this.detail(ConnectAdminController.actor(a), id); });
  }

  // ── 0.287 (§294, R11): the kill switch and scheduled rotation ─────────────────

  /**
   * Stop every Agit8or Connect send and receive of this operator tenant at once (PROTOCOL.md §12). Deletes,
   * revokes and cancels nothing; audited (CONNECT_KILL_SWITCH) in the same transaction. Asks nothing: it only
   * stops traffic, like Pause and Revoke.
   */
  @Post('kill-switch/engage')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(10)
  engageKill(@Actor() a: ActorContext, @Body() b: KillDto) {
    return ConnectAdminController.run(() => { this.connect.assertEnabled(); return this.kill.engage(ConnectAdminController.actor(a), b.reason); });
  }

  /**
   * Let traffic flow again: queued changes are sent from where they stopped. Audited. 0.297 (§304, the owner's
   * decision of 2026-12-24): asks connect.killswitch.release (default ask) before anything is read or written,
   * because releasing reopens every connection of the tenant; engaging above still asks nothing.
   */
  @Post('kill-switch/release')
  @StepUp('connect.killswitch.release')
  @HttpCode(200)
  @RateLimit(10)
  async releaseKill(@Req() req: Request, @Actor() a: ActorContext) {
    this.connect.assertEnabled();
    await this.stepUp.assert(req, 'connect.killswitch.release');
    return ConnectAdminController.run(() => this.kill.release(ConnectAdminController.actor(a)));
  }

  /** Scheduled rotation on or off for one connection (off: the reminder only). Audited. */
  @Post('connections/:id/rotation')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(20)
  autoRotate(@Actor() a: ActorContext, @Param('id') id: string, @Body() b: AutoRotateDto) {
    return ConnectAdminController.run(async () => { await this.connect.setAutoRotate(ConnectAdminController.actor(a), id, b.autoRotate); return this.detail(ConnectAdminController.actor(a), id); });
  }

  /** 0.287 (§294, connect.asset-links): this connection's asset links (suggestions only until K5 receives assets). */
  @Get('connections/:id/asset-links')
  @NoStepUp()
  @Header('Cache-Control', 'no-store')
  assetLinks(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.assets.list(ConnectAdminController.actor(a), id)); }

  /** A person confirms or dismisses a suggestion, or unlinks a link (kept). Audited (CONNECT_ASSET_LINK). */
  @Post('connections/:id/asset-links/decide')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(60)
  decideAsset(@Actor() a: ActorContext, @Param('id') id: string, @Body() b: AssetDecisionDto) {
    return ConnectAdminController.run(() => this.assets.decide(ConnectAdminController.actor(a), id, b.assetLinkId, b.action));
  }

  @Post('connections/:id/revoke')
  @NoStepUp()
  @HttpCode(200)
  revoke(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.connect.revoke(ConnectAdminController.actor(a), id)); }
}
