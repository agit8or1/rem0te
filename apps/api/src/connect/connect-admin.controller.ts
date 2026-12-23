import { Body, Controller, Get, Header, HttpCode, Param, Post, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { ArrayMaxSize, IsArray, IsBoolean, IsOptional, IsString, Length, MaxLength } from 'class-validator';
import { PlatformAdminGuard } from '../common/guards/platform-admin.guard';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';
import { RateLimit } from '../common/throttling';
import { StepUpService } from '../auth/step-up.service';
import { ConnectService, type ConnectActor } from './connect.service';
import { adminError } from './connect-errors';

class AddDto {
  @IsString() @Length(1, 80) name!: string;
  @IsString() @Length(8, 512) url!: string;
  @IsOptional() @IsBoolean() allowPrivate?: boolean;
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
  @IsBoolean() approve!: boolean;
}
class InviteDto {
  @IsString() @Length(1, 80) name!: string;
  @IsArray() @ArrayMaxSize(8) @IsString({ each: true }) peerEgress!: string[];
}
class IdentityDto {
  @IsOptional() @IsBoolean() allowPrivate?: boolean;
  @IsOptional() @IsString() @MaxLength(20_000) caPem?: string;
}
class ApproveDto {
  @IsBoolean() sasConfirmed!: boolean;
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
 * §274). Every route answers 404 while Connect is off.
 */
@ObjectScope('platform')
@NoSignedApproval()
@Controller('admin/connect')
@UseGuards(PlatformAdminGuard)
export class ConnectAdminController {
  constructor(private readonly connect: ConnectService, private readonly stepUp: StepUpService) {}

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
  get(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.connect.get(ConnectAdminController.actor(a), id)); }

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
    if (b.approve) await this.stepUp.assert(req, 'connect.pair');
    return ConnectAdminController.run(() => this.connect.decideInvitation(ConnectAdminController.actor(a), b));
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

  @Post('connections/:id/revoke')
  @NoStepUp()
  @HttpCode(200)
  revoke(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectAdminController.run(() => this.connect.revoke(ConnectAdminController.actor(a), id)); }
}
