import { Body, Controller, Get, Header, HttpCode, Param, Post, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { ArrayMaxSize, IsArray, IsIn, IsInt, IsOptional, IsString, Length } from 'class-validator';
import { PlatformAdminGuard } from '../common/guards/platform-admin.guard';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';
import { RateLimit } from '../common/throttling';
import { StepUpService } from '../auth/step-up.service';
import { ConnectService, type ConnectActor } from './connect.service';
import { ConnectDirectoryService } from './connect-directory.service';
import { adminError } from './connect-errors';

class ApplyDto {
  @IsString() @Length(36, 36) previewId!: string;
  // Each decision's shape is checked by checkDecisions (connect-directory-policy.ts): at most 500.
  @IsArray() @ArrayMaxSize(500) decisions!: unknown[];
}
class ResolveDto {
  @IsString() @Length(1, 128) remoteId!: string;
  @IsString() @Length(64, 64) review!: string;
  // 0.287 (§294): take_remote and keep_local per field (the name is the one customer-directory/1 carries); `source` is K3's word for take_remote.
  @IsIn(['source', 'take_remote', 'keep_local']) resolution!: 'source' | 'take_remote' | 'keep_local';
  @IsOptional() @IsIn(['name']) field?: 'name';
}
class OffersDto { @IsArray() @ArrayMaxSize(500) @IsString({ each: true }) customerIds!: string[] }
class LinkDto { @IsString() @Length(36, 36) linkId!: string }
class AuthorityDto {
  @IsString() @Length(36, 36) linkId!: string;
  @IsIn(['peer', 'local']) authority!: 'peer' | 'local';
}
class GrantDto {
  @IsString() @Length(36, 36) linkId!: string;
  @IsOptional() @IsArray() @ArrayMaxSize(32) @IsString({ each: true }) inboundEvents?: string[];
  @IsOptional() @IsArray() @ArrayMaxSize(32) @IsString({ each: true }) outboundEvents?: string[];
}
class PermissionsDto { @IsArray() @ArrayMaxSize(32) @IsString({ each: true }) inboundScopes!: string[] }
class SettingsDto { @IsInt() previewEveryHours!: number }

/**
 * Connected Applications → a connection → Customers (0.273, §276, K3): the
 * customer-directory/1 wizard's six options. Platform Admins of the
 * connection's operator tenant only (the service resolves every connection
 * through ConnectService.ownedConnection: another tenant's is not found).
 * Every route answers 404 while Connect is off.
 *
 * The approvals ask `connect.pair` (default ask; the owner's decision of
 * 2026-12-22): offering businesses to the other installation (the exporter's
 * explicit approval), making this server the name authority of a link (the
 * approved reverse direction), granting operational access for a linked
 * business, and changing what the other installation may do here. Importing
 * (create, link, rename) changes local records only and asks the usual
 * session; unlinking and revoking only remove.
 */
@ObjectScope('platform')
@NoSignedApproval()
@Controller('admin/connect/connections/:id')
@UseGuards(PlatformAdminGuard)
export class ConnectDirectoryController {
  constructor(private readonly connect: ConnectService, private readonly directory: ConnectDirectoryService, private readonly stepUp: StepUpService) {}

  private static actor(a: ActorContext): ConnectActor { return { userId: a.userId, tenantId: a.tenantId }; }
  private static async run<T>(fn: () => Promise<T>): Promise<{ success: true; data: T }> {
    try { return { success: true, data: await fn() }; } catch (e) { throw adminError(e); }
  }

  @Get('customers')
  @NoStepUp()
  @Header('Cache-Control', 'no-store')
  summary(@Actor() a: ActorContext, @Param('id') id: string) {
    return ConnectDirectoryController.run(async () => this.directory.summary(await this.connect.ownedConnection(ConnectDirectoryController.actor(a), id)));
  }

  @Post('customers/preview')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(40)
  @Header('Cache-Control', 'no-store')
  preview(@Actor() a: ActorContext, @Param('id') id: string) { return ConnectDirectoryController.run(() => this.directory.preview(ConnectDirectoryController.actor(a), id)); }

  @ObjectScope('platform', 'owner')
  @Post('customers/apply')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(20)
  apply(@Actor() a: ActorContext, @Param('id') id: string, @Body() b: ApplyDto) { return ConnectDirectoryController.run(() => this.directory.apply(ConnectDirectoryController.actor(a), id, b.previewId, b.decisions)); }

  @Post('customers/resolve')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(30)
  resolve(@Actor() a: ActorContext, @Param('id') id: string, @Body() b: ResolveDto) { return ConnectDirectoryController.run(() => this.directory.resolve(ConnectDirectoryController.actor(a), id, b)); }

  @ObjectScope('platform', 'owner')
  @Post('customers/offers')
  @StepUp('connect.pair')
  @HttpCode(200)
  @RateLimit(20)
  async offers(@Req() req: Request, @Actor() a: ActorContext, @Param('id') id: string, @Body() b: OffersDto) {
    this.connect.assertEnabled();
    await this.stepUp.assert(req, 'connect.pair');
    return ConnectDirectoryController.run(() => this.directory.setOffers(ConnectDirectoryController.actor(a), id, b.customerIds));
  }

  @ObjectScope('platform', 'owner')
  @Post('customers/authority')
  @StepUp('connect.pair')
  @HttpCode(200)
  @RateLimit(30)
  async authority(@Req() req: Request, @Actor() a: ActorContext, @Param('id') id: string, @Body() b: AuthorityDto) {
    this.connect.assertEnabled();
    await this.stepUp.assert(req, 'connect.pair');
    return ConnectDirectoryController.run(() => this.directory.setAuthority(ConnectDirectoryController.actor(a), id, b.linkId, b.authority));
  }

  @Post('customers/unlink')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(30)
  unlink(@Actor() a: ActorContext, @Param('id') id: string, @Body() b: LinkDto) { return ConnectDirectoryController.run(() => this.directory.unlink(ConnectDirectoryController.actor(a), id, b.linkId)); }

  @ObjectScope('platform', 'owner')
  @Post('customers/grants')
  @StepUp('connect.pair')
  @HttpCode(200)
  @RateLimit(30)
  async grant(@Req() req: Request, @Actor() a: ActorContext, @Param('id') id: string, @Body() b: GrantDto) {
    this.connect.assertEnabled();
    await this.stepUp.assert(req, 'connect.pair');
    return ConnectDirectoryController.run(() => this.directory.setGrant(ConnectDirectoryController.actor(a), id, b.linkId, b));
  }

  @Post('customers/grants/revoke')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(30)
  revokeGrant(@Actor() a: ActorContext, @Param('id') id: string, @Body() b: LinkDto) { return ConnectDirectoryController.run(() => this.directory.revokeGrant(ConnectDirectoryController.actor(a), id, b.linkId)); }

  @Post('customers/settings')
  @NoStepUp()
  @HttpCode(200)
  @RateLimit(20)
  settings(@Actor() a: ActorContext, @Param('id') id: string, @Body() b: SettingsDto) { return ConnectDirectoryController.run(() => this.directory.setSettings(ConnectDirectoryController.actor(a), id, b.previewEveryHours)); }

  @Post('permissions')
  @StepUp('connect.pair')
  @HttpCode(200)
  @RateLimit(10)
  async permissions(@Req() req: Request, @Actor() a: ActorContext, @Param('id') id: string, @Body() b: PermissionsDto) {
    this.connect.assertEnabled();
    await this.stepUp.assert(req, 'connect.pair');
    return ConnectDirectoryController.run(() => this.directory.setPermissions(ConnectDirectoryController.actor(a), id, b.inboundScopes));
  }
}
