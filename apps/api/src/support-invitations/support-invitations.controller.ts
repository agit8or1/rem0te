import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { IsIn, IsInt, IsOptional, IsString, Length, MaxLength } from 'class-validator';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { Public } from '../common/decorators/public.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';
import { SupportInvitationsService } from './support-invitations.service';

export class CreateInvitationDto {
  @IsOptional() @IsString() @Length(1, 64) businessId?: string;
  @IsOptional() @IsInt() expiresInMinutes?: number;
  @IsOptional() @IsString() @MaxLength(120) contactName?: string;
  @IsOptional() @IsString() @MaxLength(500) note?: string;
}
export class ConnectInvitationDto {
  /** Only when the person read the password out; otherwise they accept on their screen. */
  @IsOptional() @IsString() @MaxLength(128) password?: string;
}
export class PublicTokenDto {
  @IsString() @Length(1, 64) token!: string;
}
export class PublicAcceptDto extends PublicTokenDto {
  @IsString() @MaxLength(32) rustdeskId!: string;
  // Keep the original JSON type through implicit conversion. Consent requires literal true.
  @IsIn([true, false]) acknowledged!: unknown;
}

/**
 * Support invitations, technician side (0.241, §237). Every route needs the
 * Quick Connect permission; the service checks the customer is in scope,
 * the Quick Connect switches, and (to connect or revoke) that the
 * invitation is the caller's or the caller owns its customer.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered', 'owner')
@Controller('support-invitations')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SupportInvitationsController {
  constructor(private readonly svc: SupportInvitationsService, private readonly stepUp: StepUpService) {}

  @Get()
  @RequireCapability(CAP.QUICK_CONNECT)
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.list(actor, businessId) };
  }

  /** Make one: a fresh confirmation when the policy asks (support.invitation). The token is in this answer only. */
  @StepUp('support.invitation')
  @Post()
  @RequireCapability(CAP.QUICK_CONNECT)
  @RateLimit(20)
  async create(@Actor() actor: ActorContext, @Body() dto: CreateInvitationDto, @Req() req: Request) {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    const fresh = u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
    return { success: true, data: await this.svc.create(actor, dto, fresh) };
  }

  @Post(':id/revoke')
  @RequireCapability(CAP.QUICK_CONNECT)
  @HttpCode(HttpStatus.OK)
  async revoke(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.revoke(actor, id) };
  }

  // The maker check (connectRefusal) is in invitation-policy.ts, out of the static reading's sight.
  @ObjectScope('filtered')
  @Post(':id/connect')
  @RequireCapability(CAP.QUICK_CONNECT)
  @HttpCode(HttpStatus.OK)
  @RateLimit(20)
  async connect(@Actor() actor: ActorContext, @Param('id') id: string, @Body() dto: ConnectInvitationDto) {
    return { success: true, data: await this.svc.connect(actor, id, dto.password ?? null) };
  }
}

/**
 * The person's side. No account: the token in the body is the only thing
 * that names the invitation (it travels in the page's URL fragment, so it is
 * in no path, access log or Referer). Rate-limited per address, like the
 * public support intake. Every refusal is one 410.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('credential')
@Controller('public/support-invitations')
export class PublicSupportInvitationsController {
  constructor(private readonly svc: SupportInvitationsService) {}

  @Post('open')
  @Public()
  @RateLimit(20)
  @HttpCode(HttpStatus.OK)
  async open(@Body() dto: PublicTokenDto, @Req() req: Request) {
    return { success: true, data: await this.svc.publicOpen(dto.token, req.ip) };
  }

  @Post('accept')
  @Public()
  @RateLimit(5)
  @HttpCode(HttpStatus.OK)
  async accept(@Body() dto: PublicAcceptDto, @Req() req: Request) {
    return { success: true, data: await this.svc.publicAccept(dto.token, dto, req.ip) };
  }
}
