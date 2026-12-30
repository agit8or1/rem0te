import {
  ArrayMaxSize,
  IsArray,
  IsEmail,
  IsIn,
  IsOptional,
  IsString,
  Length,
  Matches,
  MaxLength,
} from 'class-validator';
import { StrictBoolean } from '../common/strict-boolean';
import {
  Body,
  Controller,
  Delete,
  Get,
  Param,
  Patch,
  Post,
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import type { Request } from 'express';
import { StepUpService } from '../auth/step-up.service';
import { UsersService } from './users.service';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { CurrentUser } from '../common/decorators/current-user.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import type { JwtPayload } from '../auth/strategies/jwt.strategy';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

class UpdateProfileDto {
  @IsOptional() @IsString() @Length(1, 64)  firstName?: string;
  @IsOptional() @IsString() @Length(1, 64)  lastName?: string;
  @IsOptional() @IsEmail()                   email?: string;
  @IsOptional() @IsString() @Length(0, 32) @Matches(/^[+0-9()\-.\s]*$/, { message: 'Phone contains invalid characters' }) phone?: string;
  @IsOptional() @IsString() @Length(0, 128)  jobTitle?: string;
  @IsOptional() @IsString() @Length(0, 256)  address?: string;
  @IsOptional() @IsString() @Length(0, 96)   city?: string;
  @IsOptional() @IsString() @Length(0, 96)   state?: string;
  @IsOptional() @IsString() @Length(0, 96)   country?: string;
  @IsOptional() @IsString() @Length(0, 32)   postalCode?: string;
  @IsOptional() @IsString() @Length(0, 64)   timeZone?: string;
}

class ResetPasswordDto {
  // 0.178 (§168): the rule is the person's tenant's (password-policy.ts), so
  // the service answers PASSWORD_POLICY with it; this only bounds the input.
  @IsString()
  @MaxLength(1024)
  password!: string;
}

class SetLevelDto {
  @IsIn(['BUSINESS_OWNER', 'BUSINESS_USER']) level!: 'BUSINESS_OWNER' | 'BUSINESS_USER';
}

class SetCapabilitiesDto {
  @IsArray() @ArrayMaxSize(32) @IsString({ each: true }) capabilities!: string[];
}

class SetBusinessDto {
  @IsOptional() @IsString() businessId?: string | null;
}

class SetPlatformAdminDto {
  @StrictBoolean() enabled!: boolean;
}

/** 0.323 (§343): the rule (3–150 of letters, digits, @ . + _ -) is username.ts's, applied by the service. */
class SetUsernameDto {
  @IsString() @MaxLength(150) username!: string;
}

/**
 * People, scoped to a business.
 *
 * Every route resolves its scope in the service. A user id belonging to
 * another business produces a 404 from `assertUserInScope`, so guessing ids
 * yields nothing.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('owner', 'user')
@Controller('users')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class UsersController {
  constructor(
    private readonly usersService: UsersService,
    private readonly stepUp: StepUpService,
  ) {}

  // ── Self ──────────────────────────────────────────────────────────────────
  // Declared before ':userId' routes so they are not swallowed by the param.

  @ObjectScope('own-account')
  @AuthorizedInHandler('own-account')
  @Get('me/mfa-status')
  async myMfaStatus(@CurrentUser() u: JwtPayload) {
    return { success: true, data: await this.usersService.getMfaStatus(u.sub) };
  }

  // ── Platform admins ───────────────────────────────────────────────────────

  @ObjectScope('platform')
  @Get('platform-admins')
  async listPlatformAdmins(@Actor() actor: ActorContext) {
    return { success: true, data: await this.usersService.listPlatformAdmins(actor) };
  }

  @ObjectScope('platform')
  @Get('find')
  async find(@Actor() actor: ActorContext, @Query('email') email: string) {
    if (!email) return { success: false, message: 'email is required' };
    return { success: true, data: await this.usersService.findUserByEmail(actor, email) };
  }

  @StepUp('permissions.change')
  @ObjectScope('owner', 'platform')
  @Patch(':userId/platform-admin')
  async setPlatformAdmin(
    @Actor() actor: ActorContext,
    @Req() req: Request,
    @Param('userId') userId: string,
    @Body() dto: SetPlatformAdminDto,
  ) {
    await this.stepUp.assert(req, 'permissions.change');
    return { success: true, data: await this.usersService.setPlatformAdmin(actor, userId, dto.enabled) };
  }

  /**
   * Set anyone's sign-in name (0.323, §343). Platform Admin only, with a
   * fresh confirmation, audited USER_USERNAME_CHANGED. Declared before
   * `PATCH :userId` so the param route does not swallow it.
   */
  @StepUp('permissions.change')
  @ObjectScope('platform')
  @Patch(':userId/username')
  async setUsername(
    @Actor() actor: ActorContext,
    @Req() req: Request,
    @Param('userId') userId: string,
    @Body() dto: SetUsernameDto,
  ) {
    await this.stepUp.assert(req, 'permissions.change');
    return { success: true, data: await this.usersService.setUsername(actor, userId, dto.username) };
  }

  // ── Business members ──────────────────────────────────────────────────────

  @ObjectScope('filtered')
  @Get()
  @RequireCapability(CAP.USERS_VIEW)
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.usersService.listMembers(actor, businessId) };
  }

  @StepUp('permissions.change')
  @Patch(':userId')
  @RequireCapability(CAP.USERS_MANAGE)
  async updateProfile(
    @Actor() actor: ActorContext,
    @Req() req: Request,
    @Param('userId') userId: string,
    @Body() dto: UpdateProfileDto,
  ) {
    // 0.183 (§173): another person's email is where their password recovery
    // goes, so changing it is a credential change.
    if (dto.email !== undefined && userId !== actor.userId) await this.stepUp.assert(req, 'permissions.change');
    return { success: true, data: await this.usersService.updateProfile(actor, userId, dto) };
  }

  @StepUp('permissions.change')
  @ObjectScope('user')
  @Post(':userId/reset-password')
  @RequireCapability(CAP.USERS_MANAGE)
  async resetPassword(
    @Actor() actor: ActorContext,
    @Req() req: Request,
    @Param('userId') userId: string,
    @Body() dto: ResetPasswordDto,
  ) {
    // 0.183 (§173): resetting another person's credential confirms it is you.
    await this.stepUp.assert(req, 'permissions.change');
    return { success: true, data: await this.usersService.resetPassword(actor, userId, dto.password) };
  }

  @Patch(':userId/suspend')
  @RequireCapability(CAP.USERS_MANAGE)
  async suspend(@Actor() actor: ActorContext, @Param('userId') userId: string) {
    return { success: true, data: await this.usersService.suspend(actor, userId) };
  }

  @ObjectScope('user')
  @Patch(':userId/activate')
  @RequireCapability(CAP.USERS_MANAGE)
  async activate(@Actor() actor: ActorContext, @Param('userId') userId: string) {
    return { success: true, data: await this.usersService.activate(actor, userId) };
  }

  /** Promote/demote between the two business levels. */
  @StepUp('permissions.change')
  @Patch(':userId/level')
  @RequireCapability(CAP.USERS_MANAGE)
  async setLevel(
    @Actor() actor: ActorContext,
    @Req() req: Request,
    @Param('userId') userId: string,
    @Body() dto: SetLevelDto,
  ) {
    await this.stepUp.assert(req, 'permissions.change');
    return { success: true, data: await this.usersService.setLevel(actor, userId, dto.level) };
  }

  @StepUp('permissions.change')
  @Patch(':userId/capabilities')
  @RequireCapability(CAP.USERS_MANAGE)
  async setCapabilities(
    @Actor() actor: ActorContext,
    @Req() req: Request,
    @Param('userId') userId: string,
    @Body() dto: SetCapabilitiesDto,
  ) {
    await this.stepUp.assert(req, 'permissions.change');
    return { success: true, data: await this.usersService.setCapabilities(actor, userId, dto.capabilities) };
  }

  /** Move someone into another business. Platform Admin only. */
  @StepUp('permissions.change')
  @ObjectScope('platform')
  @Patch(':userId/business')
  @RequireCapability(CAP.USERS_MANAGE)
  async setBusiness(
    @Actor() actor: ActorContext,
    @Req() req: Request,
    @Param('userId') userId: string,
    @Body() dto: SetBusinessDto,
  ) {
    await this.stepUp.assert(req, 'permissions.change');
    return { success: true, data: await this.usersService.setBusiness(actor, userId, dto.businessId ?? null) };
  }

  @StepUp('permissions.change')
  @Post(':userId/mfa/reset')
  @RequireCapability(CAP.USERS_MANAGE)
  async resetMfa(@Actor() actor: ActorContext, @Req() req: Request, @Param('userId') userId: string) {
    // 0.183 (§173): resetting another person's two-factor confirms it is you.
    await this.stepUp.assert(req, 'permissions.change');
    return { success: true, data: await this.usersService.resetMfa(actor, userId) };
  }

  @Delete(':userId')
  @RequireCapability(CAP.USERS_MANAGE)
  async remove(@Actor() actor: ActorContext, @Param('userId') userId: string) {
    return { success: true, data: await this.usersService.remove(actor, userId) };
  }
}
