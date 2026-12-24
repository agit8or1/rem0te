import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { ArrayMaxSize, IsArray, IsOptional, IsString, MaxLength } from 'class-validator';
import { StrictBoolean } from '../common/strict-boolean';
import { OffboardingService } from './offboarding.service';
import { AccessReviewService } from './access-review.service';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { StepUpService } from '../auth/step-up.service';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { RateLimit } from '../common/throttling';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

export class OffboardDto {
  @IsString() @MaxLength(64) userId!: string;
  @IsOptional() @IsString() @MaxLength(64) businessId?: string;
  @IsOptional() @StrictBoolean() suspendAccount?: boolean;
  @IsOptional() @IsArray() @ArrayMaxSize(500) @IsString({ each: true }) rotateEndpointIds?: string[];
  @IsOptional() @IsString() @MaxLength(1000) notes?: string;
}

export class RotateDisclosedDto {
  @IsOptional() @IsString() @MaxLength(64) businessId?: string;
  @IsOptional() @IsArray() @ArrayMaxSize(50) @IsString({ each: true }) @MaxLength(64, { each: true }) endpointIds?: string[];
}

@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@Controller()
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class OffboardingController {
  constructor(
    private readonly svc: OffboardingService,
    private readonly review: AccessReviewService,
    private readonly stepUp: StepUpService,
  ) {}

  /** Who can reach this computer, and why. */
  @ObjectScope('endpoint')
  @Get('endpoints/:id/access-review')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async accessReview(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.review.review(actor, id) };
  }

  @ObjectScope('filtered', 'owner')
  @Get('offboarding/preview')
  async preview(@Actor() actor: ActorContext, @Query('userId') userId: string, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.preview(actor, userId, businessId || undefined) };
  }

  /**
   * Staged rotations not yet acknowledged, among the computers this person
   * can see (0.162: endpointVisibilityWhere). `overdue=1` narrows to the
   * overdue ones.
   */
  @Get('offboarding/pending-rotations')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async pendingRotations(@Actor() actor: ActorContext, @Query('businessId') businessId?: string, @Query('overdue') overdue?: string) {
    return { success: true, data: await this.svc.unresolvedRotations(actor, businessId, { overdue: overdue === '1' || overdue === 'true' }) };
  }

  /** 0.162 (§153): computers whose password was handed out since their last acknowledged rotation. */
  @Get('offboarding/disclosed-credentials')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async disclosed(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.disclosedCredentials(actor, businessId) };
  }

  /**
   * 0.162 (§153): rotate previously disclosed credentials, scoped to what
   * this person can see and edit, audited, and (credential.rotate) asking to
   * confirm it is you.
   */
  @StepUp('credential.rotate')
  @ObjectScope('endpoint', 'filtered')
  @Post('offboarding/rotate-disclosed')
  @RequireCapability(CAP.COMPUTERS_EDIT)
  @RateLimit(5)
  @HttpCode(HttpStatus.OK)
  async rotateDisclosed(@Actor() actor: ActorContext, @Body() dto: RotateDisclosedDto, @Req() req: Request) {
    return { success: true, data: await this.svc.rotateDisclosed(actor, dto, this.freshMethod(req)) };
  }

  /**
   * 0.222 (§217): attest that the permanent password of a device the server
   * cannot rotate (Linux, macOS, Managed Secure Access), recorded as not
   * staged on this case, was changed on the device. computers:edit, the case
   * and the device visible to this person, then (credential.attest) asking
   * to confirm it is you, audited first. Clears the Credential rotation
   * alert; it records a person's word, never a rotation.
   */
  @StepUp('credential.attest')
  @ObjectScope('filtered', 'owner')
  @Post('offboarding/:id/rotations/:endpointId/attest')
  @RequireCapability(CAP.COMPUTERS_EDIT)
  @RateLimit(10)
  @HttpCode(HttpStatus.OK)
  async attest(@Actor() actor: ActorContext, @Param('id') id: string, @Param('endpointId') endpointId: string, @Req() req: Request) {
    return { success: true, data: await this.svc.attestPasswordChanged(actor, id, endpointId, this.freshMethod(req)) };
  }

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @Get('offboarding')
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.list(actor, businessId) };
  }

  @ObjectScope('owner')
  @Get('offboarding/:id')
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.get(actor, id) };
  }

  @StepUp('permissions.change')
  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post('offboarding')
  @HttpCode(HttpStatus.OK)
  async execute(@Actor() actor: ActorContext, @Body() dto: OffboardDto, @Req() req: Request) {
    // Authorization first (403/404), then a fresh re-authentication.
    await this.svc.authorize(actor, dto.userId, dto.businessId);
    await this.stepUp.assert(req, 'permissions.change');
    return { success: true, data: await this.svc.execute(actor, dto) };
  }
}
