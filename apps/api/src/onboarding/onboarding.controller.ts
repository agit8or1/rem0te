import { Body, Controller, Get, HttpCode, Param, Post, Put, UseGuards } from '@nestjs/common';
import { IsIn } from 'class-validator';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { OnboardingService } from './onboarding.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

// Typed `unknown` on purpose: with a `boolean` type the global pipe's implicit
// conversion turns "yes" (or any non-empty string) into true before validation.
// IsIn compares strictly, so only a JSON true or false passes.
class FlagDto {
  @IsIn([true, false]) value!: unknown;
}

/**
 * Customer onboarding checklist (0.104, UX P1-11). Reads for anyone who can
 * address the customer; the checklist's own state (skip, put away, reset) is
 * a Platform Admin's or the Business Owner's. Nothing here changes a setting:
 * each step links to the page that does.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'filtered')
@Controller('onboarding')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class OnboardingController {
  constructor(private readonly onboarding: OnboardingService) {}

  @ObjectScope('filtered')
  @Get()
  @RateLimit(60)
  async list(@Actor() actor: ActorContext) {
    return { success: true, data: await this.onboarding.summaries(actor) };
  }

  @Get(':businessId')
  @RateLimit(60)
  async status(@Actor() actor: ActorContext, @Param('businessId') businessId: string) {
    return { success: true, data: await this.onboarding.status(actor, businessId) };
  }

  @Put(':businessId/steps/:step/skipped')
  @RateLimit(30)
  async skip(@Actor() actor: ActorContext, @Param('businessId') businessId: string, @Param('step') step: string, @Body() dto: FlagDto) {
    return { success: true, data: await this.onboarding.setSkipped(actor, businessId, step, dto.value === true) };
  }

  @Put(':businessId/dismissed')
  @RateLimit(30)
  async dismiss(@Actor() actor: ActorContext, @Param('businessId') businessId: string, @Body() dto: FlagDto) {
    return { success: true, data: await this.onboarding.setDismissed(actor, businessId, dto.value === true) };
  }

  @Post(':businessId/reset')
  @HttpCode(200)
  @RateLimit(30)
  async reset(@Actor() actor: ActorContext, @Param('businessId') businessId: string) {
    return { success: true, data: await this.onboarding.reset(actor, businessId) };
  }
}
