import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { BlackoutService } from './blackout.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Patch blackout windows (0.117, §111). Reading needs the customer in scope;
 * who may set or end one is decided in the service. There is no edit route:
 * a blackout is set, and may be ended early, never changed.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'owner', 'platform')
@Controller('patching/blackouts')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class BlackoutController {
  constructor(private readonly svc: BlackoutService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @Get()
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.list(actor, businessId || null) };
  }

  @ObjectScope('customer', 'owner')
  @Post()
  @RateLimit(10)
  async create(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.create(actor, body) };
  }

  @StepUp('patching.blackout')
  @Post(':id/end')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async end(@Actor() actor: ActorContext, @Param('id') id: string, @Req() req: Request) {
    return { success: true, data: await this.svc.end(actor, id, this.freshMethod(req)) };
  }
}
