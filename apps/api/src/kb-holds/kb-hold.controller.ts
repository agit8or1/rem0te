import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { KbHoldService } from './kb-hold.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * KB holds (0.169, §159). Reading needs the customer in scope; who may set or
 * end one is decided in the service. There is no edit route: a hold is set,
 * and may be ended early, never changed.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'endpoint', 'owner')
@Controller('patching/kb-holds')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class KbHoldController {
  constructor(private readonly svc: KbHoldService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @ObjectScope('customer', 'filtered', 'owner')
  @Get()
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId: string) {
    return { success: true, data: await this.svc.list(actor, businessId ?? '') };
  }

  @ObjectScope('customer', 'endpoint', 'filtered')
  @Get(':id/affected')
  @RateLimit(60)
  async affected(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.affected(actor, id) };
  }

  @StepUp('patching.kbhold')
  @Post()
  @RateLimit(10)
  async create(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.create(actor, body, this.freshMethod(req)) };
  }

  /** Never asks to confirm it is you. */
  @Post(':id/end')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async end(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.revoke(actor, id) };
  }
}
