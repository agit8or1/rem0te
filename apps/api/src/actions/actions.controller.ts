import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { ActionsService } from './actions.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Approved actions (v0.26). Requesting, reading, canceling and reconciling an
 * uncertain outcome — there is
 * deliberately no approve route here. Approval happens on the approval
 * signer's own origin, with a passkey on its roster.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'owner')
@Controller()
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class ActionsController {
  constructor(private readonly actions: ActionsService, private readonly stepUp: StepUpService) {}

  /** 0.40: direct mode needs a fresh sign-in for a request (ActionsService.createPlan). */
  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @ObjectScope('customer', 'endpoint')
  @Get('actions/catalog')
  async catalog(@Actor() actor: ActorContext, @Query('endpointId') endpointId?: string, @Query('businessId') businessId?: string) {
    // 0.40: with endpointId, also the approval mode its business is in on the signer (read only).
    // 0.40.1: or with businessId, for the patching and software deployment pages.
    const approval = endpointId ? await this.actions.approvalModeFor(actor, endpointId)
      : businessId ? await this.actions.approvalModeForBusiness(actor, businessId) : null;
    // 0.116 (§110): whether the signer answering can hold a retry allowance; the Actions tab offers retries only then.
    const retries = endpointId ? await this.actions.retriesSupported() : false;
    return { success: true, data: { ...this.actions.catalog(), approval, retries } };
  }

  @ObjectScope('endpoint')
  @Get('endpoints/:id/actions')
  async list(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.actions.list(actor, id) };
  }

  @StepUp('actions.direct')
  @SignedApproval('plan')
  @Post('endpoints/:id/actions')
  @RateLimit(10)
  async request(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.actions.request(actor, id, body, undefined, undefined, this.freshMethod(req)) };
  }

  @ObjectScope('endpoint', 'owner')
  @Get('actions/:id')
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.actions.get(actor, id) };
  }

  @Post('actions/:id/cancel')
  @HttpCode(HttpStatus.OK)
  async cancel(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.actions.cancel(actor, id) };
  }

  @Post('actions/:id/reconcile')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async reconcile(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.actions.reconcile(actor, id, body) };
  }
}
