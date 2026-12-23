import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { StepUpService } from '../auth/step-up.service';
import { RemovableStorageService } from './removable-storage.service';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Removable storage (0.267, §270, sec.removable-storage):
 * windows.storage.removable@1, from the device's Security tab. Every route
 * needs computers:view; a request also needs a fresh confirmation when the
 * policy asks (storage.removable, off by default) and
 * AccessPolicyService.evaluateAction at high risk, and becomes a plan two
 * approvers sign. There is no approve or sign route, and no route that
 * writes anything to a device itself.
 */
@StepUp('storage.removable', 'actions.direct')
@SignedApproval('plan')
@ObjectScope('endpoint', 'owner')
@Controller()
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class RemovableStorageController {
  constructor(private readonly svc: RemovableStorageService, private readonly stepUp: StepUpService) {}

  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @NoStepUp()
  @NoSignedApproval()
  // The device-control report and the policy requirement are read through scoped queries of the device's own rows.
  @ObjectScope('endpoint', 'filtered', 'owner')
  @Get('endpoints/:id/removable-storage')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async overview(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.overview(actor, id) };
  }

  /** windows.storage.removable@1: block, read-only or allow, for the chosen classes. */
  @Post('endpoints/:id/removable-storage')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async request(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.request(actor, id, body, this.fresh(req)) };
  }

  /** windows.storage.removable@1 (restore): put back what the newest recorded change found. */
  @Post('endpoints/:id/removable-storage/restore')
  @HttpCode(HttpStatus.CREATED)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(5)
  async restore(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.restore(actor, id, body, this.fresh(req)) };
  }
}
