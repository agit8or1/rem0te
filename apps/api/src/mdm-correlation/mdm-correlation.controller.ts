import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { MdmCorrelationService } from './mdm-correlation.service';

const str = (v: unknown) => (typeof v === 'string' && v ? v : undefined);

/**
 * Endpoint ↔ MDM device correlation (0.282, mdm.endpoint-correlation, §289).
 * Three reads and two answers. Nothing here reaches a device, a provider or
 * Microsoft: confirming or dismissing an ambiguous match changes only which
 * MobileDevice row Rem0te links the computer to, so no step-up and no signed
 * approval. The device routes are scoped to the computer (its own 404), the
 * review list to the caller's business and visible computers; every MDM
 * detail also needs View mobile devices on the whole business (§90's rule).
 */
@NoStepUp()
@NoSignedApproval()
@Controller()
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class MdmCorrelationController {
  constructor(private readonly svc: MdmCorrelationService) {}

  @ObjectScope('endpoint', 'owner')
  @Get('endpoints/:id/mdm-correlation')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async device(@Actor() a: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forDevice(a, id) };
  }

  @ObjectScope('filtered', 'owner')
  @Get('mdm-correlation/review')
  @RequireCapability(CAP.COMPUTERS_VIEW, CAP.MOBILE_VIEW)
  async review(@Actor() a: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.reviewList(a, str(q.businessId)) };
  }

  @ObjectScope('endpoint', 'owner')
  @Post('endpoints/:id/mdm-correlation/:matchId/confirm')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_VIEW, CAP.COMPUTERS_EDIT, CAP.MOBILE_VIEW)
  @RateLimit(60)
  async confirm(@Actor() a: ActorContext, @Param('id') id: string, @Param('matchId') matchId: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.confirm(a, id, matchId, body) };
  }

  @ObjectScope('endpoint', 'owner')
  @Post('endpoints/:id/mdm-correlation/:matchId/dismiss')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_VIEW, CAP.COMPUTERS_EDIT, CAP.MOBILE_VIEW)
  @RateLimit(60)
  async dismiss(@Actor() a: ActorContext, @Param('id') id: string, @Param('matchId') matchId: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.dismiss(a, id, matchId, body) };
  }
}
