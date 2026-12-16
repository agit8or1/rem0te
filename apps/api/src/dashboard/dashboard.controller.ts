import { Controller, Get, Query, UseGuards } from '@nestjs/common';
import { DashboardService } from './dashboard.service';
import { DashboardOverviewService } from './overview.service';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@Controller('dashboard')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class DashboardController {
  constructor(
    private readonly dashboard: DashboardService,
    private readonly overviewSvc: DashboardOverviewService,
  ) {}

  /**
   * The technician dashboard (0.31): what is broken, who is affected, what
   * needs attention, what is being worked on, and a ranked queue of what to do
   * next. Ungated like the counts below: each section is null when the caller
   * lacks its capability, and every query is scoped by the service — see
   * DashboardOverviewService for the rule each section uses.
   */
  @ObjectScope('customer', 'endpoint', 'filtered', 'owner')
  @Get('overview')
  async overview(@Actor() actor: ActorContext, @Query('businessId') businessId?: string, @Query('siteId') siteId?: string, @Query('view') view?: string) {
    // 0.167 (§158): a site and a view only narrow what the scope already allows.
    return { success: true, data: await this.overviewSvc.overview(actor, businessId, { siteId, view }) };
  }

  /**
   * Counts for whatever the caller can see. Ungated: the service returns
   * zeroes for anything the caller lacks the capability to view, so the page
   * renders for a Business User with minimal permissions instead of 403-ing.
   */
  @Get()
  async getStats(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.dashboard.getStats(actor, businessId) };
  }

  /**
   * Locations for the dashboard map. Ungated for the same reason as the counts:
   * the service returns null without `computers:view`, so a Business User with
   * minimal permissions gets a dashboard without a map rather than a 403.
   */
  @Get('map')
  async getMap(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.dashboard.getEndpointMap(actor, businessId) };
  }

  @ObjectScope('platform')
  @Get('platform')
  async getPlatformStats(@Actor() actor: ActorContext) {
    return { success: true, data: await this.dashboard.getPlatformStats(actor) };
  }
}
