import { Body, Controller, Delete, Get, Param, Post, Query } from '@nestjs/common';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { SavedFiltersService } from './saved-filters.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * Saved report filters (0.174, rep.saved-filters, §164). The report's own
 * capability and the caller's customer scope are checked in the service. A
 * filter only fills a form, so no fresh sign-in is asked; creating and
 * deleting are audited.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('owner')
@Controller('reports/saved-filters')
@AuthorizedInHandler('service')
export class SavedFiltersController {
  constructor(private readonly svc: SavedFiltersService) {}

  @ObjectScope('filtered', 'owner')
  @Get()
  @RateLimit(60)
  async list(@Actor() a: ActorContext, @Query('report') report: unknown, @Query('businessId') businessId: unknown) {
    return { success: true, data: await this.svc.list(a, report, businessId) };
  }

  @ObjectScope('customer', 'owner')
  @Post()
  @RateLimit(20)
  async create(@Actor() a: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.create(a, body) };
  }

  @Delete(':id')
  @RateLimit(30)
  async remove(@Actor() a: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.remove(a, id) };
  }
}
