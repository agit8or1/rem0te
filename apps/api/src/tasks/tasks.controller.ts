import { Controller, Get, Param, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { TasksService } from './tasks.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * Task progress (0.52): three reads, no writes. Cancelling a scheduled task
 * is the existing POST /actions/:id/cancel, which touches only a plan that
 * has reached no computer.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@Controller()
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class TasksController {
  constructor(private readonly tasks: TasksService) {}

  @ObjectScope('filtered', 'owner')
  @Get('tasks')
  async list(@Actor() actor: ActorContext, @Query('state') state?: string, @Query('type') type?: string, @Query('businessId') businessId?: string,
    @Query('siteId') siteId?: string, @Query('mine') mine?: string) {
    // 0.167 (§158): siteId and mine (the dashboard's narrowed views) only narrow the visible set.
    return { success: true, data: await this.tasks.list(actor, { state, type, businessId, siteId, mine }) };
  }

  /** The toast poll: what I started that finished since `since`. */
  @Get('tasks/mine')
  async mine(@Actor() actor: ActorContext, @Query('since') since?: string) {
    return { success: true, data: await this.tasks.mine(actor, since) };
  }

  @ObjectScope('endpoint')
  @Get('endpoints/:id/tasks')
  async endpoint(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.tasks.forEndpoint(actor, id) };
  }
}
