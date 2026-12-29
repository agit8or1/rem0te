import { Body, Controller, Get, Put, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { RateLimit } from '../common/throttling';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { EventCollectionService } from './event-collection.service';

/**
 * Event log collection (0.316, §327, mon.event-log-collection): a customer's
 * policy, read and changed. Both need `computers:event_logs`; the change
 * also needs the monitoring configuration reach and a person, and is audited
 * in the same transaction (EventCollectionService.setPolicy). The collected
 * events themselves are read through the central search (/event-logs/search).
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'filtered')
@Controller('event-logs/collection')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class EventCollectionController {
  constructor(private readonly svc: EventCollectionService) {}

  @Get()
  @RequireCapability(CAP.COMPUTERS_EVENT_LOGS)
  @RateLimit(60)
  async get(@Actor() actor: ActorContext, @Query('customerId') customerId?: string) {
    return { success: true, data: await this.svc.getPolicy(actor, typeof customerId === 'string' && customerId ? customerId : null) };
  }

  @Put()
  @RequireCapability(CAP.COMPUTERS_EVENT_LOGS)
  @RateLimit(10)
  async set(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.svc.setPolicy(actor, body) };
  }
}
