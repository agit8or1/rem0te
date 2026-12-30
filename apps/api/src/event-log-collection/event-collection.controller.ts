import { Body, Controller, Get, Put, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { StepUpService } from '../auth/step-up.service';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { RateLimit } from '../common/throttling';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';
import { EventCollectionService } from './event-collection.service';

/**
 * Event log collection (0.316, §327, mon.event-log-collection): a customer's
 * policy, read and changed. Both need `computers:event_logs`; the change
 * also needs the monitoring configuration reach and a person, and is audited
 * in the same transaction (EventCollectionService.setPolicy). From 0.321
 * (§338, the owner's decision of 2026-12-29) the change also asks the person
 * to confirm it is them (`monitoring.eventcollect`); reading never asks. The collected
 * events themselves are read through the central search (/event-logs/search).
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'filtered')
@Controller('event-logs/collection')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class EventCollectionController {
  constructor(private readonly svc: EventCollectionService, private readonly stepUp: StepUpService) {}

  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @Get()
  @RequireCapability(CAP.COMPUTERS_EVENT_LOGS)
  @RateLimit(60)
  async get(@Actor() actor: ActorContext, @Query('customerId') customerId?: string) {
    return { success: true, data: await this.svc.getPolicy(actor, typeof customerId === 'string' && customerId ? customerId : null) };
  }

  @StepUp('monitoring.eventcollect')
  @Put()
  @RequireCapability(CAP.COMPUTERS_EVENT_LOGS)
  @RateLimit(10)
  async set(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.setPolicy(actor, body, this.fresh(req)) };
  }
}
