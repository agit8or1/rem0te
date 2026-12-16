import { Controller, Get, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { EffectivePermissionsService } from './effective-permissions.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * Administration → Effective permissions (0.172, §162). Three reads, no
 * write: the people of a customer, one person's answer on the customer, a
 * site or a device, and every person's answer on one of them. A Platform
 * Admin may ask about anyone; a Business Owner about their own customer's
 * people. The service checks both before any read.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered')
@Controller('admin/effective-permissions')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class EffectivePermissionsController {
  constructor(private readonly svc: EffectivePermissionsService) {}

  @ObjectScope('filtered')
  @Get('people')
  async people(@Actor() actor: ActorContext, @Query() q: Record<string, string>) {
    return { success: true, data: await this.svc.people(actor, q) };
  }

  @Get('matrix')
  @RateLimit(20)
  async matrix(@Actor() actor: ActorContext, @Query() q: Record<string, string>) {
    return { success: true, data: await this.svc.matrix(actor, q) };
  }

  @Get()
  @RateLimit(60)
  async explain(@Actor() actor: ActorContext, @Query() q: Record<string, string>) {
    return { success: true, data: await this.svc.explain(actor, q) };
  }
}
