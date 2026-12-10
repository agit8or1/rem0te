import { Controller, Get, Header, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { PendingApprovalsService } from './pending-approvals.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';

/**
 * GET /approvals/pending (0.112, UX P0-4): the header indicator's one route.
 * Read-only. No route-level capability: each group is gated by its own page's
 * rule in the service, and a group the caller may not see is left out, so a
 * person with none of them gets an empty list. There is no write route here.
 */
@Controller('approvals')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class PendingApprovalsController {
  constructor(private readonly svc: PendingApprovalsService) {}

  @Get('pending')
  @RateLimit(60)
  @Header('Cache-Control', 'no-store')
  async pending(@Actor() actor: ActorContext) {
    return { success: true, data: await this.svc.pending(actor) };
  }
}
