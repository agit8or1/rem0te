import { Controller, Get, HttpCode, HttpStatus, Param, Post, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { SecurityRemediationRequestsService } from './security-remediation-requests.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * Remediation requests in the console (0.149, sec.api-remediation-request,
 * §141; docs/PUBLIC-API.md). A PSA asks through the public API; here a
 * person with security:configure reads what was asked and may dismiss it.
 * There is no route that acts on a request: a fix goes through the flows
 * that already exist (an approved action, a script, a policy). Dismissing
 * never asks to confirm it is you.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered')
@Controller('security/remediation-requests')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SecurityRemediationRequestsController {
  constructor(private readonly svc: SecurityRemediationRequestsService) {}

  /** Open requests (default), dismissed ones or all, optionally for one computer. */
  @ObjectScope('endpoint', 'filtered')
  @Get()
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  async list(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.list(actor, q) };
  }

  /** Dismiss one. Never asks to confirm it is you. */
  @Post(':id/dismiss')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.SECURITY_CONFIGURE)
  @RateLimit(30)
  async dismiss(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.dismiss(actor, id) };
  }
}
