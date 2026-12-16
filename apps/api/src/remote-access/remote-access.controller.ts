import { Body, Controller, Delete, Get, Global, HttpCode, HttpStatus, Module, Param, Put, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { RemoteAccessPolicyService } from './remote-access-policy.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Settings → Security → Remote access (0.162, §153). Reading: Platform Admins
 * and technician managers (any scope), a Business Owner (their own). Writing:
 * the server-wide policy is a Platform Admin's; a customer's or a site's, its
 * Business Owner's or a Platform Admin's. The service checks all of it;
 * allowing the permanent password may ask to confirm it is you
 * (remote.fallback); tightening never does.
 */
@StepUp('remote.fallback')
@NoSignedApproval()
@ObjectScope('owner')
@Controller('remote-access/policy')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class RemoteAccessController {
  constructor(private readonly svc: RemoteAccessPolicyService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @NoStepUp()
  @Get()
  async overview(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.overview(actor, businessId) };
  }

  @Put()
  @RateLimit(20)
  @HttpCode(HttpStatus.OK)
  async set(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.set(actor, body, this.freshMethod(req)) };
  }

  @Delete(':id')
  @RateLimit(20)
  @HttpCode(HttpStatus.OK)
  async remove(@Actor() actor: ActorContext, @Param('id') id: string, @Req() req: Request) {
    return { success: true, data: await this.svc.remove(actor, id, this.freshMethod(req)) };
  }
}

/** Global: every credential release path asks RemoteAccessPolicyService.forEndpoint. */
@Global()
@Module({
  controllers: [RemoteAccessController],
  providers: [RemoteAccessPolicyService],
  exports: [RemoteAccessPolicyService],
})
export class RemoteAccessModule {}
