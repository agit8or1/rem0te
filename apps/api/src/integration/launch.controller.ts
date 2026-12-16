import { Controller, Get, HttpCode, HttpStatus, Module, Param, Post, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import { AuditModule } from '../audit/audit.module';
import type { ActorContext } from '../rbac/access-control.service';
import { IntegrationLaunchService } from './launch.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * A revision 3 launch link, opened in the console (0.158, P6). The console
 * session is the gate: the link is good only for the user it was issued for
 * (IntegrationLaunchService). Neither route connects to anything.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('owner')
@Controller('integration-launches')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class IntegrationLaunchController {
  constructor(private readonly svc: IntegrationLaunchService) {}

  @Get(':id')
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.get(actor, id) };
  }

  @Post(':id/open')
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async open(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.open(actor, id) };
  }
}

@Module({
  imports: [AuditModule],
  controllers: [IntegrationLaunchController],
  providers: [IntegrationLaunchService],
  exports: [IntegrationLaunchService],
})
export class IntegrationLaunchModule {}
