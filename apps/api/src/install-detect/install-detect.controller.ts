import { Body, Controller, Get, Param, Put, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { PlatformAdminGuard } from '../common/guards/platform-admin.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { InstallDetectService } from './install-detect.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Settings → AI → Install detection (0.172, §162): read and switch the one
 * setting (a Platform Admin's; on asks to confirm it is you,
 * ai.installdetect; off never does). The device route is one GET under
 * computers:view and the per-id scope check; it has no write twin.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('platform')
@Controller()
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class InstallDetectController {
  constructor(private readonly svc: InstallDetectService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @Get('install-detection/settings')
  @UseGuards(PlatformAdminGuard)
  async settings(@Actor() actor: ActorContext) {
    return { success: true, data: await this.svc.settings(actor) };
  }

  @StepUp('ai.installdetect')
  @Put('install-detection/settings')
  @UseGuards(PlatformAdminGuard)
  @RateLimit(10)
  async set(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.setEnabled(actor, body, this.freshMethod(req)) };
  }

  @ObjectScope('endpoint')
  @Get('endpoints/:id/install-observations')
  @RateLimit(60)
  async device(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.forDevice(actor, id) };
  }
}
