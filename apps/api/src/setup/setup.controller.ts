import { Body, Controller, Get, Param, Put, UseGuards } from '@nestjs/common';
import { IsIn } from 'class-validator';
import { PlatformAdminGuard } from '../common/guards/platform-admin.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { SetupService } from './setup.service';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

// 0.104: `unknown`, not `boolean`: the global pipe's implicit conversion made
// any non-empty string true before IsBoolean saw it. IsIn compares strictly.
class SkipDto {
  @IsIn([true, false]) skipped!: unknown;
}

/**
 * Guided setup (0.96, UX P1-10a). A Platform Admin's: one read of every
 * step's state, and skipping an optional step. Nothing here changes a
 * setting; each step links to the page that does.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('platform')
@Controller('setup')
@UseGuards(PlatformAdminGuard)
export class SetupController {
  constructor(private readonly setup: SetupService) {}

  @Get('status')
  @RateLimit(60)
  async status(@Actor() actor: ActorContext) {
    return { success: true, data: await this.setup.status(actor) };
  }

  @Put('steps/:step/skip')
  @RateLimit(30)
  async skip(@Actor() actor: ActorContext, @Param('step') step: string, @Body() dto: SkipDto) {
    return { success: true, data: await this.setup.setSkipped(actor, step, dto.skipped === true) };
  }
}
