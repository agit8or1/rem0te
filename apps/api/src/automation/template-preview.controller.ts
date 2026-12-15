import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { AutomationService } from './automation.service';
import { TemplatePreviewService } from './template-preview.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

/**
 * 0.172 (§162): previews, never requests. Its own controller, so §71's exact
 * route list for schedules is unchanged. Neither route creates a plan, asks
 * the signer to sign anything or writes anything (no audit row either): a
 * preview is a read.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('customer', 'endpoint', 'filtered', 'owner')
@Controller()
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class TemplatePreviewController {
  constructor(private readonly templates: TemplatePreviewService, private readonly automation: AutomationService) {}

  /**
   * A template (a catalog action on computers or a device group), previewed
   * before anyone requests it: the exact computers, the risk, the expected
   * result and rollback, and who would approve.
   */
  @Post('templates/preview')
  @HttpCode(HttpStatus.OK)
  @RateLimit(30)
  async template(@Actor() actor: ActorContext, @Body() body: unknown) {
    return { success: true, data: await this.templates.preview(actor, body) };
  }

  /** A schedule's next run, previewed as its author's request would be, and its last run's outcomes per computer. */
  @Get('automation/schedules/:id/preview')
  @RateLimit(30)
  async schedule(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.automation.previewRun(actor, id) };
  }
}
