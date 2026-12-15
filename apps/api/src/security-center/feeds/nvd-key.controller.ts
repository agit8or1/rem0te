import { Body, Controller, Delete, Put, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { PlatformAdminGuard } from '../../common/guards/platform-admin.guard';
import { Actor } from '../../common/decorators/actor.decorator';
import { RateLimit } from '../../common/throttling';
import type { ActorContext } from '../../rbac/access-control.service';
import { StepUpService } from '../../auth/step-up.service';
import { NvdKeyService } from './nvd-key.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../../common/decorators/route-controls.decorator';

/**
 * Settings → Vulnerability feeds → NVD API key (0.147,
 * sec.vuln-nvd-api-key, §139). Platform Admin only (the class guard, then
 * the service). Saving or replacing the key asks to confirm it is you
 * (security.nvdkey); clearing it never does. Whether a key is saved, and its
 * last four characters, are read with the feed settings
 * (GET security/vulnerability-feeds); there is no route that returns the key.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('platform')
@Controller('security/vulnerability-feeds/nvd/key')
@UseGuards(PlatformAdminGuard)
export class NvdKeyController {
  constructor(private readonly keys: NvdKeyService, private readonly stepUp: StepUpService) {}

  private freshMethod(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @StepUp('security.nvdkey')
  @Put()
  @RateLimit(10)
  async put(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.keys.set(actor, body, this.freshMethod(req)) };
  }

  @Delete()
  @RateLimit(10)
  async remove(@Actor() actor: ActorContext) {
    return { success: true, data: await this.keys.clear(actor) };
  }
}
