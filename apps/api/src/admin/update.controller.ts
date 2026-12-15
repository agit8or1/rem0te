import { Controller, Get, Post, Body, Param, Req, UseGuards, ForbiddenException, GoneException, HttpCode, HttpStatus } from '@nestjs/common';
import type { Request } from 'express';
import { UpdateService } from './update.service';
import { PANEL_UPDATE_REFUSED } from './release-channel';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CurrentUser } from '../common/decorators/current-user.decorator';
import type { JwtPayload } from '../auth/strategies/jwt.strategy';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

@NoStepUp()
@NoSignedApproval()
@ObjectScope('platform')
@Controller('admin/update')
@AuthorizedInHandler('platform-admin')
@UseGuards(JwtAuthGuard)
export class UpdateController {
  constructor(private readonly updateService: UpdateService) {}

  /**
   * The running version and codename, for anyone signed in.
   *
   * `GET version` below is Platform Admin only, and rightly so — it also
   * reports whether an update is available and whether the in-app updater can
   * run. But it was the only place the version lived, so the About page showed
   * a Business Owner a permanent "..." where the version should be, and the
   * sidebar could not show one at all. This carries no operator detail.
   */
  @ObjectScope('none')
  @AuthorizedInHandler('signed-in')
  @Get('app-version')
  async appVersion() {
    return { success: true, data: this.updateService.getVersionInfo() };
  }

  @Get('version')
  async getVersion(@CurrentUser() user: JwtPayload) {
    if (!user.isPlatformAdmin) throw new ForbiddenException('Platform admin required');
    const current = this.updateService.getCurrentVersion();
    // Best-effort, read-only check: never fails this endpoint if GitHub is unreachable.
    const info = await this.updateService.checkForUpdate().catch(() => null);
    return {
      success: true,
      data: {
        version: current,
        commit: process.env.BUILD_COMMIT ?? 'unknown',
        buildDate: process.env.BUILD_DATE ?? 'unknown',
        channel: process.env.RELEASE_CHANNEL ?? 'stable',
        latestVersion: info?.latestVersion ?? null,
        updateAvailable: info?.hasUpdate ?? false,
        releaseChannel: info?.channel ?? null,
      },
    };
  }

  /**
   * Read-only (0.163, §154): compares version.json with GitHub's latest
   * release and the signed release record, and says when GitHub is behind.
   * It applies nothing; `upgrade` names the documented path.
   */
  @Get('check')
  async checkUpdate(@CurrentUser() user: JwtPayload) {
    if (!user.isPlatformAdmin) throw new ForbiddenException('Platform admin required');
    const info = await this.updateService.checkForUpdate();
    return { success: true, data: { ...info, upgrade: { docs: PANEL_UPDATE_REFUSED.docs, docsUrl: PANEL_UPDATE_REFUSED.docsUrl } } };
  }

  /** Panel, installer and agent versions, each from its own source (0.163). Read-only. */
  @Get('versions')
  versions(@CurrentUser() user: JwtPayload) {
    if (!user.isPlatformAdmin) throw new ForbiddenException('Platform admin required');
    return { success: true, data: this.updateService.versions() };
  }

  @Get('changelog')
  async getChangelog(@CurrentUser() user: JwtPayload) {
    if (!user.isPlatformAdmin) throw new ForbiddenException('Platform admin required');
    const releases = await this.updateService.getChangelog();
    return { success: true, data: releases };
  }

  /**
   * The removed in-app updater (0.163, §154). This GET used to start a build
   * and deploy of the web app only, with no fresh confirmation and no audit
   * row. The panel never upgrades itself now: anything that still asks gets
   * 410 with the documented path, and nothing runs or is written.
   */
  @ObjectScope('none')
  @AuthorizedInHandler('signed-in')
  @Get('progress')
  panelUpdateRemoved(): never {
    throw new GoneException(PANEL_UPDATE_REFUSED);
  }

  // ── RustDesk server (hbbs / hbbr) ─────────────────────────────────────────

  @Get('rustdesk-server')
  async rustdeskServerStatus(@CurrentUser() user: JwtPayload) {
    if (!user.isPlatformAdmin) throw new ForbiddenException('Platform admin required');
    return { success: true, data: await this.updateService.rustdeskServerStatus() };
  }

  /**
   * Upgrade hbbs and hbbr in place. Restarts both, which blanks hbbs's
   * in-memory online-peer map — endpoints read as offline for roughly 30
   * seconds afterwards while they re-register.
   */
  @Post('rustdesk-server')
  @HttpCode(HttpStatus.OK)
  async updateRustdeskServer(@CurrentUser() user: JwtPayload, @Req() req: Request) {
    if (!user.isPlatformAdmin) throw new ForbiddenException('Platform admin required');
    return {
      success: true,
      data: await this.updateService.updateRustdeskServer({ userId: user.sub, ip: req.ip }),
    };
  }

  // ── RustDesk client on managed endpoints ──────────────────────────────────

  @Get('rustdesk')
  async rustdeskStatus(@CurrentUser() user: JwtPayload) {
    if (!user.isPlatformAdmin) throw new ForbiddenException('Platform admin required');
    return { success: true, data: await this.updateService.rustdeskStatus() };
  }

  /**
   * Stage a RustDesk upgrade. Body { endpointIds } targets specific machines;
   * omitting it targets every endpoint that is behind. Endpoints already on
   * the target version are skipped, so this is safe to fire repeatedly.
   */
  @Post('rustdesk')
  @HttpCode(HttpStatus.OK)
  async requestRustdeskUpdate(
    @CurrentUser() user: JwtPayload,
    @Body() body: { endpointIds?: string[] },
    @Req() req: Request,
  ) {
    if (!user.isPlatformAdmin) throw new ForbiddenException('Platform admin required');
    const data = await this.updateService.requestRustdeskUpdate(
      Array.isArray(body?.endpointIds) && body.endpointIds.length ? body.endpointIds : null,
      { userId: user.sub, ip: req.ip },
    );
    return { success: true, data };
  }

  @Post('rustdesk/:endpointId/cancel')
  @HttpCode(HttpStatus.OK)
  async cancelRustdeskUpdate(
    @CurrentUser() user: JwtPayload,
    @Param('endpointId') endpointId: string,
  ) {
    if (!user.isPlatformAdmin) throw new ForbiddenException('Platform admin required');
    return { success: true, data: await this.updateService.cancelRustdeskUpdate(endpointId) };
  }
}
