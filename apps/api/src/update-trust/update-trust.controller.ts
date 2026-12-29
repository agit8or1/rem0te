import { Body, Controller, Get, NotFoundException, Param, Put, Req, Res, UseGuards } from '@nestjs/common';
import type { Request, Response } from 'express';
import { IsIn } from 'class-validator';
import { StrictBoolean } from '../common/strict-boolean';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { Public } from '../common/decorators/public.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { AccessControlService } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { assertFresh } from '../security-controls/review';
import { UPDATE_TRUST_MODES, UpdateTrustService, type UpdateTrustMode } from './update-trust.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

class ModeDto {
  @IsIn(UPDATE_TRUST_MODES) mode!: UpdateTrustMode;
  @StrictBoolean() legacyPortalMigration!: boolean;
}

/**
 * The signed update repository, served byte-for-byte for agents. Public by
 * nature (an agent fetching an update has no session) and harmless to expose:
 * metadata and targets are signed offline and verified by the agent, and none
 * of it is secret.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('none')
@Controller('public/updates')
export class UpdateMirrorController {
  constructor(private readonly svc: UpdateTrustService) {}

  @Get('metadata/:file')
  @Public()
  metadata(@Param('file') file: string, @Res() res: Response) {
    const p = this.svc.metadataPath(file);
    // Versioned files never change; timestamp.json (and the unversioned
    // root.json) must never be cached, or a CDN would serve a freeze attack
    // on the portal's behalf.
    res.setHeader('Cache-Control', /^\d/.test(file) ? 'public, max-age=31536000, immutable' : 'no-store');
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    // nosemgrep: javascript.express.security.audit.express-res-sendfile.express-res-sendfile -- the path comes from metadataPath(): a strict charset, then realpath containment (0.187)
    res.sendFile(p);
  }

  /**
   * GET /public/updates/posix/<stem>.signed|.sigs (0.204, §197): one
   * metadata file as the Linux and macOS verifying bootstrap reads it — the
   * canonical bytes its signatures cover, or its signatures as lines
   * (posix-meta.ts). Unverified, like everything this mirror serves: the
   * bootstrap verifies the signatures over these bytes with keys from the
   * root it pinned, so anything wrong here only stops the install.
   */
  @Get('posix/:file')
  @Public()
  posixMeta(@Param('file') file: string, @Res() res: Response) {
    const body = this.svc.posixMeta(file);
    if (!body) throw new NotFoundException();
    res.setHeader('Cache-Control', file.startsWith('timestamp.') ? 'no-store' : 'public, max-age=31536000, immutable');
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.send(body);
  }

  @Get('targets/*path')
  @Public()
  target(@Param('path') raw: string | string[], @Res() res: Response) {
    const segments = Array.isArray(raw) ? raw : String(raw ?? '').split('/');
    if (!segments.length) throw new NotFoundException();
    const { root, name } = this.svc.targetDownload(segments);
    res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    // nosemgrep: javascript.express.security.audit.express-res-sendfile.express-res-sendfile -- targetDownload checks requested and canonical segments and confines the response to a fixed root
    res.sendFile(name, { root, dotfiles: 'deny' });
  }
}

@NoStepUp()
@NoSignedApproval()
@ObjectScope('platform')
@Controller('admin/update-trust')
@AuthorizedInHandler('platform-admin')
@UseGuards(JwtAuthGuard)
export class UpdateTrustController {
  constructor(
    private readonly svc: UpdateTrustService,
    private readonly acl: AccessControlService,
    private readonly stepUp: StepUpService,
  ) {}

  @Get()
  async get(@Actor() actor: ActorContext) {
    this.acl.assertPlatformAdmin(actor);
    return { success: true, data: { mirror: this.svc.status(), ...(await this.svc.mode()), inventory: await this.svc.inventory(), standardAgents: await this.svc.standardAgentCount() } };
  }

  /**
   * 0.202 (§194): the fleet notice: how many standard agents are left to
   * migrate to the signed agent. Platform Admins only, like the page.
   */
  @Get('standard-agents')
  async standardAgents(@Actor() actor: ActorContext) {
    this.acl.assertPlatformAdmin(actor);
    const [count, mode] = await Promise.all([this.svc.standardAgentCount(), this.svc.mode()]);
    return { success: true, data: { count, mode: mode.mode, modeSource: mode.modeSource, legacyPortalMigration: mode.legacyPortalMigration, legacyRetired: mode.legacyRetired } };
  }

  @StepUp('update.trust')
  @Put('mode')
  async setMode(@Actor() actor: ActorContext, @Body() dto: ModeDto, @Req() req: Request) {
    this.acl.assertPlatformAdmin(actor);
    const u = req.user as { sub?: string; iat?: number } | undefined;
    assertFresh(u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null, { action: 'update.trust' });
    return { success: true, data: await this.svc.setMode(actor, { mode: dto.mode, legacyPortalMigration: dto.legacyPortalMigration }) };
  }
}
