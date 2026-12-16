import { Body, Controller, Get, HttpCode, HttpStatus, Param, ParseIntPipe, Post, Query, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { StepUpService } from '../auth/step-up.service';
import { ScriptLibraryService } from './script-library.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * The script library: write, version, diff and review PowerShell scripts.
 *
 * There is deliberately no route here that runs, sends or schedules a
 * script, and none can be added without failing §23 of the security
 * invariants: a script runs only as a signed action (0.34: the script-run
 * module's windows.script.run@1), approved on the approval signer and
 * verified by the signed agent (docs/script-library.md).
 * A review decision is a record in this database, not an authorization any
 * computer accepts.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('owner')
@Controller('scripts')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class ScriptLibraryController {
  constructor(private readonly svc: ScriptLibraryService, private readonly stepUp: StepUpService) {}

  /** The fresh sign-in method on this request, or null. The service decides whether it is needed. */
  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @Get()
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.svc.list(actor, businessId) };
  }

  @StepUp('scripts.review')
  @ObjectScope('filtered', 'owner', 'platform')
  @Post()
  @RateLimit(20)
  async create(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    // 0.197: saving approves it automatically, so it asks for a fresh sign-in.
    return { success: true, data: await this.svc.create(actor, body, this.fresh(req)) };
  }

  @Get(':id')
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.get(actor, id) };
  }

  @Get(':id/diff')
  async diff(@Actor() actor: ActorContext, @Param('id') id: string, @Query('from', ParseIntPipe) from: number, @Query('to', ParseIntPipe) to: number) {
    return { success: true, data: await this.svc.diff(actor, id, from, to) };
  }

  @StepUp('scripts.review')
  @Post(':id/versions')
  @RateLimit(30)
  async newVersion(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.newVersion(actor, id, body, this.fresh(req)) };
  }

  @Get(':id/versions/:version')
  async version(@Actor() actor: ActorContext, @Param('id') id: string, @Param('version', ParseIntPipe) n: number) {
    return { success: true, data: await this.svc.version(actor, id, n) };
  }

  @StepUp('scripts.review')
  @Post(':id/versions/:version/submit')
  @HttpCode(HttpStatus.OK)
  async submit(@Actor() actor: ActorContext, @Param('id') id: string, @Param('version', ParseIntPipe) n: number, @Req() req: Request) {
    return { success: true, data: await this.svc.submit(actor, id, n, this.fresh(req)) };
  }

  @Post(':id/versions/:version/withdraw')
  @HttpCode(HttpStatus.OK)
  async withdraw(@Actor() actor: ActorContext, @Param('id') id: string, @Param('version', ParseIntPipe) n: number) {
    return { success: true, data: await this.svc.withdraw(actor, id, n) };
  }

  /** 0.197: delete (Platform Admins, a reason, a fresh sign-in). A one-way mark; run history stays. */
  @StepUp('scripts.review')
  @ObjectScope('owner', 'platform')
  @Post(':id/delete')
  @HttpCode(HttpStatus.OK)
  @RateLimit(20)
  async remove(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.remove(actor, id, body, this.fresh(req)) };
  }

  /** 0.197: anyone who can see a script may flag it, with a reason. */
  @Post(':id/flags')
  @RateLimit(20)
  async flag(@Actor() actor: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.flag(actor, id, body) };
  }

  /** 0.197: a Platform Admin resolves a flag with what was done. */
  @ObjectScope('owner', 'platform')
  @Post(':id/flags/:flagId/resolve')
  @HttpCode(HttpStatus.OK)
  @RateLimit(30)
  async resolveFlag(@Actor() actor: ActorContext, @Param('id') id: string, @Param('flagId') flagId: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.resolveFlag(actor, id, flagId, body) };
  }

  /** Approve or reject. Approving needs fresh authentication; the service asks for it after the identity and hash checks. */
  @StepUp('scripts.review')
  @Post(':id/versions/:version/review')
  @HttpCode(HttpStatus.OK)
  @RateLimit(20)
  async review(@Actor() actor: ActorContext, @Param('id') id: string, @Param('version', ParseIntPipe) n: number, @Body() body: unknown, @Req() req: Request) {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    const fresh = u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
    return { success: true, data: await this.svc.review(actor, id, n, body, fresh) };
  }
}
