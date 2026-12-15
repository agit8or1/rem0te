import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Req, UseGuards } from '@nestjs/common';
import type { Request } from 'express';
import { StepUpService } from '../auth/step-up.service';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { ScriptRunService } from './script-run.service';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval, StepUp } from '../common/decorators/route-controls.decorator';

/**
 * Running approved library scripts (0.34). Four routes, and deliberately no
 * approve, sign, execute or allowlist-add route: an entry joins the approval
 * signer's allowlist only by two passkey approvals on the signer's origin,
 * and a run is a windows.script.run@1 plan approved there like any other.
 *
 *   GET  /script-runs/versions/:versionId                  readiness — library visibility (scripts:author or scripts:review)
 *   POST /script-runs/versions/:versionId/allowlist        propose to the signer — scripts:review (global: Platform Admin / approvals:review)
 *   POST /script-runs/versions/:versionId/allowlist/revoke revoke, one-way — the same
 *   POST /script-runs                                      request a run — library visibility and actions:request (higher risk) on every computer
 *
 * 0.213 (§208): a reviewer's passkey attestation of a version that needs an
 * independent review (ask the signer for it; read it back once signed on the
 * signer's page), and a Platform Admin's reconciliation of the signer's
 * allowlist against the portal's records (list orphans; revoke one through
 * the signer's one-way revocation). None of them approves or adds anything.
 *
 *   POST /script-runs/versions/:versionId/review-attestation         ask the signer — a reviewer who wrote none of it, with a passkey
 *   POST /script-runs/versions/:versionId/review-attestation/record  read it back — the same reviewer
 *   GET  /script-runs/allowlist/orphans                              list — Platform Admin, read only
 *   POST /script-runs/allowlist/orphans/:allowlistId/revoke          revoke one — Platform Admin, a reason
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('owner')
@Controller('script-runs')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class ScriptRunController {
  constructor(private readonly svc: ScriptRunService, private readonly stepUp: StepUpService) {}

  /** 0.40: in direct mode a proposal is added at once and a run runs at once: both need a fresh sign-in. */
  private fresh(req: Request): string | null {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    return u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
  }

  @Get('versions/:versionId')
  async readiness(@Actor() actor: ActorContext, @Param('versionId') versionId: string) {
    return { success: true, data: await this.svc.readiness(actor, versionId) };
  }

  @StepUp('scripts.direct')
  @Post('versions/:versionId/allowlist')
  @RateLimit(10)
  async propose(@Actor() actor: ActorContext, @Param('versionId') versionId: string, @Req() req: Request) {
    return { success: true, data: await this.svc.propose(actor, versionId, this.fresh(req)) };
  }

  @Post('versions/:versionId/allowlist/revoke')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async revoke(@Actor() actor: ActorContext, @Param('versionId') versionId: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.revoke(actor, versionId, body) };
  }

  @Post('versions/:versionId/review-attestation')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async startAttestation(@Actor() actor: ActorContext, @Param('versionId') versionId: string) {
    return { success: true, data: await this.svc.startReviewAttestation(actor, versionId) };
  }

  @Post('versions/:versionId/review-attestation/record')
  @HttpCode(HttpStatus.OK)
  @RateLimit(20)
  async recordAttestation(@Actor() actor: ActorContext, @Param('versionId') versionId: string) {
    return { success: true, data: await this.svc.recordReviewAttestation(actor, versionId) };
  }

  @ObjectScope('platform')
  @Get('allowlist/orphans')
  @RateLimit(10)
  async orphans(@Actor() actor: ActorContext) {
    return { success: true, data: await this.svc.orphans(actor) };
  }

  @ObjectScope('platform')
  @Post('allowlist/orphans/:allowlistId/revoke')
  @HttpCode(HttpStatus.OK)
  @RateLimit(10)
  async revokeOrphan(@Actor() actor: ActorContext, @Param('allowlistId') allowlistId: string, @Body() body: unknown) {
    return { success: true, data: await this.svc.revokeOrphan(actor, allowlistId, body) };
  }

  @StepUp('actions.direct')
  @SignedApproval('plan')
  @ObjectScope('endpoint', 'owner')
  @Post()
  @RateLimit(10)
  async run(@Actor() actor: ActorContext, @Body() body: unknown, @Req() req: Request) {
    return { success: true, data: await this.svc.requestRun(actor, body, this.fresh(req)) };
  }
}
