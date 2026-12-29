import {
  Controller, Get, Post, Delete, Param, Body, Query, Req,
  UseGuards, HttpCode, HttpStatus, OnModuleInit, OnModuleDestroy, Logger,
} from '@nestjs/common';
import { Request } from 'express';
import { EnrollmentService } from './enrollment.service';
import { CreateClaimTokenDto, ClaimEndpointDto, HeartbeatDto, CommandResultDto, MonitorReportDto, EventCollectDto, ConfirmRotationDto, ChatPollDto, ChatReplyDto, RotateSecretProposeDto, RotateSecretConfirmDto, AgentRemovedDto, WorkerPollDto } from './dto/enrollment.dto';
import { ChatService } from '../chat/chat.service';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Public } from '../common/decorators/public.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { RateLimit } from '../common/throttling';
import { DiagnosticResultDto } from '../diagnostics-catalog/diagnostic-result.dto';
import { StepUpService } from '../auth/step-up.service';
import { NoSignedApproval, NoStepUp, ObjectScope, StepUp } from '../common/decorators/route-controls.decorator';

@NoStepUp()
@NoSignedApproval()
@ObjectScope('credential')
@Controller('enrollment')
export class EnrollmentController implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(EnrollmentController.name);
  private cleanupInterval: ReturnType<typeof setInterval> | null = null;

  constructor(private readonly enrollment: EnrollmentService, private readonly stepUp: StepUpService, private readonly chat: ChatService) {}

  onModuleInit() {
    // STALE_SWEEP=off (0.35) stops it in this process, for a test stack whose
    // fixtures must keep their isOnline (no hbbs there to keep them reachable),
    // as MONITOR_SWEEP and the other sweeps can be stopped. Default on.
    if (process.env.STALE_SWEEP === 'off') return;
    // Every minute: hbbs presence is near real-time (30 s registration
    // window), and the heartbeat-staleness half is cheap.
    this.cleanupInterval = setInterval(() => {
      // The window is HEARTBEAT_STALE_MS (common/connectivity.ts), 30 min,
      // the method's default. Generous because:
      //   * older installers that pre-date the Rem0teHeartbeat task ping
      //     only once at install time; we don't want to mark them offline
      //     just because they haven't been re-installed yet
      //   * new installers heartbeat every 3 min so a real 30-min silence
      //     is either a genuinely-offline machine or a broken heartbeat
      //     task worth investigating
      // The console calls a computer "agent silent" past the same window.
      // 0.284 (§291, rep.availability-history): then one observation of every
      // computer's connectivity for its daily availability row, after the
      // sweep has decided who is offline. Same tick, no scheduler of its own.
      this.enrollment.markStaleEndpointsOffline()
        .catch((e) => this.logger.error('Stale endpoint cleanup failed', e))
        .then(() => this.enrollment.recordAvailability())
        .catch((e) => this.logger.error('Availability history failed', e));
      // 0.250 (§251): a console removal whose agent went silent after
      // starting it is recorded as unknown, never as removed.
      this.enrollment.sweepSilentRemovals().catch((e) =>
        this.logger.error('Silent agent-removal sweep failed', e),
      );
    }, 60 * 1000);
  }

  onModuleDestroy() {
    if (this.cleanupInterval) clearInterval(this.cleanupInterval);
  }

  @ObjectScope('filtered')
  @Get('tokens')
  @UseGuards(JwtAuthGuard, CapabilitiesGuard)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async listTokens(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    const tokens = await this.enrollment.listClaimTokens(actor, businessId);
    return { success: true, data: tokens };
  }

  // Minting needs a fresh re-authentication (0.33), for every role: see
  // EnrollmentService.createClaimToken. The service checks it after scope,
  // so this only reads what the request carries.
  @StepUp('enrollment.create')
  @ObjectScope('endpoint', 'filtered')
  @Post('tokens')
  @UseGuards(JwtAuthGuard, CapabilitiesGuard)
  @RequireCapability(CAP.COMPUTERS_ADD)
  async createToken(@Actor() actor: ActorContext, @Body() dto: CreateClaimTokenDto, @Req() req: Request) {
    const u = req.user as { sub?: string; iat?: number } | undefined;
    const freshMethod = u?.sub ? this.stepUp.read(req, u.sub, u.iat)?.method ?? null : null;
    const token = await this.enrollment.createClaimToken(actor, dto, { via: 'session', freshMethod });
    return { success: true, data: token };
  }

  // Add device, steps 4–5: has the device this token was made for enrolled,
  // and what has it reported so far? Polled by the page. Scoped by business
  // (token) and by endpoint visibility (device); see the service.
  @ObjectScope('filtered')
  @Get('tokens/:id/status')
  @UseGuards(JwtAuthGuard, CapabilitiesGuard)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async tokenStatus(@Actor() actor: ActorContext, @Param('id') id: string) {
    const data = await this.enrollment.claimTokenStatus(actor, id);
    return { success: true, data };
  }

  @ObjectScope('filtered')
  @Delete('tokens/:id')
  @UseGuards(JwtAuthGuard, CapabilitiesGuard)
  @RequireCapability(CAP.COMPUTERS_REMOVE)
  @HttpCode(HttpStatus.OK)
  async revokeToken(@Actor() actor: ActorContext, @Param('id') id: string) {
    const result = await this.enrollment.revokeClaimToken(actor, id);
    return { success: true, data: result };
  }

  // Public endpoint — called by the agent installer on the managed device
  @Post('claim')
  @Public()
  @RateLimit(10)
  @HttpCode(HttpStatus.OK)
  async claimEndpoint(@Body() dto: ClaimEndpointDto, @Req() req: Request) {
    const ip = req.ip ?? req.socket?.remoteAddress;
    const result = await this.enrollment.claimEndpoint(dto, ip);
    return { success: true, data: result };
  }

  // Public endpoint — called periodically by the agent to indicate online status
  @ObjectScope('credential', 'endpoint', 'filtered', 'owner')
  @Post('heartbeat')
  @Public()
  @RateLimit(60)
  @HttpCode(HttpStatus.OK)
  async heartbeat(@Body() dto: HeartbeatDto, @Req() req: Request) {
    const ip = req.ip ?? req.socket?.remoteAddress;
    const result = await this.enrollment.heartbeat({ ...dto, ipAddress: dto.ipAddress ?? ip }, ip);
    return { success: true, data: result };
  }

  // Public endpoint — an endpoint reporting the result of a command it was
  // handed on a previous heartbeat. Rate limit is generous because two
  // commands may be collected per beat and each reports separately.
  @Post('command-result')
  @Public()
  @RateLimit(60)
  @HttpCode(HttpStatus.OK)
  async commandResult(@Body() dto: CommandResultDto) {
    const result = await this.enrollment.commandResult(dto);
    return { success: true, data: result };
  }

  // Public endpoint — the agent's monitor report (v0.29), sent after a
  // heartbeat whose response carried a `monitor` block. Device secret
  // required, like command-result.
  @ObjectScope('credential', 'filtered')
  @Post('monitor-report')
  @Public()
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async monitorReport(@Body() dto: MonitorReportDto) {
    const result = await this.enrollment.monitorReport(dto);
    return { success: true, data: result };
  }

  // Public endpoint — the agent's collected event log batch (0.316, §327),
  // sent after a heartbeat whose answer carried `eventCollect` (its
  // customer turned collection on). Device secret required, like
  // monitor-report; the events are kept only within the customer's policy.
  @ObjectScope('credential')
  @Post('event-collect')
  @Public()
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async eventCollect(@Body() dto: EventCollectDto) {
    const result = await this.enrollment.eventCollect(dto);
    return { success: true, data: result };
  }

  // Public endpoint — the agent reporting on a diagnostic run (v0.31): once
  // when it starts, once with the result. Device secret required.
  @ObjectScope('credential', 'filtered')
  @Post('diagnostic-result')
  @Public()
  @RateLimit(60)
  @HttpCode(HttpStatus.OK)
  async diagnosticResult(@Body() dto: DiagnosticResultDto) {
    const result = await this.enrollment.diagnosticResult(dto);
    return { success: true, data: result };
  }

  // Endpoint confirms it applied a rotation. Payload = { rustdeskId, sha256 }
  // where sha256 is SHA-256 of the plaintext the endpoint received back from
  // /heartbeat and applied via rustdesk.exe --password.
  @Post('confirm-rotation')
  @Public()
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async confirmRotation(@Body() body: ConfirmRotationDto) {
    const result = await this.enrollment.confirmRotation(body.rustdeskId, body.sha256, body.agentSecret);
    return { success: true, data: result };
  }

  // Public endpoint — the signed Windows agent's last report (0.240, §236):
  // an administrator at the computer removed it with `rem0te-agent.exe
  // uninstall`. Device secret required; audited, and nothing else changes:
  // archiving or forgetting the computer stays a separate step.
  @ObjectScope('credential')
  @Post('agent-removed')
  @Public()
  @RateLimit(10)
  @HttpCode(HttpStatus.OK)
  async agentRemoved(@Body() dto: AgentRemovedDto) {
    return { success: true, data: await this.enrollment.agentRemoved(dto) };
  }

  // Public endpoint — device-secret rotation (0.201, §198): the agent, with
  // its CURRENT secret, names the SHA-256 of a new secret it made itself.
  // Accepted only while someone asked for a rotation; changes nothing the
  // agent authenticates with until /rotate-secret/confirm.
  @Post('rotate-secret')
  @Public()
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async rotateSecret(@Body() dto: RotateSecretProposeDto) {
    return { success: true, data: await this.enrollment.proposeSecretRotation(dto) };
  }

  // Public endpoint — the agent presents the NEW secret. The pending one is
  // bound and the old one retired; the bound one is confirmed again (a lost
  // answer); anything else is a 401.
  @Post('rotate-secret/confirm')
  @Public()
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async rotateSecretConfirm(@Body() dto: RotateSecretConfirmDto) {
    return { success: true, data: await this.enrollment.confirmSecretRotation(dto) };
  }

  // Public endpoint — the Linux management worker (0.256, §258): what is due
  // for this computer's worker, and the results of what it ran. Device secret
  // required, with the RustDesk ID or (headless) the management ID. Not a
  // heartbeat: it marks nothing online and takes no inventory. Linux actions
  // only; the read-only sh agent is never handed one.
  @ObjectScope('credential', 'endpoint', 'filtered', 'owner')
  @Post('worker/poll')
  @Public()
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async workerPoll(@Body() dto: WorkerPollDto) {
    return { success: true, data: await this.enrollment.workerPoll(dto) };
  }

  // Public endpoint — the signed agent's chat host (0.34), while a chat is
  // open on this computer: a long-poll held for at most 25 s, carrying the
  // agent's acknowledgements (delivered / shown / read) and window state.
  // Device secret required, like command-result. Bounded per process
  // (CHAT_MAX_WAITERS) and one held poll per computer: see ChatService.
  @Post('chat/poll')
  @Public()
  @RateLimit(120)
  @HttpCode(HttpStatus.OK)
  async chatPoll(@Body() dto: ChatPollDto) {
    const dev = await this.enrollment.authenticateDevice(dto.rustdeskId, dto.agentSecret, 'chat_poll_unauthenticated');
    return { success: true, data: await this.chat.devicePoll(dev.endpointId, dto) };
  }

  // Public endpoint — what the person at the computer typed (0.34). Device
  // secret required; length and rate are capped per conversation and per
  // computer in ChatService.
  @Post('chat/reply')
  @Public()
  @RateLimit(60)
  @HttpCode(HttpStatus.OK)
  async chatReply(@Body() dto: ChatReplyDto) {
    const dev = await this.enrollment.authenticateDevice(dto.rustdeskId, dto.agentSecret, 'chat_reply_unauthenticated');
    return { success: true, data: await this.chat.deviceReply(dev.endpointId, dto) };
  }
}
