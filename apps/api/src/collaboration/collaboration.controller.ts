import { BadRequestException, Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, Post, Query, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { HeartbeatInput } from './collab-policy';
import { PresenceService } from './presence.service';
import { HandoffNotesService } from './handoff-notes.service';

const biz = (q: Record<string, unknown>) => (typeof q.businessId === 'string' && q.businessId ? q.businessId : undefined);
const str = (v: unknown) => (typeof v === 'string' && v ? v : undefined);

/**
 * Technician collaboration (0.278, ra.technician-collaboration, §285):
 * presence on a device and handoff notes on a device or an alert. Nothing
 * here reaches a device, asks for a session or changes access: no step-up,
 * no signed approval. Every route is scoped to the device (assertEndpointInScope)
 * or the alert (alertWhere) in the service, with the device and alert views'
 * own 404.
 *
 * Rate limits are per client address (the throttler's key), sized for an
 * office of technicians behind one address: the console sends a heartbeat
 * every 30 s per open device page, and the server writes at most once every
 * 20 s per person and device whatever arrives.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint')
@Controller()
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class CollaborationController {
  constructor(private readonly presence: PresenceService, private readonly notes: HandoffNotesService) {}

  // ── Presence ────────────────────────────────────────────────────────────

  @Get('endpoints/:id/presence')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(240)
  async presenceRead(@Actor() a: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.presence.read(a, id) };
  }

  @ObjectScope('endpoint', 'owner')
  @Post('endpoints/:id/presence')
  @HttpCode(HttpStatus.OK)
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(240)
  async heartbeat(@Actor() a: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    const d = HeartbeatInput.safeParse(body ?? {});
    if (!d.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A heartbeat carries no fields.' });
    return { success: true, data: await this.presence.heartbeat(a, id) };
  }

  @ObjectScope('endpoint', 'owner')
  @Delete('endpoints/:id/presence')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(240)
  async leave(@Actor() a: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.presence.leave(a, id) };
  }

  // ── Handoff notes on a device ───────────────────────────────────────────

  @ObjectScope('endpoint', 'owner')
  @Get('endpoints/:id/handoff-notes')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async deviceNotes(@Actor() a: ActorContext, @Param('id') id: string, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.notes.deviceThread(a, id, str(q.before)) };
  }

  @ObjectScope('endpoint', 'filtered')
  @Get('endpoints/:id/handoff-notes/mentionable')
  @RequireCapability(CAP.COMPUTERS_VIEW, CAP.COMPUTERS_EDIT)
  @RateLimit(30)
  async deviceMentionable(@Actor() a: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.notes.deviceMentionable(a, id) };
  }

  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post('endpoints/:id/handoff-notes')
  @RequireCapability(CAP.COMPUTERS_VIEW, CAP.COMPUTERS_EDIT)
  @RateLimit(60)
  async deviceCreate(@Actor() a: ActorContext, @Param('id') id: string, @Body() body: unknown) {
    return { success: true, data: await this.notes.createOnDevice(a, id, body) };
  }

  @ObjectScope('endpoint', 'owner')
  @Post('endpoints/:id/handoff-notes/:noteId/revisions')
  @RequireCapability(CAP.COMPUTERS_VIEW, CAP.COMPUTERS_EDIT)
  @RateLimit(60)
  async deviceRevise(@Actor() a: ActorContext, @Param('id') id: string, @Param('noteId') noteId: string, @Body() body: unknown) {
    return { success: true, data: await this.notes.reviseOnDevice(a, id, noteId, body) };
  }

  // ── Handoff notes on an alert ───────────────────────────────────────────

  @ObjectScope('filtered', 'owner')
  @Get('monitoring/alerts/:id/handoff-notes')
  @RequireCapability(CAP.ALERTS_VIEW)
  async alertNotes(@Actor() a: ActorContext, @Param('id') id: string, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.notes.alertThread(a, id, biz(q), str(q.before)) };
  }

  @ObjectScope('endpoint', 'filtered')
  @Get('monitoring/alerts/:id/handoff-notes/mentionable')
  @RequireCapability(CAP.ALERTS_VIEW)
  @RateLimit(30)
  async alertMentionable(@Actor() a: ActorContext, @Param('id') id: string, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.notes.alertMentionable(a, id, biz(q)) };
  }

  @ObjectScope('endpoint', 'filtered', 'owner')
  @Post('monitoring/alerts/:id/handoff-notes')
  @RequireCapability(CAP.ALERTS_VIEW)
  @RateLimit(60)
  async alertCreate(@Actor() a: ActorContext, @Param('id') id: string, @Body() body: unknown, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.notes.createOnAlert(a, id, body, biz(q)) };
  }

  @ObjectScope('filtered', 'owner')
  @Post('monitoring/alerts/:id/handoff-notes/:noteId/revisions')
  @RequireCapability(CAP.ALERTS_VIEW)
  @RateLimit(60)
  async alertRevise(@Actor() a: ActorContext, @Param('id') id: string, @Param('noteId') noteId: string, @Body() body: unknown, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.notes.reviseOnAlert(a, id, noteId, body, biz(q)) };
  }
}
