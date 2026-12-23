import {
  Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, ParseIntPipe, Post, Put, Query, Req, Res, UseGuards,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { IsIn, IsInt, IsObject, IsOptional, IsString, Length, Matches, Max, MaxLength, Min, ValidateIf } from 'class-validator';
import { Type } from 'class-transformer';
import { Public } from '../common/decorators/public.decorator';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { RateLimit } from '../common/throttling';
import { AuthorizedInHandler } from '../common/decorators/authorized-in-handler.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { SessionRecordingsService } from './session-recordings.service';

// ── DTOs ─────────────────────────────────────────────────────────────────────

class DeviceAuthDto {
  @IsString() @Matches(/^[0-9]{6,15}$/) rustdeskId!: string;
  @IsString() @Length(16, 128) agentSecret!: string;
}
/** The signed statements are checked strictly by device-result.ts and recording-format.ts. */
export class RecordingStartDto extends DeviceAuthDto {
  @IsObject() signed!: Record<string, unknown>;
}
export class RecordingEndDto extends DeviceAuthDto {
  @IsString() @Matches(/^[a-z0-9]{20,40}$/) recordingId!: string;
  @IsObject() signed!: Record<string, unknown>;
}
export class PlaybackDto {
  @IsIn(['view', 'download']) kind!: 'view' | 'download';
}
/** The reason is checked by the service after the recording's scope (at least 10 characters). */
export class DeleteRecordingDto {
  @IsOptional() @IsString() @MaxLength(500) reason?: string;
}
export class RecordingSettingDto {
  @IsIn(['off', 'all', 'unattended']) mode!: string;
  @Type(() => Number) @IsInt() @Min(7) @Max(400) retentionDays!: number;
  @Type(() => Number) @IsInt() @Min(1) @Max(5) fps!: number;
}
export class BusinessRecordingSettingDto {
  @IsOptional() @IsString() @MaxLength(40) businessId?: string;
  /** null: clear the customer's own setting (the MSP's default applies). */
  @ValidateIf((_o, v) => v !== null) @IsObject() @Type(() => RecordingSettingDto) setting!: RecordingSettingDto | null;
}

// ── The computer ─────────────────────────────────────────────────────────────

/**
 * The signed agent's tray host (0.262, §265). Public at the HTTP layer:
 * every route authenticates the computer by its device secret (signed
 * channel only) in SessionRecordingsService, and acts only on that
 * computer's own recordings. A segment's body is its raw bytes
 * (application/x-rem0te-recording-segment, parsed only for this type, at
 * most 4 MiB and a little), with the secret and the signed statement in
 * headers.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('credential')
@Controller('tray/recordings')
export class SessionRecordingDeviceController {
  constructor(private readonly recordings: SessionRecordingsService) {}

  @Post('start')
  @Public()
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async start(@Body() dto: RecordingStartDto) {
    return { success: true, data: await this.recordings.start(dto) };
  }

  @Post('segment')
  @Public()
  @RateLimit(240)
  @HttpCode(HttpStatus.OK)
  async segment(@Req() req: Request) {
    const h = (n: string) => { const v = req.headers[n]; return typeof v === 'string' ? v : undefined; };
    return {
      success: true,
      data: await this.recordings.segment({ rustdeskId: h('x-rustdesk-id'), agentSecret: h('x-agent-secret'), recordingId: h('x-recording-id'), statement: h('x-recording-statement') }, req.body),
    };
  }

  @Post('end')
  @Public()
  @RateLimit(60)
  @HttpCode(HttpStatus.OK)
  async end(@Body() dto: RecordingEndDto) {
    return { success: true, data: await this.recordings.end(dto) };
  }
}

// ── The console ──────────────────────────────────────────────────────────────

/**
 * Session recordings in the console (0.262, §265). Watching needs
 * sessions:recordings:view and computers:view on the recording's computer
 * (assertEndpointCapabilities: a technician's from one grant); another
 * business's recording is a 404. Playback and download start with a grant
 * (POST …/playback), written with its audit row; segments and the bundle are
 * read only with a live grant of the caller's own.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'filtered', 'owner')
@Controller('session-recordings')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class SessionRecordingsController {
  constructor(private readonly recordings: SessionRecordingsService) {}

  @ObjectScope('endpoint', 'filtered')
  @Get()
  @RequireCapability(CAP.RECORDINGS_VIEW)
  async list(@Actor() actor: ActorContext, @Query('businessId') businessId?: string, @Query('endpointId') endpointId?: string, @Query('state') state?: string, @Query('take') take?: string) {
    return { success: true, data: await this.recordings.list(actor, { businessId, endpointId, state, take }) };
  }

  @ObjectScope('endpoint', 'owner')
  @Get(':id')
  @RequireCapability(CAP.RECORDINGS_VIEW)
  async get(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.recordings.get(actor, id) };
  }

  /** Every playback and download is audited here, before a byte is read. */
  @ObjectScope('endpoint', 'owner')
  @Post(':id/playback')
  @RequireCapability(CAP.RECORDINGS_VIEW)
  @RateLimit(30)
  @HttpCode(HttpStatus.OK)
  async playback(@Actor() actor: ActorContext, @Param('id') id: string, @Body() dto: PlaybackDto) {
    return { success: true, data: await this.recordings.grant(actor, id, dto.kind) };
  }

  @ObjectScope('endpoint', 'owner')
  @Get(':id/segments/:seq')
  @RequireCapability(CAP.RECORDINGS_VIEW)
  @RateLimit(240)
  async segment(@Actor() actor: ActorContext, @Param('id') id: string, @Param('seq', ParseIntPipe) seq: number, @Query('access') access: string, @Res() res: Response) {
    const body = await this.recordings.readSegment(actor, id, seq, access);
    res.setHeader('Content-Type', 'application/x-rem0te-recording-segment');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Disposition', 'attachment');
    res.end(body);
  }

  @ObjectScope('endpoint', 'owner')
  @Get(':id/download')
  @RequireCapability(CAP.RECORDINGS_VIEW)
  @RateLimit(10)
  async download(@Actor() actor: ActorContext, @Param('id') id: string, @Query('access') access: string, @Res() res: Response) {
    const it = this.recordings.bundle(actor, id, access);
    // The first chunk is produced before any header is sent, so a refusal is an ordinary error answer.
    const first = await it.next();
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Disposition', `attachment; filename="recording-${id.replace(/[^a-z0-9]/g, '')}.json"`);
    if (!first.done) res.write(first.value);
    for await (const chunk of it) res.write(chunk);
    res.end();
  }

  /** The Platform Admin only, with a reason; audited before the files go. */
  @ObjectScope('endpoint', 'owner', 'platform')
  @Delete(':id')
  @RequireCapability(CAP.RECORDINGS_VIEW)
  @RateLimit(10)
  async remove(@Actor() actor: ActorContext, @Param('id') id: string, @Body() dto: DeleteRecordingDto) {
    return { success: true, data: await this.recordings.remove(actor, id, dto.reason) };
  }

  @ObjectScope('endpoint', 'owner')
  @Get('devices/:endpointId/key')
  @RequireCapability(CAP.RECORDINGS_VIEW)
  async deviceKey(@Actor() actor: ActorContext, @Param('endpointId') endpointId: string) {
    return { success: true, data: await this.recordings.deviceKey(actor, endpointId) };
  }

  /** A Business Owner or the MSP: the next recording pins the key it is signed with. */
  @ObjectScope('endpoint', 'owner')
  @Post('devices/:endpointId/forget-key')
  @RequireCapability(CAP.RECORDINGS_VIEW)
  @RateLimit(10)
  @HttpCode(HttpStatus.OK)
  async forgetKey(@Actor() actor: ActorContext, @Param('endpointId') endpointId: string) {
    return { success: true, data: await this.recordings.forgetKey(actor, endpointId) };
  }
}

/**
 * Whether sessions are recorded (0.262, §265). Reading: anyone in the
 * business (the person at the computer is shown the notice anyway).
 * Changing a customer's own setting: its Business Owner or the MSP; the
 * MSP's default: a Platform Admin. Audited before and after
 * (SESSION_RECORDING_SETTING_CHANGED). Step-up stays off by default: no
 * confirm key is named (the owner's rule).
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('filtered', 'owner')
@Controller('session-recording-settings')
@AuthorizedInHandler('service')
@UseGuards(JwtAuthGuard)
export class SessionRecordingSettingsController {
  constructor(private readonly recordings: SessionRecordingsService) {}

  @Get()
  async get(@Actor() actor: ActorContext, @Query('businessId') businessId?: string) {
    return { success: true, data: await this.recordings.settings(actor, businessId) };
  }

  @Put()
  @RateLimit(20)
  async put(@Actor() actor: ActorContext, @Body() dto: BusinessRecordingSettingDto) {
    return { success: true, data: await this.recordings.setBusiness(actor, dto.businessId, dto.setting) };
  }

  @ObjectScope('filtered', 'owner', 'platform')
  @AuthorizedInHandler('platform-admin')
  @Put('default')
  @RateLimit(20)
  async putDefault(@Actor() actor: ActorContext, @Body() dto: RecordingSettingDto) {
    return { success: true, data: await this.recordings.setDefault(actor, dto) };
  }
}
