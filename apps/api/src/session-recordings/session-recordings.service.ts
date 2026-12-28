import {
  BadRequestException, ConflictException, ForbiddenException, HttpException, Injectable, Logger, NotFoundException,
  OnModuleDestroy, OnModuleInit, ServiceUnavailableException,
} from '@nestjs/common';
import { Prisma, type SessionRecording } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { EnrollmentService } from '../enrollment/enrollment.service';
import { runsSignedAgent } from '../common/agent-identity';
import { OPEN_STATUSES } from '../sessions/session-state';
import { openRecordingStatement, recordingClaimedKey, resultKeyFingerprint } from '../actions/device-result';
import {
  CAPTURE, FPS_MAX, FPS_MIN, MAX_MINUTES, MAX_SEGMENT_BYTES, MODES, REASON_WORDS, RETENTION_DEFAULT, RETENTION_MAX, RETENTION_MIN,
  SEGMENT_SECONDS, chainVerdict, decodeSegment, parseEnd, parseSegment, parseStart, recordingSegmentView, segmentAgrees, sha256Hex, shouldRecord,
  stateAfterEnd, validSetting, type RecordingMode, type RecordingSettingValue,
} from './recording-format';
import { RecordingStore } from './recording-store';

/** How long a playback or download grant lasts. */
const ACCESS_MS = 60 * 60_000;
/** A recording with no upload for this long, and no end, is incomplete (no_end). */
const SILENT_MS = 15 * 60_000;
/** 0.302 (rec.key-rotation): segments re-encrypted per sweep, at most REKEY_BATCH × REKEY_ROUNDS. */
const REKEY_BATCH = 200;
const REKEY_ROUNDS = 10;

/** Ten minutes; SESSION_RECORDING_SWEEP_SECONDS (5–3600) for a test stack that cannot wait. */
const sweepMs = () => {
  const n = Number(process.env.SESSION_RECORDING_SWEEP_SECONDS);
  return Number.isInteger(n) && n >= 5 && n <= 3600 ? n * 1000 : 10 * 60_000;
};
/** A start statement's clock may differ from the server's by this much. */
const START_SKEW_MS = 10 * 60_000;
const GiB = 1024 ** 3;

const envBytes = (name: string, dflt: number) => {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : dflt;
};

type Rec = SessionRecording;

/**
 * Session recording (0.262, §265, rec.*). The only writer of
 * SessionRecording, SessionRecordingSegment, SessionRecordingAccess,
 * SessionRecordingSetting and SessionRecordingDeviceKey.
 *
 * The device side (/tray/recordings/*): the signed agent's SYSTEM tray host,
 * with the device secret (a computer on the signed channel only). The start
 * statement is verified under the key it names, which is pinned for the
 * computer on first use (audited); a start under another key is kept but
 * marked keyChanged and can never be complete. Every segment and the end are
 * verified under the key the recording started with, against the chain.
 * Anything that does not verify, or a gap, makes the recording incomplete
 * with its reason. Unknown is never success.
 *
 * The console side: sessions:recordings:view and computers:view on the
 * recording's computer (for a technician, from one grant); every playback
 * and download is a grant written with its audit row in one transaction,
 * and segments are read only with a live grant of the reader's own.
 * Deleting before retention ends is the Platform Admin's, with a reason.
 * Settings: a customer's own setting by its Business Owner or the MSP; the
 * MSP's default by a Platform Admin. Every change audited.
 */
@Injectable()
export class SessionRecordingsService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('SessionRecordings');
  private timer: ReturnType<typeof setInterval> | null = null;
  readonly store = RecordingStore.fromEnv();
  private readonly recordingMax = envBytes('SESSION_RECORDING_MAX_BYTES', 2 * GiB);
  private readonly customerMax = envBytes('SESSION_RECORDING_CUSTOMER_MAX_BYTES', 50 * GiB);

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly enrollment: EnrollmentService,
  ) {}

  onModuleInit() {
    // Never off in production: it is what expires recordings at the end of
    // their retention and closes recordings whose computer went silent.
    if (process.env.SESSION_RECORDING_SWEEP === 'off') return;
    this.timer = setInterval(() => { void this.sweep(); }, sweepMs());
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  // ── Settings ───────────────────────────────────────────────────────────────

  async platformDefault(): Promise<RecordingSettingValue> {
    const p = await this.prisma.platformSettings.findUnique({
      where: { id: 'singleton' }, select: { sessionRecordingMode: true, sessionRecordingRetentionDays: true, sessionRecordingFps: true },
    });
    const v = { mode: (p?.sessionRecordingMode ?? 'off') as RecordingMode, retentionDays: p?.sessionRecordingRetentionDays ?? RETENTION_DEFAULT, fps: p?.sessionRecordingFps ?? 1 };
    return validSetting(v) ? v : { mode: 'off', retentionDays: RETENTION_DEFAULT, fps: 1 };
  }

  /** The setting a customer's computers record under: its own, else the MSP's default. */
  async effective(customerId: string | null): Promise<RecordingSettingValue & { source: 'customer' | 'default' }> {
    const own = customerId ? await this.prisma.sessionRecordingSetting.findUnique({ where: { customerId } }) : null;
    if (own) {
      const v = { mode: own.mode as RecordingMode, retentionDays: own.retentionDays, fps: own.fps };
      if (validSetting(v)) return { ...v, source: 'customer' };
    }
    return { ...(await this.platformDefault()), source: 'default' };
  }

  /** What the tray status tells the signed agent: off unless recording is on and this server can keep recordings. */
  async modeForTray(customerId: string | null): Promise<RecordingMode> {
    if (!customerId || !this.store.available) return 'off';
    return (await this.effective(customerId)).mode;
  }

  private ownsBusiness(actor: ActorContext, businessId: string) {
    if (actor.technician || actor.machine) return false;
    if (actor.isPlatformAdmin) return true;
    return this.acl.isBusinessOwner(actor) && actor.businessId === businessId;
  }

  async settings(actor: ActorContext, businessId?: string) {
    const id = this.acl.resolveScope(actor, businessId);
    const c = id ? await this.prisma.customer.findUnique({ where: { id }, select: { id: true, name: true } }) : null;
    const own = c ? await this.prisma.sessionRecordingSetting.findUnique({ where: { customerId: c.id } }) : null;
    const dflt = await this.platformDefault();
    return {
      // 0.302 (rec.key-rotation): the key's state is the operator's (api.env), so a Platform Admin's view only.
      storage: { available: this.store.available, reason: this.store.unavailableReason(), keys: actor.isPlatformAdmin && !actor.machine ? await this.keyStatus() : null },
      bounds: { retentionDays: { min: RETENTION_MIN, max: RETENTION_MAX, default: RETENTION_DEFAULT }, fps: { min: FPS_MIN, max: FPS_MAX }, modes: MODES },
      format: 'Timed JPEG still frames (1 to 5 a second, unchanged frames skipped), not video; no audio.',
      default: dflt,
      canChangeDefault: actor.isPlatformAdmin && !actor.machine,
      business: c
        ? {
          id: c.id, name: c.name,
          setting: own ? { mode: own.mode, retentionDays: own.retentionDays, fps: own.fps, updatedAt: own.updatedAt } : null,
          effective: own && validSetting({ mode: own.mode, retentionDays: own.retentionDays, fps: own.fps }) ? { mode: own.mode, retentionDays: own.retentionDays, fps: own.fps } : dflt,
          canChange: this.ownsBusiness(actor, c.id),
        }
        : null,
    };
  }

  private checkValue(v: { mode?: unknown; retentionDays?: unknown; fps?: unknown }): RecordingSettingValue {
    const out = { mode: v.mode as RecordingMode, retentionDays: Number(v.retentionDays), fps: Number(v.fps) };
    if (!validSetting(out)) {
      throw new BadRequestException({ code: 'BAD_RECORDING_SETTING', message: `Choose off, all sessions or unattended sessions only; keep recordings ${RETENTION_MIN} to ${RETENTION_MAX} days; ${FPS_MIN} to ${FPS_MAX} frames a second.` });
    }
    if (out.mode !== 'off' && !this.store.available) {
      throw new ConflictException({ code: 'RECORDING_STORAGE_UNAVAILABLE', message: `Recording cannot be turned on: ${this.store.unavailableReason()}` });
    }
    return out;
  }

  /** PUT a customer's own setting; null clears it (the MSP's default applies). Already-made recordings keep their own retention. */
  async setBusiness(actor: ActorContext, businessId: string | undefined, value: { mode?: unknown; retentionDays?: unknown; fps?: unknown } | null) {
    const id = this.acl.requireScope(actor, businessId);
    if (!this.ownsBusiness(actor, id)) throw new ForbiddenException('Only a Business Owner or the MSP can change whether sessions are recorded');
    const cust = await this.prisma.customer.findUnique({ where: { id }, select: { id: true, tenantId: true } });
    if (!cust) throw new NotFoundException('Business not found');
    const v = value === null ? null : this.checkValue(value);
    await this.prisma.$transaction(async (tx) => {
      const before = await tx.sessionRecordingSetting.findUnique({ where: { customerId: id } });
      if (v === null) await tx.sessionRecordingSetting.deleteMany({ where: { customerId: id } });
      else await tx.sessionRecordingSetting.upsert({ where: { customerId: id }, create: { customerId: id, tenantId: cust.tenantId, ...v, updatedById: actor.userId }, update: { ...v, updatedById: actor.userId } });
      await tx.activityLog.create({
        data: this.audit.entry({
          tenantId: cust.tenantId ?? undefined, customerId: id, actorId: actor.userId, actorIp: actor.ip,
          action: 'SESSION_RECORDING_SETTING_CHANGED', resource: 'customer', resourceId: id,
          meta: { scope: 'business', before: before ? { mode: before.mode, retentionDays: before.retentionDays, fps: before.fps } : null, after: v },
        }),
      });
    });
    return this.settings(actor, id);
  }

  /** PUT the MSP's default. Platform Admin. */
  async setDefault(actor: ActorContext, value: { mode?: unknown; retentionDays?: unknown; fps?: unknown }) {
    this.acl.assertPlatformAdmin(actor);
    const v = this.checkValue(value);
    await this.prisma.$transaction(async (tx) => {
      const before = await this.platformDefault();
      const data = { sessionRecordingMode: v.mode, sessionRecordingRetentionDays: v.retentionDays, sessionRecordingFps: v.fps };
      await tx.platformSettings.upsert({ where: { id: 'singleton' }, update: data, create: { id: 'singleton', ...data } });
      await tx.activityLog.create({
        data: this.audit.entry({
          actorId: actor.userId, actorIp: actor.ip, action: 'SESSION_RECORDING_SETTING_CHANGED', resource: 'platform_settings', resourceId: 'singleton',
          meta: { scope: 'default', before, after: v },
        }),
      });
    });
    return this.settings(actor);
  }

  // ── The device ─────────────────────────────────────────────────────────────

  private async device(rustdeskId: unknown, agentSecret: unknown) {
    const rid = typeof rustdeskId === 'string' && /^[0-9]{6,15}$/.test(rustdeskId) ? rustdeskId : '';
    const dev = await this.enrollment.authenticateDevice(rid, typeof agentSecret === 'string' ? agentSecret : undefined, 'recording_unauthenticated');
    const ep = await this.prisma.endpoint.findUnique({
      where: { id: dev.endpointId },
      select: { id: true, tenantId: true, customerId: true, updateChannel: true, signedSeenAt: true, status: true },
    });
    if (!ep || ep.status === 'ARCHIVED' || !ep.customerId) throw new NotFoundException('This device is not attached to a computer');
    if (!runsSignedAgent(ep)) throw new ForbiddenException({ code: 'SIGNED_AGENT_REQUIRED', message: 'Only the signed agent records sessions.' });
    const node = await this.prisma.rustdeskNode.findUnique({ where: { endpointId: ep.id }, select: { rustdeskId: true, agentSecretHash: true } });
    if (!node?.agentSecretHash) throw new NotFoundException('This device is not attached to a computer');
    return { id: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, rustdeskId: node.rustdeskId, secretSha256: node.agentSecretHash.toLowerCase() };
  }

  private async refused(d: { id: string; tenantId: string | null; customerId: string }, recordingId: string | null, reason: string) {
    await this.audit.log({
      action: 'SESSION_RECORDING_REFUSED', tenantId: d.tenantId ?? undefined, customerId: d.customerId,
      resource: recordingId ? 'session_recording' : 'endpoint', resourceId: recordingId ?? d.id, meta: { endpointId: d.id, reason },
    });
  }

  /** The first reason sticks: only a recording still RECORDING becomes incomplete. */
  private async markIncomplete(id: string, reason: string) {
    await this.prisma.sessionRecording.updateMany({ where: { id, state: 'RECORDING' }, data: { state: 'INCOMPLETE', incompleteReason: reason } });
  }

  /** Bytes a customer's kept recordings take. */
  private async customerBytes(customerId: string): Promise<number> {
    const a = await this.prisma.sessionRecording.aggregate({ where: { customerId, state: { in: ['RECORDING', 'COMPLETE', 'INCOMPLETE'] } }, _sum: { bytes: true } });
    return Number(a._sum.bytes ?? 0n);
  }

  /** POST /tray/recordings/start */
  async start(body: { rustdeskId?: unknown; agentSecret?: unknown; signed?: unknown }, now = new Date()) {
    const d = await this.device(body.rustdeskId, body.agentSecret);
    const bad = async (code: string, message: string): Promise<never> => {
      await this.refused(d, null, code);
      throw new BadRequestException({ code, message });
    };
    const claimed = recordingClaimedKey(body.signed);
    if (!claimed) return bad('recording_signature_invalid', 'The start statement\'s signature is not a device signature.');
    const opened = openRecordingStatement('start', body.signed, claimed);
    if (!opened.ok) return bad(opened.code, opened.message);
    const p = parseStart(opened.bytes);
    if (!p.ok) return bad(p.code, p.message);
    const st = p.statement;
    if (st.rustdeskId !== d.rustdeskId || st.deviceSecretSha256 !== d.secretSha256) return bad('recording_wrong_device', 'The start statement names another computer.');
    const startedAt = new Date(st.startedAt);
    if (Math.abs(now.getTime() - startedAt.getTime()) > START_SKEW_MS) return bad('recording_stale', 'The start statement\'s time is too far from this server\'s.');
    const startSha = sha256Hex(opened.bytes);

    const reply = (r: Pick<Rec, 'id' | 'fps'>) => ({
      record: true, reason: null, recordingId: r.id, fps: r.fps, maxWidth: CAPTURE.maxWidth, quality: CAPTURE.quality,
      maxMinutes: MAX_MINUTES, segmentSeconds: SEGMENT_SECONDS,
    });
    const again = await this.prisma.sessionRecording.findUnique({ where: { startStatementSha256: startSha } });
    if (again) {
      if (again.endpointId !== d.id) return bad('recording_wrong_device', 'The start statement names another computer.');
      return reply(again);
    }

    const setting = await this.effective(d.customerId);
    if (setting.mode === 'off') return { record: false, reason: 'off' };
    if (!this.store.available) return { record: false, reason: 'storage_unavailable' };
    if (await this.customerBytes(d.customerId) >= this.customerMax) {
      await this.refused(d, null, 'quota_full');
      return { record: false, reason: 'quota_full' };
    }

    // Attribution, by session-events.service.ts's rule: someone is connected,
    // never who. One recent launch explains it; none or several do not.
    const open = await this.prisma.supportSession.findMany({
      where: { endpointId: d.id, isAdHoc: false, status: { in: OPEN_STATUSES } },
      select: { id: true, status: true, supportRequestId: true, launchRequestedAt: true, createdAt: true },
      orderBy: { createdAt: 'desc' }, take: 20,
    });
    const recent = open.filter((s) => s.status === 'SESSION_STARTED' || (s.launchRequestedAt ?? s.createdAt).getTime() >= now.getTime() - 30 * 60_000);
    const attribution = recent.length === 1 ? 'only_recent_launch' : recent.length === 0 ? 'none' : 'ambiguous';
    const supportSessionId = recent.length === 1 ? recent[0].id : null;
    const attended = recent.length === 1 ? !!recent[0].supportRequestId : recent.length === 0 ? false : null;
    const decision = shouldRecord(setting.mode, attended);
    if (!decision.record) return { record: false, reason: decision.reason };

    const pin = await this.prisma.sessionRecordingDeviceKey.findUnique({ where: { endpointId: d.id } });
    const keyChanged = !!pin && pin.key !== claimed;
    const rec = await this.prisma.$transaction(async (tx) => {
      const r = await tx.sessionRecording.create({
        data: {
          tenantId: d.tenantId, customerId: d.customerId, endpointId: d.id, supportSessionId, mode: setting.mode, attended, attribution,
          deviceKey: claimed, keyChanged, startStatementSha256: startSha, startStatement: JSON.stringify(body.signed), startedAt,
          receivedAt: now, lastActivityAt: now, lastSha256: startSha, fps: setting.fps, retentionDays: setting.retentionDays,
          expiresAt: new Date(startedAt.getTime() + setting.retentionDays * 86_400_000), agentVersion: st.agentVersion || null,
        },
      });
      if (!pin) {
        await tx.sessionRecordingDeviceKey.create({ data: { endpointId: d.id, key: claimed, recordingId: r.id } });
        await tx.activityLog.create({
          data: this.audit.entry({
            action: 'SESSION_RECORDING_KEY_PINNED', tenantId: d.tenantId ?? undefined, customerId: d.customerId, resource: 'endpoint', resourceId: d.id,
            meta: { endpointId: d.id, recordingId: r.id, keyFingerprint: resultKeyFingerprint(claimed) },
          }),
        });
      }
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'SESSION_RECORDING_STARTED', tenantId: d.tenantId ?? undefined, customerId: d.customerId, resource: 'session_recording', resourceId: r.id,
          meta: { endpointId: d.id, supportSessionId, mode: setting.mode, attribution, attended, keyChanged, keyFingerprint: resultKeyFingerprint(claimed), retentionDays: setting.retentionDays },
        }),
      });
      return r;
    });
    return reply(rec);
  }

  /** POST /tray/recordings/segment: the body is the segment, the statement and the secret are headers. */
  async segment(h: { rustdeskId?: unknown; agentSecret?: unknown; recordingId?: unknown; statement?: unknown }, input: unknown, now = new Date()) {
    const d = await this.device(h.rustdeskId, h.agentSecret);
    const body = recordingSegmentView(input);
    if (!body || body.length === 0) throw new BadRequestException({ code: 'recording_malformed', message: 'Send the segment as application/x-rem0te-recording-segment.' });
    const id = typeof h.recordingId === 'string' && /^[a-z0-9]{20,40}$/.test(h.recordingId) ? h.recordingId : null;
    const rec = id ? await this.prisma.sessionRecording.findUnique({ where: { id } }) : null;
    if (!rec || rec.endpointId !== d.id) throw new NotFoundException('No such recording on this computer');
    if (rec.endedAt || rec.state === 'EXPIRED' || rec.state === 'DELETED') throw new ConflictException({ code: 'RECORDING_CLOSED', message: 'This recording has ended.' });
    const fail = async (status: number, code: string, reason: string, message: string): Promise<never> => {
      await this.markIncomplete(rec.id, reason);
      await this.refused(d, rec.id, code);
      throw new HttpException({ code, message }, status);
    };
    let signed: unknown = null;
    try { signed = typeof h.statement === 'string' && h.statement.length < 32_000 ? JSON.parse(Buffer.from(h.statement, 'base64').toString('utf8')) : null; } catch { signed = null; }
    const opened = openRecordingStatement('segment', signed, rec.deviceKey);
    if (!opened.ok) return fail(400, opened.code, 'verification_failed', opened.message);
    const p = parseSegment(opened.bytes);
    if (!p.ok) return fail(400, p.code, 'verification_failed', p.message);
    const st = p.statement;
    if (st.recordingId !== rec.id) return fail(400, 'recording_wrong_recording', 'verification_failed', 'The segment statement names another recording.');
    if (body.length > MAX_SEGMENT_BYTES) return fail(413, 'RECORDING_SEGMENT_TOO_LARGE', 'size_limit', 'The segment is over 4 MiB; it was refused, not cut.');
    const disagree = segmentAgrees(st, body);
    if (disagree) return fail(400, 'recording_segment_mismatch', 'verification_failed', `The segment does not match its signed statement: ${disagree}.`);
    const storedAt = st.seq < rec.segmentCount
      ? (await this.prisma.sessionRecordingSegment.findUnique({ where: { recordingId_seq: { recordingId: rec.id, seq: st.seq } }, select: { sha256: true } }))?.sha256 ?? null
      : null;
    const v = chainVerdict(st, rec, storedAt);
    if (v.kind === 'duplicate') return { stored: false, seq: st.seq };
    if (v.kind !== 'next') return fail(409, 'RECORDING_CHAIN_BROKEN', v.reason, 'The segment does not continue this recording\'s chain.');
    if (Number(rec.bytes) + body.length > this.recordingMax || (await this.customerBytes(rec.customerId)) + body.length > this.customerMax) {
      return fail(413, 'RECORDING_TOO_LARGE', 'size_limit', 'A size limit for recordings was reached; the segment was refused, not cut.');
    }
    await this.store.write(rec.id, st.seq, st.sha256, body);
    try {
      await this.prisma.$transaction(async (tx) => {
        const u = await tx.sessionRecording.updateMany({
          where: { id: rec.id, segmentCount: st.seq, lastSha256: st.prevSha256, endedAt: null },
          data: { segmentCount: st.seq + 1, lastSha256: st.sha256, frameCount: { increment: st.frames }, bytes: { increment: body.length }, lastActivityAt: now },
        });
        if (u.count !== 1) throw new ConflictException({ code: 'RECORDING_CHAIN_BROKEN', message: 'Another segment took this place first.' });
        await tx.sessionRecordingSegment.create({
          data: {
            recordingId: rec.id, seq: st.seq, sha256: st.sha256, prevSha256: st.prevSha256, bytes: body.length, frames: st.frames,
            startMs: st.startMs, endMs: st.endMs, statement: JSON.stringify(signed), receivedAt: now,
            // 0.302 (rec.key-rotation): written under the current key just above.
            keyId: this.store.currentKeyId,
          },
        });
      });
    } catch (e) {
      if (e instanceof ConflictException) return fail(409, 'RECORDING_CHAIN_BROKEN', 'chain_conflict', 'Another segment took this place first.');
      throw e;
    }
    return { stored: true, seq: st.seq };
  }

  /** POST /tray/recordings/end */
  async end(body: { rustdeskId?: unknown; agentSecret?: unknown; recordingId?: unknown; signed?: unknown }, now = new Date()) {
    const d = await this.device(body.rustdeskId, body.agentSecret);
    const id = typeof body.recordingId === 'string' && /^[a-z0-9]{20,40}$/.test(body.recordingId) ? body.recordingId : null;
    const rec = id ? await this.prisma.sessionRecording.findUnique({ where: { id } }) : null;
    if (!rec || rec.endpointId !== d.id) throw new NotFoundException('No such recording on this computer');
    const asSent = JSON.stringify(body.signed ?? null);
    if (rec.endedAt) {
      if (rec.endStatement === asSent) return { state: rec.state, incompleteReason: rec.incompleteReason };
      throw new ConflictException({ code: 'RECORDING_CLOSED', message: 'This recording has already ended.' });
    }
    const bad = async (code: string, message: string): Promise<never> => {
      await this.markIncomplete(rec.id, 'verification_failed');
      await this.refused(d, rec.id, code);
      throw new BadRequestException({ code, message });
    };
    const opened = openRecordingStatement('end', body.signed, rec.deviceKey);
    if (!opened.ok) return bad(opened.code, opened.message);
    const p = parseEnd(opened.bytes);
    if (!p.ok) return bad(p.code, p.message);
    const st = p.statement;
    if (st.recordingId !== rec.id) return bad('recording_wrong_recording', 'The end statement names another recording.');
    let endedAt = new Date(st.endedAt);
    if (endedAt < rec.startedAt) endedAt = rec.startedAt;
    if (endedAt > now) endedAt = now;
    const out = await this.prisma.$transaction(async (tx) => {
      const cur = await tx.sessionRecording.findUniqueOrThrow({ where: { id: rec.id } });
      if (cur.endedAt) throw new ConflictException({ code: 'RECORDING_CLOSED', message: 'This recording has already ended.' });
      const next = cur.state === 'RECORDING' || cur.state === 'INCOMPLETE' ? stateAfterEnd(cur, st) : { state: cur.state, incompleteReason: cur.incompleteReason };
      await tx.sessionRecording.update({
        where: { id: rec.id },
        data: { endedAt, endReason: st.reason, endVerified: true, endStatement: asSent, state: next.state, incompleteReason: next.incompleteReason, lastActivityAt: now },
      });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'SESSION_RECORDING_ENDED', tenantId: d.tenantId ?? undefined, customerId: d.customerId, resource: 'session_recording', resourceId: rec.id,
          meta: { endpointId: d.id, state: next.state, incompleteReason: next.incompleteReason, endReason: st.reason, segments: cur.segmentCount, frames: cur.frameCount, dropped: st.dropped },
        }),
      });
      return next;
    });
    return out;
  }

  // ── The console ────────────────────────────────────────────────────────────

  /** The recording, if the caller may watch it: 404 for anything they may not see. */
  private async reach(actor: ActorContext, id: string): Promise<Rec> {
    const rec = /^[a-z0-9]{20,40}$/.test(id) ? await this.prisma.sessionRecording.findUnique({ where: { id } }) : null;
    if (!rec) throw new NotFoundException('Recording not found');
    if (!actor.isPlatformAdmin && rec.customerId !== actor.businessId) throw new NotFoundException('Recording not found');
    const ep = await this.prisma.endpoint.findUnique({ where: { id: rec.endpointId }, select: { id: true, customerId: true } });
    if (ep && ep.customerId === rec.customerId) {
      await this.acl.assertEndpointCapabilities(actor, rec.endpointId, [CAP.COMPUTERS_VIEW, CAP.RECORDINGS_VIEW]);
    } else if (!this.acl.isBusinessOwner(actor) || !this.acl.can(actor, CAP.RECORDINGS_VIEW)) {
      // The computer is gone or moved: only the customer's owner or the MSP.
      throw new NotFoundException('Recording not found');
    }
    return rec;
  }

  private words(r: Pick<Rec, 'state' | 'incompleteReason'>) {
    if (r.state === 'RECORDING') return 'Recording';
    if (r.state === 'COMPLETE') return 'Complete: every segment verified and the end statement agrees.';
    if (r.state === 'EXPIRED') return 'Expired: deleted at the end of its retention.';
    if (r.state === 'DELETED') return 'Deleted before its retention ended.';
    return REASON_WORDS[r.incompleteReason ?? 'unknown'] ?? REASON_WORDS.unknown;
  }

  private row(r: Rec, names: Map<string, string>, customers: Map<string, string>) {
    return {
      id: r.id, state: r.state, incompleteReason: r.incompleteReason, stateWords: this.words(r),
      endpointId: r.endpointId, endpointName: names.get(r.endpointId) ?? null, customerId: r.customerId, customerName: customers.get(r.customerId) ?? null,
      supportSessionId: r.supportSessionId, mode: r.mode, attended: r.attended, attribution: r.attribution,
      startedAt: r.startedAt, endedAt: r.endedAt, endReason: r.endReason, durationMs: r.endedAt ? r.endedAt.getTime() - r.startedAt.getTime() : null,
      segments: r.segmentCount, frames: r.frameCount, bytes: Number(r.bytes), fps: r.fps, expiresAt: r.expiresAt, retentionDays: r.retentionDays,
      playable: (r.state === 'COMPLETE' || r.state === 'INCOMPLETE' || r.state === 'RECORDING') && r.segmentCount > 0,
    };
  }

  /** GET /session-recordings?businessId&endpointId&state */
  async list(actor: ActorContext, q: { businessId?: string; endpointId?: string; state?: string; take?: string }) {
    const take = Math.min(Math.max(Number(q.take) || 100, 1), 200);
    const where: Prisma.SessionRecordingWhereInput = {};
    if (q.state && ['RECORDING', 'COMPLETE', 'INCOMPLETE', 'EXPIRED', 'DELETED'].includes(q.state)) where.state = q.state;
    if (q.endpointId) {
      await this.acl.assertEndpointCapabilities(actor, q.endpointId, [CAP.COMPUTERS_VIEW, CAP.RECORDINGS_VIEW]);
      const ep = await this.prisma.endpoint.findUniqueOrThrow({ where: { id: q.endpointId }, select: { customerId: true } });
      where.endpointId = q.endpointId;
      where.customerId = ep.customerId ?? '__none__';
    } else if (this.acl.isBusinessOwner(actor)) {
      this.acl.assertCapability(actor, CAP.RECORDINGS_VIEW);
      Object.assign(where, this.acl.businessWhere(actor, q.businessId));
    } else {
      // A Business User or a technician: the computers they can see with this permission.
      if (!actor.technician) this.acl.assertCapability(actor, CAP.RECORDINGS_VIEW);
      const scope = this.acl.resolveScope(actor, q.businessId);
      const eps = await this.prisma.endpoint.findMany({
        where: { AND: [this.acl.endpointVisibilityWhere(actor, q.businessId), this.acl.endpointRestrictionWhere(actor, CAP.RECORDINGS_VIEW)] },
        select: { id: true }, take: 5000,
      });
      where.endpointId = { in: eps.map((e) => e.id) };
      if (scope) where.customerId = scope;
    }
    const rows = await this.prisma.sessionRecording.findMany({ where, orderBy: { startedAt: 'desc' }, take });
    const eps = await this.prisma.endpoint.findMany({ where: { id: { in: [...new Set(rows.map((r) => r.endpointId))] } }, select: { id: true, name: true } });
    const cs = await this.prisma.customer.findMany({ where: { id: { in: [...new Set(rows.map((r) => r.customerId))] } }, select: { id: true, name: true } });
    const names = new Map(eps.map((e) => [e.id, e.name]));
    const customers = new Map(cs.map((c) => [c.id, c.name]));
    return { recordings: rows.map((r) => this.row(r, names, customers)), storage: { available: this.store.available } };
  }

  /** GET /session-recordings/:id: the recording, its segments and what its chain says. */
  async get(actor: ActorContext, id: string) {
    const r = await this.reach(actor, id);
    const [segs, ep, c] = await Promise.all([
      this.prisma.sessionRecordingSegment.findMany({ where: { recordingId: r.id }, orderBy: { seq: 'asc' }, select: { seq: true, sha256: true, prevSha256: true, bytes: true, frames: true, startMs: true, endMs: true, receivedAt: true, stored: true } }),
      this.prisma.endpoint.findUnique({ where: { id: r.endpointId }, select: { id: true, name: true } }),
      this.prisma.customer.findUnique({ where: { id: r.customerId }, select: { id: true, name: true } }),
    ]);
    return {
      ...this.row(r, new Map(ep ? [[ep.id, ep.name]] : []), new Map(c ? [[c.id, c.name]] : [])),
      keyFingerprint: resultKeyFingerprint(r.deviceKey), keyChanged: r.keyChanged, endVerified: r.endVerified, agentVersion: r.agentVersion,
      format: 'Timed JPEG still frames, not video; no audio.',
      segmentList: segs,
      canDelete: actor.isPlatformAdmin && !actor.machine && r.state !== 'DELETED' && r.state !== 'EXPIRED',
    };
  }

  /** POST /session-recordings/:id/playback { kind }: a grant of an hour, written with its audit row. */
  async grant(actor: ActorContext, id: string, kind: 'view' | 'download', now = new Date()) {
    if (actor.machine) throw new ForbiddenException('An API key cannot watch a recording');
    const r = await this.reach(actor, id);
    if (r.state === 'EXPIRED' || r.state === 'DELETED' || r.segmentCount === 0) throw new ConflictException({ code: 'RECORDING_NOT_PLAYABLE', message: 'There is nothing to play: no segments are kept.' });
    const g = await this.prisma.$transaction(async (tx) => {
      const a = await tx.sessionRecordingAccess.create({ data: { recordingId: r.id, userId: actor.userId, kind, expiresAt: new Date(now.getTime() + ACCESS_MS) } });
      await tx.activityLog.create({
        data: this.audit.entry({
          tenantId: r.tenantId ?? undefined, customerId: r.customerId, actorId: actor.userId, actorIp: actor.ip,
          action: kind === 'view' ? 'SESSION_RECORDING_VIEWED' : 'SESSION_RECORDING_DOWNLOADED', resource: 'session_recording', resourceId: r.id,
          meta: { endpointId: r.endpointId, accessId: a.id, state: r.state, segments: r.segmentCount },
        }),
      });
      return a;
    });
    return { accessId: g.id, kind, expiresAt: g.expiresAt };
  }

  private async liveGrant(actor: ActorContext, r: Rec, accessId: unknown, kinds: string[], now: Date) {
    const a = typeof accessId === 'string' && /^[a-z0-9]{20,40}$/.test(accessId)
      ? await this.prisma.sessionRecordingAccess.findUnique({ where: { id: accessId } }) : null;
    if (!a || a.recordingId !== r.id || a.userId !== actor.userId || a.expiresAt <= now || !kinds.includes(a.kind)) {
      throw new ForbiddenException({ code: 'RECORDING_ACCESS_REQUIRED', message: 'Open the recording again: playback needs a current grant of your own.' });
    }
  }

  /** GET /session-recordings/:id/segments/:seq?access=: one decrypted, verified segment. */
  async readSegment(actor: ActorContext, id: string, seq: number, accessId: unknown, now = new Date()) {
    const r = await this.reach(actor, id);
    await this.liveGrant(actor, r, accessId, ['view', 'download'], now);
    const s = Number.isInteger(seq) ? await this.prisma.sessionRecordingSegment.findUnique({ where: { recordingId_seq: { recordingId: r.id, seq } } }) : null;
    if (!s || !s.stored || r.state === 'EXPIRED' || r.state === 'DELETED') throw new NotFoundException('Segment not found');
    try {
      const body = await this.store.read(r.id, s.seq, s.sha256);
      // Checked again as it leaves: the player reads what was signed.
      if (!decodeSegment(body).ok) throw new Error('segment does not decode');
      return body;
    } catch (e) {
      this.logger.error(`recording ${r.id} segment ${s.seq} could not be read: ${String(e)}`);
      throw new ServiceUnavailableException({ code: 'RECORDING_UNREADABLE', message: 'This segment could not be read or did not verify on this server.' });
    }
  }

  /**
   * GET /session-recordings/:id/download?access=: an evidence bundle (JSON):
   * the recording's facts, the signed start, every segment's signed
   * statement and bytes (base64), and the signed end, so it can be verified
   * away from this server. Streamed one segment at a time.
   */
  async *bundle(actor: ActorContext, id: string, accessId: unknown, now = new Date()): AsyncGenerator<string> {
    const r = await this.reach(actor, id);
    await this.liveGrant(actor, r, accessId, ['download'], now);
    const segs = await this.prisma.sessionRecordingSegment.findMany({ where: { recordingId: r.id, stored: true }, orderBy: { seq: 'asc' }, select: { seq: true, sha256: true, statement: true } });
    const head = {
      schema: 'rem0te-recording-bundle/1',
      note: 'Timed JPEG still frames, not video. Each segment: "R0SEG1\\n" then (offsetMs u32 BE, length u32 BE, JPEG)+. Verify each statement with the device key under its prefix (docs/session-recording.md).',
      recordingId: r.id, endpointId: r.endpointId, customerId: r.customerId, state: r.state, incompleteReason: r.incompleteReason,
      deviceKey: r.deviceKey, startedAt: r.startedAt, endedAt: r.endedAt, start: JSON.parse(r.startStatement), end: r.endStatement ? JSON.parse(r.endStatement) : null,
    };
    yield `${JSON.stringify(head).slice(0, -1)},"segments":[`;
    let first = true;
    for (const s of segs) {
      const body = await this.store.read(r.id, s.seq, s.sha256);
      yield `${first ? '' : ','}${JSON.stringify({ seq: s.seq, signed: JSON.parse(s.statement), body: body.toString('base64') })}`;
      first = false;
    }
    yield ']}\n';
  }

  /** DELETE /session-recordings/:id { reason }: the Platform Admin only, before retention ends. Audited first; the files go after. */
  async remove(actor: ActorContext, id: string, reason: unknown, now = new Date()) {
    // Scope first: another customer's recording is a 404 to everyone but the MSP.
    const r = await this.reach(actor, id);
    this.acl.assertPlatformAdmin(actor);
    // eslint-disable-next-line no-control-regex -- control characters are exactly what this strips
    const why = typeof reason === 'string' ? reason.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 500) : '';
    if (why.length < 10) throw new BadRequestException({ code: 'REASON_REQUIRED', message: 'Say why this recording is deleted before its retention ends (at least 10 characters).' });
    if (r.state === 'DELETED' || r.state === 'EXPIRED') throw new ConflictException({ code: 'RECORDING_GONE', message: 'This recording is already gone.' });
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.sessionRecording.updateMany({ where: { id: r.id, state: r.state }, data: { state: 'DELETED', deletedAt: now, deletedById: actor.userId, deleteReason: why } });
      if (u.count !== 1) throw new ConflictException({ code: 'RECORDING_CHANGED', message: 'The recording changed; reload and try again.' });
      await tx.activityLog.create({
        data: this.audit.entry({
          tenantId: r.tenantId ?? undefined, customerId: r.customerId, actorId: actor.userId, actorIp: actor.ip,
          action: 'SESSION_RECORDING_DELETED', resource: 'session_recording', resourceId: r.id,
          meta: { endpointId: r.endpointId, previousState: r.state, incompleteReason: r.incompleteReason, segments: r.segmentCount, reason: why },
        }),
      });
    });
    await this.removeFiles(r.id);
    return { deleted: true };
  }

  /** POST /session-recordings/devices/:endpointId/forget-key: a Business Owner or the MSP. The next start pins the key it names. */
  async forgetKey(actor: ActorContext, endpointId: string) {
    const ep = await this.acl.assertEndpointInScope(actor, endpointId);
    if (!ep.customerId || !this.ownsBusiness(actor, ep.customerId)) throw new ForbiddenException('Only a Business Owner or the MSP can forget a computer\'s recording key');
    const pin = await this.prisma.sessionRecordingDeviceKey.findUnique({ where: { endpointId: ep.id } });
    if (!pin) throw new ConflictException({ code: 'NO_PINNED_KEY', message: 'No recording key is pinned for this computer.' });
    await this.prisma.$transaction(async (tx) => {
      const d = await tx.sessionRecordingDeviceKey.deleteMany({ where: { endpointId: ep.id, key: pin.key } });
      if (d.count !== 1) throw new ConflictException({ code: 'NO_PINNED_KEY', message: 'The pinned key changed at the same moment. Reload and try again.' });
      await tx.activityLog.create({
        data: this.audit.entry({
          tenantId: ep.tenantId ?? undefined, customerId: ep.customerId!, actorId: actor.userId, actorIp: actor.ip,
          action: 'SESSION_RECORDING_KEY_FORGOTTEN', resource: 'endpoint', resourceId: ep.id,
          meta: { endpointId: ep.id, keyFingerprint: resultKeyFingerprint(pin.key), pinnedAt: pin.pinnedAt.toISOString() },
        }),
      });
    });
    return { forgotten: true };
  }

  /** The pinned key for a computer the caller can see, for the device page. */
  async deviceKey(actor: ActorContext, endpointId: string) {
    await this.acl.assertEndpointCapabilities(actor, endpointId, [CAP.COMPUTERS_VIEW, CAP.RECORDINGS_VIEW]);
    const pin = await this.prisma.sessionRecordingDeviceKey.findUnique({ where: { endpointId } });
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { customerId: true } });
    return { pinned: pin ? { keyFingerprint: resultKeyFingerprint(pin.key), pinnedAt: pin.pinnedAt } : null, canForget: !!pin && !!ep?.customerId && this.ownsBusiness(actor, ep.customerId) };
  }

  // ── Sweep ──────────────────────────────────────────────────────────────────

  private async removeFiles(id: string) {
    try {
      await this.store.remove(id);
      await this.prisma.sessionRecordingSegment.updateMany({ where: { recordingId: id }, data: { stored: false } });
    } catch (e) {
      // Retried by the next sweep: the row already says it is gone.
      this.logger.warn(`recording ${id}: files not removed yet: ${String(e)}`);
    }
  }

  /**
   * Every ten minutes: recordings silent for 15 minutes with no end are
   * incomplete (no_end); recordings past their retention expire (state
   * EXPIRED and an audit row in one transaction, then the files go); files
   * of expired or deleted recordings left behind by a failure are removed.
   * A recording is never deleted early by this sweep: a customer turning
   * recording off, or being removed, deletes nothing already recorded.
   */
  // ── Key rotation (0.302, rec.key-rotation) ─────────────────────────────────

  /** Stored segments the sweep has still to look at or re-encrypt: never read, or under a previous key. */
  private pendingWhere(): Prisma.SessionRecordingSegmentWhereInput {
    return { stored: true, OR: [{ keyId: null }, { keyId: { in: this.store.previousKeyIds } }] };
  }

  /** What the settings card says about the key: how many previous keys are configured and how many segments are left. */
  async keyStatus() {
    if (!this.store.available) return null;
    const cur = this.store.currentKeyId!;
    const [pending, unreadable] = await Promise.all([
      this.prisma.sessionRecordingSegment.count({ where: this.pendingWhere() }),
      this.prisma.sessionRecordingSegment.count({ where: { stored: true, keyId: { notIn: [cur, ...this.store.previousKeyIds] }, NOT: { keyId: null } } }),
    ]);
    return { previousKeys: this.store.previousKeyCount, pendingSegments: pending, unreadableSegments: unreadable };
  }

  /**
   * Re-encrypt stored segments under the current key: R0ENC1 files (0.262–0.301) and files under a key in
   * SESSION_RECORDING_KEY_PREVIOUS. Bounded per sweep (REKEY_BATCH × REKEY_ROUNDS); one audit row per sweep
   * that changed or failed anything. A file this server cannot open is marked (unreadable / missing /
   * invalid, or the unknown key id it names) and left alone: it is not retried until a previous key with
   * that id is configured, and it is never deleted.
   */
  async rekey(): Promise<{ rewrapped: number; current: number; failed: number } | null> {
    if (!this.store.available) return null;
    const cur = this.store.currentKeyId!;
    let rewrapped = 0, current = 0, failed = 0;
    for (let round = 0; round < REKEY_ROUNDS; round++) {
      const rows = await this.prisma.sessionRecordingSegment.findMany({
        where: this.pendingWhere(), select: { id: true, recordingId: true, seq: true, sha256: true, keyId: true }, orderBy: { id: 'asc' }, take: REKEY_BATCH,
      });
      if (!rows.length) break;
      for (const r of rows) {
        let next: string;
        try {
          const state = await this.store.keyState(r.recordingId, r.seq, r.sha256);
          if (state === 'current') { next = cur; current++; }
          else if (state === 'previous') { await this.store.rewrap(r.recordingId, r.seq, r.sha256); next = cur; rewrapped++; }
          else if (state === 'unknown') { next = (await this.store.headerKeyId(r.recordingId, r.seq, r.sha256)) ?? 'unreadable'; failed++; }
          else { next = state; failed++; }
        } catch {
          next = 'unreadable'; failed++;
        }
        // Only the row as it was read: a concurrent sweep that got there first is not overwritten.
        await this.prisma.sessionRecordingSegment.updateMany({ where: { id: r.id, keyId: r.keyId }, data: { keyId: next } });
      }
      if (rows.length < REKEY_BATCH) break;
    }
    if (rewrapped || failed) {
      await this.audit.log({
        action: 'SESSION_RECORDING_REKEYED', resource: 'session_recording_key', resourceId: cur,
        meta: { toKeyId: cur, rewrapped, alreadyCurrent: current, failed, previousKeys: this.store.previousKeyCount },
      });
      this.logger.log(`session recording key rotation: ${rewrapped} re-encrypted, ${failed} could not be read`);
    }
    return { rewrapped, current, failed };
  }

  async sweep(now = new Date()) {
    try {
      const silent = await this.prisma.sessionRecording.updateMany({
        where: { state: 'RECORDING', endedAt: null, lastActivityAt: { lt: new Date(now.getTime() - SILENT_MS) } },
        data: { state: 'INCOMPLETE', incompleteReason: 'no_end' },
      });
      const due = await this.prisma.sessionRecording.findMany({ where: { expiresAt: { lte: now }, state: { notIn: ['EXPIRED', 'DELETED'] } }, take: 200 });
      let expired = 0;
      for (const r of due) {
        const ok = await this.prisma.$transaction(async (tx) => {
          const u = await tx.sessionRecording.updateMany({ where: { id: r.id, state: r.state }, data: { state: 'EXPIRED' } });
          if (u.count !== 1) return false;
          await tx.activityLog.create({
            data: this.audit.entry({
              tenantId: r.tenantId ?? undefined, customerId: r.customerId, action: 'SESSION_RECORDING_EXPIRED', resource: 'session_recording', resourceId: r.id,
              meta: { endpointId: r.endpointId, previousState: r.state, incompleteReason: r.incompleteReason, retentionDays: r.retentionDays, segments: r.segmentCount },
            }),
          });
          return true;
        });
        if (ok) { expired++; await this.removeFiles(r.id); }
      }
      const left = await this.prisma.sessionRecordingSegment.findMany({ where: { stored: true, recording: { state: { in: ['EXPIRED', 'DELETED'] } } }, distinct: ['recordingId'], select: { recordingId: true }, take: 200 });
      for (const l of left) await this.removeFiles(l.recordingId);
      await this.prisma.sessionRecordingAccess.deleteMany({ where: { expiresAt: { lt: new Date(now.getTime() - 86_400_000) } } });
      const rekeyed = await this.rekey();
      return { silent: silent.count, expired, rekeyed };
    } catch (e) {
      this.logger.warn(`session recording sweep failed: ${String(e)}`);
      return null;
    }
  }
}
