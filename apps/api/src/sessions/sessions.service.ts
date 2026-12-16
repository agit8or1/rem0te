import { Injectable, NotFoundException, ForbiddenException, BadRequestException, ConflictException } from '@nestjs/common';
import { assertAssigned } from '../common/unassigned';
import { Prisma, SessionStatus } from '@prisma/client';
import { noteVisibilityWhere } from '../notes/notes.service';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, technicianGrantAllows, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { CreateSessionDto, CompleteSessionDto, SessionEventDto } from './dto/create-session.dto';
import { SessionEventsService } from './session-events.service';
import { STATUS_LABEL, TERMINAL, type SessionStatusValue } from './session-state';
import { LEGACY_CANNOT_SEE, LEGACY_CONSENT, TECHNICIAN_FAILURE_REASONS, legacyTimeline, parseReason, refusalText } from './connect-timeline';

/** 0.171 (§161): a Connect refusal is one of these audit rows, written by authorizeConnect's callers. */
const REFUSAL_ACTIONS = ['CONNECTION_GRANT_DENIED', 'PRIVILEGED_WORK_DENIED'] as const;
/** How far back, and how many, the device's Connect attempts go. */
const ATTEMPT_DAYS = 30;
const ATTEMPT_MAX = 20;
/** "Session active" needs the device's agent within this (web lib/remote-states.ts ACTIVE_WINDOW_MS). */
const ACTIVE_WINDOW_MS = 10 * 60_000;

/** Event names: plain identifiers, so they render inertly in the timeline. */
const EVENT_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * Support sessions.
 *
 * Sessions carry their own `customerId` so a Quick Connect session — which
 * has no endpoint to inherit a business from — is still confined to the
 * business that started it.
 */
@Injectable()
export class SessionsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly events: SessionEventsService,
  ) {}

  /**
   * READ scope for session queries.
   *
   * A Business User who cannot view history only ever sees sessions they ran
   * themselves — the business filter alone would show them their colleagues'.
   *
   * This is visibility only. `support:history_view` lets someone read their
   * colleagues' sessions; it never lets them change one. Every mutation goes
   * through `loadForMutation`, which applies this scope and then a separate
   * write check. Until 0.19.12 complete/cancel/addEvent reused this filter as
   * their authorization, so `computers:connect` + `support:history_view` was
   * enough to close or inject events into another technician's session.
   */
  private sessionScope(actor: ActorContext, businessId?: string): Prisma.SupportSessionWhereInput {
    const scope = this.acl.resolveScope(actor, businessId);
    if (this.acl.isBusinessOwner(actor)) return { ...(scope ? { customerId: scope } : {}) };
    // 0.183 (§173, M4): colleagues' sessions only at computers this caller
    // sees: a technician's computers from a grant carrying support:history_view
    // (the capability and the computer from one grant), a Business User's
    // through endpointVisibilityWhere. Their own sessions always.
    const seen = actor.technician
      ? this.acl.endpointRestrictionWhere(actor, CAP.HISTORY_VIEW)
      : this.acl.endpointVisibilityWhere(actor, scope);
    return {
      ...(scope ? { customerId: scope } : {}),
      ...(this.acl.can(actor, CAP.HISTORY_VIEW)
        ? { OR: [{ technicianId: actor.userId }, { endpoint: seen }] }
        : { technicianId: actor.userId }),
    };
  }

  /**
   * WRITE authorization: the technician who owns the session, or a
   * supervisor — a Business Owner of the session's business, or a Platform
   * Admin. The business boundary is the read scope's (`resolveScope`), so a
   * Business Owner is never a supervisor of another business's sessions.
   *
   * A session the caller cannot see is 404, exactly as before; one they can
   * see but not change is 403. Nothing is written for either.
   */
  private async loadForMutation(actor: ActorContext, id: string) {
    const session = await this.prisma.supportSession.findFirst({
      where: { id, ...this.sessionScope(actor) },
      select: { id: true, tenantId: true, customerId: true, technicianId: true, status: true, startedAt: true },
    });
    if (!session) throw new NotFoundException('Session not found');
    if (session.technicianId !== actor.userId && !this.acl.isBusinessOwner(actor)) {
      throw new ForbiddenException('Only the technician who ran this session, or a Business Owner, can change it');
    }
    return session;
  }

  async findAll(
    actor: ActorContext,
    opts: {
      status?: SessionStatus;
      technicianId?: string;
      endpointId?: string;
      businessId?: string;
      page?: number;
      limit?: number;
    } = {},
  ) {
    const page = opts.page ?? 1;
    const limit = Math.min(opts.limit ?? 50, 200);
    const skip = (page - 1) * limit;

    const where = {
      ...this.sessionScope(actor, opts.businessId),
      ...(opts.status ? { status: opts.status } : {}),
      ...(opts.technicianId ? { technicianId: opts.technicianId } : {}),
      ...(opts.endpointId ? { endpointId: opts.endpointId } : {}),
    };

    const [sessions, total] = await Promise.all([
      this.prisma.supportSession.findMany({
        where,
        orderBy: { createdAt: 'desc' },
        skip,
        take: limit,
        include: {
          technician: { select: { id: true, email: true, firstName: true, lastName: true } },
          customer: { select: { id: true, name: true } },
          endpoint: { select: { id: true, name: true, hostname: true, rustdeskNode: { select: { rustdeskId: true } } } },
        },
      }),
      this.prisma.supportSession.count({ where }),
    ]);

    return { sessions, total, page, limit, pages: Math.ceil(total / limit) };
  }

  async findOne(actor: ActorContext, id: string) {
    const session = await this.prisma.supportSession.findFirst({
      where: { id, ...this.sessionScope(actor) },
      include: {
        technician: { select: { id: true, email: true, firstName: true, lastName: true } },
        customer: { select: { id: true, name: true } },
        endpoint: {
          select: {
            id: true, name: true, hostname: true,
            rustdeskNode: { select: { rustdeskId: true } },
            customer: { select: { id: true, name: true } },
            site: { select: { id: true, name: true } },
          },
        },
        events: { orderBy: { timestamp: 'asc' } },
        noteRels: {
          // 0.183 (§173, M3): an MSP-internal note is not a customer's to read.
          where: noteVisibilityWhere(actor, null),
          include: { author: { select: { id: true, email: true, firstName: true, lastName: true } } },
          orderBy: [{ isPinned: 'desc' }, { createdAt: 'desc' }],
        },
        launcherToken: { select: { id: true, createdAt: true, expiresAt: true, usedAt: true, revokedAt: true } },
      },
    });
    if (!session) throw new NotFoundException('Session not found');
    // 0.171 (§161): the stages as evidence allows, and what Rem0te cannot see.
    return { ...session, timeline: legacyTimeline(session, session.events ?? []) };
  }

  /**
   * 0.171 (§161): one computer's recent Connect attempts. Sessions come
   * through sessionScope (a Business User without history sees only their
   * own). A refused Connect makes no session, so it is read from the audit
   * row its refusal wrote (CONNECTION_GRANT_DENIED, PRIVILEGED_WORK_DENIED on
   * this computer): only the caller's own unless they may read colleagues'
   * sessions, and only the reason code and stage from its meta, put into
   * words by refusalText. Reads only.
   */
  async attempts(actor: ActorContext, endpointId: string) {
    if (!endpointId) throw new BadRequestException('endpointId is required');
    this.acl.assertCapability(actor, CAP.SESSIONS_VIEW);
    await this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
    const since = new Date(Date.now() - ATTEMPT_DAYS * 86_400_000);
    const scope = this.sessionScope(actor);
    // 0.183 (§173, M4): a technician's history capability from the grant on this computer.
    const canSeeOthers = this.acl.isBusinessOwner(actor)
      || (actor.technician ? technicianGrantAllows(actor.technician, CAP.HISTORY_VIEW, endpointId) : this.acl.can(actor, CAP.HISTORY_VIEW));
    const [sessions, refusals] = await Promise.all([
      this.prisma.supportSession.findMany({
        where: { ...scope, endpointId, createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' }, take: ATTEMPT_MAX,
        include: {
          technician: { select: { id: true, email: true, firstName: true, lastName: true } },
          events: { orderBy: { timestamp: 'asc' } },
          launcherToken: { select: { createdAt: true, expiresAt: true, usedAt: true } },
        },
      }),
      this.prisma.activityLog.findMany({
        where: {
          resource: 'endpoint', resourceId: endpointId, action: { in: [...REFUSAL_ACTIONS] }, createdAt: { gte: since },
          ...(canSeeOthers ? {} : { actorId: actor.userId }),
        },
        orderBy: { createdAt: 'desc' }, take: ATTEMPT_MAX,
        select: { id: true, createdAt: true, action: true, actorId: true, metadata: true, actor: { select: { id: true, email: true, firstName: true, lastName: true } } },
      }),
    ]);
    const meta = (m: unknown) => (m && typeof m === 'object' && !Array.isArray(m) ? (m as Record<string, unknown>) : {});
    const word = (v: unknown) => (typeof v === 'string' && /^[a-z_]{1,64}$/.test(v) ? v : null);
    const rows = [
      ...sessions.map((s) => {
        const t = legacyTimeline(s, s.events);
        return {
          kind: 'session' as const, id: s.id, at: s.createdAt.toISOString(), technician: s.technician, status: s.status,
          stage: t.status, current: t.current, failure: t.failure, transport: t.transport, client: t.client, atLaunch: t.atLaunch,
        };
      }),
      ...refusals
        // A refusal the grant path and the policy both audited is one attempt: keep the policy's row.
        .filter((r) => !(r.action === 'CONNECTION_GRANT_DENIED' && refusals.some((o) => o.action === 'PRIVILEGED_WORK_DENIED' && o.actorId === r.actorId && Math.abs(o.createdAt.getTime() - r.createdAt.getTime()) < 5_000)))
        .map((r) => {
          const m = meta(r.metadata);
          const reason = word(m.reason) ?? word(m.denied);
          return {
            kind: 'refused' as const, id: r.id, at: r.createdAt.toISOString(), technician: r.actor,
            reason, reasonText: refusalText(reason), stage: word(m.stage),
          };
        }),
    ].sort((a, b) => b.at.localeCompare(a.at)).slice(0, ATTEMPT_MAX);
    return {
      attempts: rows,
      refusalsShown: canSeeOthers ? 'all' as const : 'own' as const,
      days: ATTEMPT_DAYS,
      // Said once for every Legacy attempt here.
      cannotSee: LEGACY_CANNOT_SEE,
      consent: LEGACY_CONSENT,
    };
  }

  /**
   * Open a session.
   *
   * Ad-hoc sessions go through Quick Connect, which has its own gate; this
   * path is for sessions against an enrolled computer, and the caller must be
   * authorised for that specific computer.
   */
  async create(actor: ActorContext, dto: CreateSessionDto) {
    if (!dto.endpointId && !dto.adHocRustdeskId) {
      throw new BadRequestException('Either endpointId or adHocRustdeskId is required');
    }
    if (dto.adHocRustdeskId) {
      throw new BadRequestException('Use Quick Connect for ad-hoc support sessions');
    }

    this.acl.assertCapability(actor, CAP.COMPUTERS_CONNECT);

    const endpoint = await this.acl.assertEndpointInScope(actor, dto.endpointId!);
    // 0.57 (§70): a computer in the unassigned pool has no business and no
    // tenant to hold a session; nothing connects to it until it is adopted.
    // Only a Platform Admin can see one, and the insert below used to assume
    // a tenant (endpoint.tenantId!).
    assertAssigned(endpoint);

    // Owners and admins may reach any computer in scope; technicians their
    // assignment's; everyone else needs an active grant or COMPANY_WIDE.
    {
      const authorized = await this.acl.canReachEndpoint(actor, endpoint, undefined, CAP.COMPUTERS_CONNECT);
      if (!authorized) {
        await this.audit.log({
          tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
          actorId: actor.userId, actorIp: actor.ip,
          action: 'SESSION_LAUNCHED', resource: 'support_session',
          meta: { endpointId: endpoint.id, denied: 'no_access' },
        });
        throw new ForbiddenException('You do not have access to this device');
      }
    }

    const session = await this.prisma.supportSession.create({
      data: {
        tenantId: endpoint.tenantId!,
        customerId: endpoint.customerId,
        technicianId: actor.userId,
        endpointId: endpoint.id,
        isAdHoc: false,
        contactName: dto.contactName ?? null,
        contactEmail: dto.contactEmail ?? null,
        issueDescription: dto.issueDescription ?? null,
        status: SessionStatus.PENDING,
      },
      include: {
        technician: { select: { id: true, email: true, firstName: true, lastName: true } },
        endpoint: { select: { id: true, name: true, hostname: true, rustdeskNode: { select: { rustdeskId: true } } } },
      },
    });

    await this.audit.log({
      tenantId: endpoint.tenantId ?? undefined, customerId: endpoint.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'SESSION_LAUNCHED', resource: 'support_session', resourceId: session.id,
      meta: { endpointId: endpoint.id },
    });

    return session;
  }

  /**
   * The technician closes a session out. Their notes, disposition and any
   * manually entered work time are kept on the row; the measured connection
   * duration is NOT computed from this — a technician's click is a report,
   * not a measurement (see session-state.ts).
   */
  async complete(actor: ActorContext, id: string, dto: CompleteSessionDto) {
    const session = await this.loadForMutation(actor, id);
    if (TERMINAL.includes(session.status as SessionStatusValue)) {
      throw new ConflictException(`Session is already ${STATUS_LABEL[session.status as SessionStatusValue].toLowerCase()}`);
    }
    // The transition first, refusing rather than recording if it no longer
    // applies (a racing close won): then nothing at all is written, notes
    // included.
    const r = await this.events.record(id, { type: 'technician_completed', source: 'technician', receivedAt: new Date() }, {
      actorId: actor.userId, dedupeKey: 'technician:completed', requireApplied: true,
    });
    if (!r.applied) throw new ConflictException('Session was closed by another request');
    await this.prisma.supportSession.update({
      where: { id },
      data: {
        notes: dto.notes ?? undefined,
        disposition: dto.disposition ?? undefined,
        ...(dto.manualWorkMinutes !== undefined ? { manualWorkMinutes: dto.manualWorkMinutes } : {}),
      },
    });
    await this.audit.log({
      tenantId: session.tenantId, customerId: session.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'SESSION_COMPLETED', resource: 'support_session', resourceId: id,
      meta: { disposition: dto.disposition, manualWorkMinutes: dto.manualWorkMinutes ?? null, applied: r.applied },
    });
    return this.prisma.supportSession.findUnique({ where: { id } });
  }

  async cancel(actor: ActorContext, id: string) {
    const session = await this.loadForMutation(actor, id);
    if (TERMINAL.includes(session.status as SessionStatusValue)) {
      throw new ConflictException(`Session is already ${STATUS_LABEL[session.status as SessionStatusValue].toLowerCase()}`);
    }
    const r = await this.events.record(id, { type: 'technician_canceled', source: 'technician', receivedAt: new Date() }, {
      actorId: actor.userId, dedupeKey: 'technician:canceled', requireApplied: true,
    });
    if (!r.applied) throw new ConflictException('Session was closed by another request');
    await this.audit.log({
      tenantId: session.tenantId, customerId: session.customerId ?? undefined,
      actorId: actor.userId, actorIp: actor.ip,
      action: 'SESSION_CANCELED', resource: 'support_session', resourceId: id,
    });
    return this.prisma.supportSession.findUnique({ where: { id } });
  }

  /**
   * Events a signed-in technician may report from the browser.
   *
   * Only what a person can actually know: that they are connected (their
   * word, recorded as source "technician"), or that it failed. The old
   * `client_opened` / `client_closed` events are refused — a browser cannot
   * observe either, and `client_closed` used to complete a session with a
   * duration measured from the credential release.
   *
   * Authorization is the write check (`loadForMutation`), never the read
   * scope, and a report that does not apply to the session's current state
   * is a 409 that writes nothing (see 0.19.12).
   */
  async addEvent(actor: ActorContext, sessionId: string, dto: SessionEventDto) {
    if (typeof dto.event !== 'string' || !EVENT_NAME_RE.test(dto.event)) {
      throw new BadRequestException('event must be a lower-case identifier');
    }
    const map: Record<string, 'connection_confirmed' | 'technician_failed'> = {
      connected: 'connection_confirmed',
      failed: 'technician_failed',
    };
    const session = await this.loadForMutation(actor, sessionId);
    if (TERMINAL.includes(session.status as SessionStatusValue)) {
      throw new ConflictException(`Session is already ${STATUS_LABEL[session.status as SessionStatusValue].toLowerCase()}`);
    }
    const type = map[dto.event];
    if (!type) {
      throw new BadRequestException('Unsupported event. A technician can report "connected" or "failed".');
    }
    // 0.171 (§161): "It failed" may say why, from a closed list of what
    // RustDesk showed the technician (connect-timeline.ts). An unlisted reason
    // is a 400, never repaired; a reason on "connected" is refused too.
    const raw = (dto.metadata as { reason?: unknown } | undefined)?.reason;
    let reason: string | null = null;
    if (raw !== undefined && raw !== null) {
      reason = type === 'technician_failed' ? parseReason(TECHNICIAN_FAILURE_REASONS, raw) : null;
      if (!reason) throw new BadRequestException({ code: 'BAD_REASON', message: `reason must be one of: ${TECHNICIAN_FAILURE_REASONS.join(', ')} (and only with "failed")` });
    }
    const note = dto.metadata && (dto.metadata as { note?: unknown }).note !== undefined
      ? String((dto.metadata as { note?: unknown }).note ?? '').slice(0, 200) : '';
    const metadata = { ...(note ? { note } : {}), ...(reason ? { reason } : {}) };
    const r = await this.events.record(sessionId, { type, source: 'technician', receivedAt: new Date() }, {
      actorId: actor.userId, dedupeKey: `technician:${type}`, requireApplied: true,
      metadata: Object.keys(metadata).length ? metadata : undefined,
    });
    if (!r.applied) {
      throw new ConflictException(`"${dto.event}" does not apply to this session in its current state`);
    }
    return r;
  }

  async getStats(actor: ActorContext, days = 30, businessId?: string) {
    const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
    const scope = this.sessionScope(actor, businessId);

    const [total, completed, confirmedActive, seenNow, launchedUnconfirmed, canceled, unknown, failed, measured] = await Promise.all([
      this.prisma.supportSession.count({ where: { ...scope, createdAt: { gte: since } } }),
      this.prisma.supportSession.count({ where: { ...scope, status: SessionStatus.SESSION_COMPLETED, createdAt: { gte: since } } }),
      this.prisma.supportSession.count({ where: { ...scope, status: SessionStatus.SESSION_STARTED } }),
      // 0.171 (§161): "active" is what the web calls Session active — confirmed
      // by the device's agent, and seen by it within ACTIVE_WINDOW_MS. A
      // technician's "I'm connected", or a confirmation nothing has seen
      // since, is confirmed, never active.
      this.prisma.supportSession.count({
        where: { ...scope, status: SessionStatus.SESSION_STARTED, statusSource: 'endpoint_agent', lastSignalAt: { gte: new Date(Date.now() - ACTIVE_WINDOW_MS) } },
      }),
      this.prisma.supportSession.count({
        where: { ...scope, status: { in: [SessionStatus.LAUNCH_REQUESTED, SessionStatus.LAUNCHER_ACKNOWLEDGED, SessionStatus.CLIENT_OPENED] } },
      }),
      this.prisma.supportSession.count({ where: { ...scope, status: SessionStatus.CANCELED, createdAt: { gte: since } } }),
      this.prisma.supportSession.count({ where: { ...scope, status: SessionStatus.STATUS_UNKNOWN, createdAt: { gte: since } } }),
      this.prisma.supportSession.count({ where: { ...scope, status: SessionStatus.FAILED, createdAt: { gte: since } } }),
      // Only MEASURED rows: confirmed start and observed end, both from the
      // endpoint. Legacy, reported and inferred timings never enter an average.
      this.prisma.supportSession.aggregate({
        where: { ...scope, timingQuality: 'MEASURED', duration: { not: null }, createdAt: { gte: since } },
        _avg: { duration: true },
        _count: { duration: true },
      }),
    ]);

    return {
      total,
      completed,
      // "active" used to be every row not completed/failed/canceled, which
      // counted every unconfirmed launch as a live session. Until 0.171 it
      // was every confirmed row, including a technician's own say-so and
      // confirmations nothing had seen for hours.
      active: seenNow,
      confirmedActive,
      launchedUnconfirmed,
      canceled,
      unknown,
      failed,
      avgDurationSeconds: measured._count.duration > 0 ? Math.round(measured._avg?.duration ?? 0) : null,
      measuredSessions: measured._count.duration,
      periodDays: days,
    };
  }

  /**
   * Close out launches that never produced a confirming or failing signal.
   *
   * This used to mark them FAILED. That was a guess dressed as a verdict: a
   * launch from a technician whose computer simply does not report back (an
   * older Connect script, a launcher that only acknowledges) may well have
   * connected. They are STATUS_UNKNOWN now, flagged as an inferred closure,
   * with no end time and no duration.
   *
   *   launched / acknowledged, nothing for 30 minutes   → unknown
   *   client opened, never confirmed, for 12 hours      → unknown
   */
  async expireStaleSessions(thresholdMinutes = 30) {
    const now = Date.now();
    const early = await this.prisma.supportSession.findMany({
      where: {
        isAdHoc: false,
        status: { in: [SessionStatus.PENDING, SessionStatus.LAUNCH_REQUESTED, SessionStatus.LAUNCHER_ACKNOWLEDGED] },
        createdAt: { lt: new Date(now - thresholdMinutes * 60_000) },
      },
      select: { id: true },
      take: 500,
    });
    const opened = await this.prisma.supportSession.findMany({
      where: {
        status: SessionStatus.CLIENT_OPENED,
        createdAt: { lt: new Date(now - 12 * 3600_000) },
      },
      select: { id: true },
      take: 500,
    });
    let n = 0;
    for (const s of [...early, ...opened]) {
      const r = await this.events.record(s.id, { type: 'timeout_unknown', source: 'timeout', receivedAt: new Date() }, { dedupeKey: 'timeout:unknown' });
      if (r.applied) n++;
    }
    return n;
  }

  /**
   * Close confirmed sessions nothing has reported on for a long time.
   *
   * A session confirmed by the endpoint agent is re-confirmed on every
   * heartbeat while it lasts, so one silent for an hour has an endpoint that
   * stopped reporting; one confirmed by the technician has no such signal and
   * gets 12 hours. Either way the end is INFERRED: endedAt is the last time
   * anything reported it alive, and no duration is recorded.
   */
  async closeAbandonedSessions(thresholdHours = 12) {
    const now = Date.now();
    const rows = await this.prisma.supportSession.findMany({
      where: {
        status: SessionStatus.SESSION_STARTED,
        OR: [
          { statusSource: 'endpoint_agent', lastSignalAt: { lt: new Date(now - 60 * 60_000) } },
          { NOT: { statusSource: 'endpoint_agent' }, lastSignalAt: { lt: new Date(now - thresholdHours * 3600_000) } },
          { lastSignalAt: null, connectionConfirmedAt: { lt: new Date(now - thresholdHours * 3600_000) } },
        ],
      },
      select: { id: true },
      take: 500,
    });
    let n = 0;
    for (const s of rows) {
      const r = await this.events.record(s.id, { type: 'timeout_ended', source: 'timeout', receivedAt: new Date() }, { dedupeKey: 'timeout:ended' });
      if (r.applied) n++;
    }
    return n;
  }
}
