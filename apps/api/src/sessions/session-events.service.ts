import { Injectable, Logger } from '@nestjs/common';
import { createHash, randomBytes } from 'crypto';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import {
  applySessionEvent, OPEN_STATUSES, type SessionEventInput, type SessionSnapshot,
  type SessionStatusValue, type TransitionResult,
} from './session-state';
import { LAUNCH_FAILURE_REASONS, LAUNCHER_CONFIG_STATES, TRANSPORT_REASONS, parseReason } from './connect-timeline';

class StaleSnapshot extends Error {}

/**
 * Persists session state transitions decided by session-state.ts.
 *
 * Safety properties, each enforced here rather than hoped for:
 *   duplicate     the event row carries a dedupeKey under a unique index;
 *                 a second delivery fails the insert and changes nothing
 *   concurrent    the session update is conditional on the status and
 *                 statusChangedAt that were read; a lost race re-reads and
 *                 re-decides (bounded retries)
 *   out of order  decided by the state machine (rank + terminal lock); a
 *                 late event is still stored, with applied=false, so the
 *                 timeline shows it arrived
 *   cross-session the caller resolves the session from an authenticated
 *                 credential bound to it (telemetry token, launcher token,
 *                 launcher report credential, device secret + endpoint) —
 *                 never from a request body id
 */
@Injectable()
export class SessionEventsService {
  private readonly logger = new Logger(SessionEventsService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  async record(
    sessionId: string,
    input: SessionEventInput,
    opts: {
      dedupeKey?: string; metadata?: Record<string, unknown>; actorId?: string;
      /**
       * For requests a person makes (complete, cancel, report): a refused
       * transition writes NOTHING — no timeline row either — and the caller
       * answers 409. Machine signals leave this off on purpose, so a late or
       * out-of-order heartbeat is still visible on the timeline as not applied.
       */
      requireApplied?: boolean;
    } = {},
  ): Promise<TransitionResult & { duplicate?: boolean; status?: SessionStatusValue }> {
    for (let attempt = 0; attempt < 3; attempt++) {
      const s = await this.prisma.supportSession.findUnique({
        where: { id: sessionId },
        select: {
          id: true, tenantId: true, customerId: true, status: true, createdAt: true, statusChangedAt: true,
          launchRequestedAt: true, launcherAckAt: true, clientOpenedAt: true, connectionConfirmedAt: true,
          endedAt: true, statusSource: true, lastSignalAt: true, timingQuality: true,
        },
      });
      if (!s) return { applied: false, reason: 'session_closed', patch: {} };

      const snapshot: SessionSnapshot = { ...s, status: s.status as SessionStatusValue };
      const result = applySessionEvent(snapshot, input);
      if (opts.requireApplied && !result.applied) {
        return { ...result, status: snapshot.status };
      }

      try {
        await this.prisma.$transaction(async (tx) => {
          await tx.supportSessionEvent.create({
            data: {
              supportSessionId: s.id,
              event: input.type,
              source: input.source,
              occurredAt: input.occurredAt ?? input.receivedAt,
              dedupeKey: opts.dedupeKey ?? null,
              applied: result.applied,
              metadata: {
                ...(opts.metadata ?? {}),
                ...(result.applied ? {} : { notAppliedReason: result.reason }),
              } as Prisma.InputJsonValue,
            },
          });
          if (Object.keys(result.patch).length > 0) {
            const u = await tx.supportSession.updateMany({
              where: { id: s.id, status: s.status, statusChangedAt: s.statusChangedAt },
              data: result.patch as Prisma.SupportSessionUpdateManyMutationInput,
            });
            if (u.count === 0) throw new StaleSnapshot();
          }
        });
      } catch (e) {
        if (e instanceof StaleSnapshot) continue;
        // A conditional update that lost the race rolled the event row back
        // with it; re-read and re-decide (a terminal winner refuses this one).
        if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
          return { applied: false, reason: 'not_a_forward_step', patch: {}, duplicate: true, status: snapshot.status };
        }
        throw e;
      }

      if (result.applied) {
        await this.audit.log({
          tenantId: s.tenantId, customerId: s.customerId ?? undefined, actorId: opts.actorId,
          action: 'SESSION_STATE_CHANGED', resource: 'support_session', resourceId: s.id,
          meta: { from: s.status, to: result.patch.status, event: input.type, source: input.source },
        });
      }
      return { ...result, status: (result.patch.status as SessionStatusValue | undefined) ?? snapshot.status };
    }
    this.logger.warn(`Session ${sessionId}: gave up after concurrent updates for ${input.type}`);
    return { applied: false, reason: 'not_a_forward_step', patch: {} };
  }

  /** A fresh telemetry token for a session; only its hash is stored. */
  async issueTelemetryToken(sessionId: string): Promise<string> {
    const token = randomBytes(24).toString('hex');
    await this.prisma.supportSession.update({
      where: { id: sessionId },
      data: { telemetryTokenHash: createHash('sha256').update(token).digest('hex') },
    });
    return token;
  }

  /**
   * Telemetry from a Connect script, authenticated by the token embedded in
   * that script. The token names exactly one session; nothing in the body can
   * point it at another. Accepted for 12 hours after the session was created.
   */
  async recordScriptTelemetry(
    token: string,
    type: 'launcher_acknowledged' | 'client_opened' | 'client_launch_failed' | 'transport_reported',
    detail?: string,
    reason?: string,
  ) {
    if (!/^[0-9a-f]{48}$/.test(token)) return { accepted: false };
    const s = await this.prisma.supportSession.findUnique({
      where: { telemetryTokenHash: createHash('sha256').update(token).digest('hex') },
      select: { id: true, createdAt: true },
    });
    if (!s || Date.now() - s.createdAt.getTime() > 12 * 3600_000) return { accepted: false };

    // 0.171 (§161): the technician's computer could not reach this server's
    // hbbs or hbbr. A fact about the path, not a state: recorded on the
    // timeline (applied=false), once per reason, and it moves nothing.
    if (type === 'transport_reported') {
      const t = parseReason(TRANSPORT_REASONS, reason);
      if (!t) return { accepted: false };
      await this.prisma.supportSessionEvent.create({
        data: {
          supportSessionId: s.id, event: 'transport_reported', source: 'connect_script', occurredAt: new Date(),
          applied: false, dedupeKey: `script:transport:${t}`, metadata: { reason: t } as Prisma.InputJsonValue,
        },
      }).catch((e) => { if (!(e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002')) throw e; });
      return { accepted: true, applied: false };
    }

    // A failure's reason is a closed list. A reason on any other event, or one
    // not listed, is not recorded (the DTO has already refused unlisted ones).
    const failReason = type === 'client_launch_failed' ? parseReason(LAUNCH_FAILURE_REASONS, reason) : null;
    const clean = detail ? String(detail).replace(/[^\x20-\x7e]/g, '').slice(0, 200) : '';
    const metadata: Record<string, unknown> = { ...(clean ? { detail: clean } : {}), ...(failReason ? { reason: failReason } : {}) };
    const r = await this.record(s.id, { type, source: 'connect_script', receivedAt: new Date() }, {
      // One of each per session: a re-run of the same script is a duplicate.
      dedupeKey: `script:${type}`,
      metadata: Object.keys(metadata).length ? metadata : undefined,
    });
    return { accepted: true, applied: r.applied, status: r.status };
  }

  /**
   * 0.200.0 (§195): a report from the desktop launcher, for the one session its
   * report credential names (LauncherService.recordReport resolves it; nothing
   * in the body can name another). The same closed reason lists as the
   * Connect script, parsed exactly; a reason on an event that takes none, or
   * a field that does not belong to the event, is refused, never dropped.
   *
   *   client_opened            RustDesk's process started (state: Client opened)
   *   client_launch_failed     it could not be started (state: Failed), reason
   *                            client_start_failed or client_download_failed
   *   transport_reported       hbbs or hbbr did not answer a TCP connect from
   *                            the technician's computer: a fact, no state
   *   client_process_observed  the process was still running, or had exited
   *                            (with its code), when the launcher stopped
   *                            watching: a fact, no state
   *
   * None of these is a connection, consent or an end, and none can make one.
   * Each is kept once per session (dedupeKey).
   */
  async recordLauncherReport(
    sessionId: string,
    r: { event: string; reason?: string; detail?: string; config?: string; process?: string; exitCode?: number; observedMs?: number },
  ): Promise<{ ok: true; applied: boolean; status?: SessionStatusValue } | { ok: false; code: 'BAD_REASON' | 'BAD_REPORT' }> {
    const has = (k: 'reason' | 'detail' | 'config' | 'process' | 'exitCode' | 'observedMs') => r[k] !== undefined && r[k] !== null;
    const only = (...allowed: string[]) => (['reason', 'detail', 'config', 'process', 'exitCode', 'observedMs'] as const)
      .every((k) => allowed.includes(k) || !has(k));
    const fact = async (event: string, dedupeKey: string, metadata: Record<string, unknown>) => {
      await this.prisma.supportSessionEvent.create({
        data: {
          supportSessionId: sessionId, event, source: 'launcher', occurredAt: new Date(),
          applied: false, dedupeKey, metadata: metadata as Prisma.InputJsonValue,
        },
      }).catch((e) => { if (!(e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002')) throw e; });
      return { ok: true as const, applied: false };
    };

    switch (r.event) {
      case 'transport_reported': {
        if (!only('reason')) return { ok: false, code: 'BAD_REPORT' };
        const t = parseReason(TRANSPORT_REASONS, r.reason);
        if (!t) return { ok: false, code: 'BAD_REASON' };
        return fact('transport_reported', `launcher:transport:${t}`, { reason: t });
      }
      case 'client_process_observed': {
        if (!only('process', 'exitCode', 'observedMs')) return { ok: false, code: 'BAD_REPORT' };
        if (r.process !== 'running' && r.process !== 'exited') return { ok: false, code: 'BAD_REPORT' };
        if (r.process === 'running' && has('exitCode')) return { ok: false, code: 'BAD_REPORT' };
        if (!Number.isInteger(r.observedMs)) return { ok: false, code: 'BAD_REPORT' };
        return fact('client_process_observed', 'launcher:client_process', {
          process: r.process, observedMs: r.observedMs, ...(r.process === 'exited' ? { exitCode: has('exitCode') ? r.exitCode : null } : {}),
        });
      }
      case 'client_opened': {
        if (has('reason')) return { ok: false, code: 'BAD_REASON' };
        if (!only('config')) return { ok: false, code: 'BAD_REPORT' };
        if (has('config') && !(LAUNCHER_CONFIG_STATES as readonly unknown[]).includes(r.config)) return { ok: false, code: 'BAD_REPORT' };
        const x = await this.record(sessionId, { type: 'client_opened', source: 'launcher', receivedAt: new Date() }, {
          dedupeKey: 'launcher:client_opened', metadata: { ...(r.config ? { config: r.config } : {}) },
        });
        return { ok: true, applied: x.applied, status: x.status };
      }
      case 'client_launch_failed': {
        if (!only('reason', 'detail')) return { ok: false, code: 'BAD_REPORT' };
        const reason = parseReason(LAUNCH_FAILURE_REASONS, r.reason);
        if (!reason) return { ok: false, code: 'BAD_REASON' };
        const clean = r.detail ? String(r.detail).replace(/[^\x20-\x7e]/g, '').slice(0, 200) : '';
        const x = await this.record(sessionId, { type: 'client_launch_failed', source: 'launcher', receivedAt: new Date() }, {
          dedupeKey: 'launcher:client_launch_failed', metadata: { reason, ...(clean ? { detail: clean } : {}) },
        });
        return { ok: true, applied: x.applied, status: x.status };
      }
      default:
        return { ok: false, code: 'BAD_REPORT' };
    }
  }

  /**
   * 0.171 (§161): what hbbs said about the computer when this Connect was
   * made (remote-health/facts.ts transportFact). A fact for the timeline,
   * never a state; once per session.
   */
  async noteTransportAtLaunch(sessionId: string, state: 'registered' | 'not_registered' | 'unknown', checkedAt: string | null) {
    await this.prisma.supportSessionEvent.create({
      data: {
        supportSessionId: sessionId, event: 'transport_at_launch', source: 'server', occurredAt: new Date(),
        applied: false, dedupeKey: 'server:transport_at_launch', metadata: { state, checkedAt } as Prisma.InputJsonValue,
      },
    }).catch(() => { /* a repeat for the same session, or a bookkeeping failure: never stops a Connect */ });
  }

  /**
   * Reconcile the endpoint agent's report of incoming RustDesk sessions with
   * the open launches against that computer. Called only for a heartbeat that
   * authenticated with the device secret, so only the computer itself can
   * move its own sessions.
   *
   * The signal says that SOMEONE is connected, never who. Attribution is
   * therefore conservative: a connection is confirmed against a launch only
   * when exactly one recent unconfirmed launch exists for this computer.
   * Two candidates and it is recorded as observed but ambiguous on each, and
   * neither is confirmed.
   */
  async reconcileEndpointSignal(endpointId: string, activeCount: number, observedAt: Date) {
    const bucket = Math.floor(observedAt.getTime() / 60_000);
    const open = await this.prisma.supportSession.findMany({
      where: { endpointId, isAdHoc: false, status: { in: OPEN_STATUSES } },
      select: { id: true, status: true, launchRequestedAt: true, createdAt: true },
      orderBy: { createdAt: 'desc' },
      take: 20,
    });
    const confirmed = open.filter((s) => s.status === 'SESSION_STARTED');

    if (activeCount > 0) {
      for (const s of confirmed) {
        await this.prisma.supportSession.updateMany({
          where: { id: s.id, status: 'SESSION_STARTED' }, data: { lastSignalAt: observedAt },
        });
      }
      // Each running connection-manager process beyond those already
      // attributed is one unexplained connection.
      const unexplained = activeCount - confirmed.length;
      if (unexplained <= 0) return;
      const recentCutoff = observedAt.getTime() - 30 * 60_000;
      const candidates = open.filter((s) => s.status !== 'SESSION_STARTED' &&
        (s.launchRequestedAt ?? s.createdAt).getTime() >= recentCutoff);
      if (candidates.length === 1) {
        await this.record(candidates[0].id, { type: 'connection_confirmed', source: 'endpoint_agent', occurredAt: observedAt, receivedAt: new Date() }, {
          dedupeKey: `agent:confirm`,
          metadata: { attribution: 'only_recent_launch_for_this_computer', activeCount, precision: 'heartbeat interval (about 3 minutes)' },
        });
      } else if (candidates.length > 1) {
        for (const c of candidates) {
          await this.prisma.supportSessionEvent.create({
            data: {
              supportSessionId: c.id, event: 'connection_observed_ambiguous', source: 'endpoint_agent',
              occurredAt: observedAt, applied: false, dedupeKey: `agent:ambiguous:${bucket}`,
              metadata: { activeCount, candidates: candidates.length },
            },
          }).catch(() => { /* duplicate in this minute */ });
        }
      }
      return;
    }

    // Nothing connected now: every confirmed session on this computer ended
    // at or before this observation.
    for (const s of confirmed) {
      await this.record(s.id, { type: 'disconnected', source: 'endpoint_agent', occurredAt: observedAt, receivedAt: new Date() }, {
        dedupeKey: 'agent:disconnect',
        metadata: { precision: 'heartbeat interval (about 3 minutes)' },
      });
    }
  }
}
