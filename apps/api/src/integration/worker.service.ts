/**
 * The analysis worker. Durable: all state is in Postgres, work is claimed
 * with a lease (FOR UPDATE SKIP LOCKED), a worker that dies mid-job loses its
 * lease and the job is picked up again, and per-profile results already
 * bought are not bought twice.
 *
 * What this file may touch is pinned by scripts/check-security-invariants.mjs:
 * no process spawning, no sessions/launcher/connection grants, no endpoint
 * command queue, no fetch other than signer.signedPost to a peer-file URL.
 * It reads tickets and a bounded endpoint snapshot; it writes jobs, runs and
 * events. It cannot run a shell, fetch an arbitrary URL, open a session or
 * approve anything, because none of those is reachable from here.
 */
import { activePause } from '../containment/pause';
import { Injectable, Logger, OnModuleDestroy } from '@nestjs/common';
import { IntegrationJobStatus, Prisma } from '@prisma/client';
import { hostname } from 'os';
import { randomBytes } from 'crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { DelegationService } from './delegation.service';
import { customerAiPolicy } from '../ai/customer-policy';
import { loadTrust, type Peer } from './peers';
import { aggregate, endpointEvidence, injectionFlags, ticketSegments, type EvidenceItem, type ParsedRun, type Segment } from './analysis';
import { infer, GatewayError } from './gateway.client';
import { appendEvent, EVENT_FOR_STATUS } from './job-view';
import { signedPost } from './signer';
import type { JobRequest } from './contract';
import { transientRetry, transientWindowMs } from './transient-retry';
import { isPermanentRefusal, outboundDecision, type OutboundDecision } from './outbound-guard';
import { inventoryFeatureActive } from './inventory-peer-gate';

const LEASE_MS = Number(process.env.INTEGRATION_LEASE_MS ?? 3 * 60_000);
/** 0.154 (R11): a transient gateway failure is retried until the job expires or the window ends (transient-retry.ts). */
const TRANSIENT_WINDOW_MS = transientWindowMs(process.env);
const EVENT_GIVE_UP_MS = 7 * 24 * 3600_000;
/**
 * Never: the sentinel a withheld or given-up event is parked at. A
 * representable date: JavaScript's largest (year +275760) cannot be sent
 * through Prisma, so before 0.186 the 7-day give-up write threw and failed
 * the whole delivery tick.
 */
const NEVER = new Date('9999-12-31T00:00:00.000Z');
/** 0.186 (§176, R07): job events that carry an analysis result (and so the device's evidence). */
const RESULT_EVENTS = new Set(['job.succeeded', 'job.partial']);

@Injectable()
export class IntegrationWorkerService implements OnModuleDestroy {
  private readonly logger = new Logger('IntegrationWorker');
  readonly id = `${hostname()}:${process.pid}:${randomBytes(3).toString('hex')}`;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private stopping = false;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly delegation: DelegationService,
  ) {}

  start(intervalMs = 1000) {
    if (!loadTrust()) { this.logger.warn('INTEGRATION_PEERS_FILE not set — worker idle'); return; }
    this.logger.log(`worker ${this.id} started`);
    const loop = async () => {
      if (this.stopping) return;
      if (!this.busy) {
        this.busy = true;
        try { await this.tick(); } catch (e) { this.logger.error(`tick failed: ${(e as Error).message}`); }
        this.busy = false;
      }
      this.timer = setTimeout(loop, intervalMs);
    };
    this.timer = setTimeout(loop, 10);
  }

  onModuleDestroy() { this.stopping = true; if (this.timer) clearTimeout(this.timer); }

  async tick() {
    for (let i = 0; i < 5; i++) { const id = await this.claim(); if (!id) break; await this.process(id); }
    await this.deliverEvents();
  }

  /** Claim one due job, or one whose lease lapsed. */
  async claim(): Promise<string | null> {
    const rows = await this.prisma.$queryRaw<{ id: string }[]>`
      UPDATE "IntegrationJob" SET "status" = 'RUNNING', "leaseOwner" = ${this.id},
             "leaseExpiresAt" = now() + (${LEASE_MS} * interval '1 millisecond'),
             "attempts" = "attempts" + 1, "updatedAt" = now()
       WHERE "id" = (
         SELECT "id" FROM "IntegrationJob"
          WHERE ("status" = 'QUEUED' AND "nextAttemptAt" <= now())
             OR ("status" = 'RUNNING' AND "leaseExpiresAt" < now())
          ORDER BY "createdAt" LIMIT 1 FOR UPDATE SKIP LOCKED)
      RETURNING "id"`;
    return rows[0]?.id ?? null;
  }

  private async renewLease(jobId: string): Promise<boolean> {
    const r = await this.prisma.integrationJob.updateMany({
      where: { id: jobId, leaseOwner: this.id, status: 'RUNNING' },
      data: { leaseExpiresAt: new Date(Date.now() + LEASE_MS) },
    });
    return r.count === 1;
  }

  async process(jobId: string) {
    const job = await this.prisma.integrationJob.findUnique({ where: { id: jobId }, include: { runs: true } });
    if (!job || job.leaseOwner !== this.id) return;
    const peer = loadTrust()?.peers.get(job.peerId);
    if (!peer) return this.finish(jobId, 'FAILED', null, 'PEER_REMOVED', 'Peer is no longer configured');
    if (job.expiresAt < new Date()) return this.finish(jobId, 'EXPIRED', null, 'EXPIRED', 'Job expired before it completed');

    const access = await this.delegation.checkActor(job.peerId, job.externalOrgId, job.externalTechnicianId);
    if (!access.ok || access.customerId !== job.customerId) {
      return this.finish(jobId, 'FAILED', null, 'ACTOR_REVOKED', access.ok ? 'Mapping now points at a different business' : access.message);
    }
    // v0.28: a job queued before a pause does not run under one.
    if (await activePause(this.prisma, 'integration', job.customerId)) {
      return this.finish(jobId, 'FAILED', null, 'CONTAINED', 'Integration jobs are paused for this business; submit again once the pause is lifted.');
    }
    if (job.attempts === 1) await this.prisma.$transaction((tx) => appendEvent(tx, jobId, 'job.running'));

    const input = job.input as unknown as { ticket: JobRequest['ticket']; evidence: JobRequest['evidence'] };
    const segments: Segment[] = ticketSegments(input.ticket);
    const evidence: EvidenceItem[] = segments.map((s) => ({ ref: s.ref, kind: s.kind, summary: `${s.kind}${s.author_role ? ` (${s.author_role})` : ''}, ${s.text.length} chars`, observed_at: null }));
    const observedFacts: { statement: string; evidence_refs: string[] }[] = [];
    if (job.endpointId) {
      try {
        await this.delegation.assertEndpoint(access.actor, job.endpointId);
      } catch {
        return this.finish(jobId, 'FAILED', null, 'ENDPOINT_NOT_AVAILABLE', 'Endpoint is no longer in scope for this technician');
      }
      if (input.evidence?.include_endpoint_inventory) {
        const ep = await this.prisma.endpoint.findUnique({
          where: { id: job.endpointId },
          select: {
            id: true, name: true, platform: true, agentVersion: true, isOnline: true, lastSeenAt: true,
            inventory: { select: {
              collectedAt: true, osCaption: true, osBuild: true, lastBootAt: true, uptimeSeconds: true,
              memoryTotalMb: true, memoryFreeMb: true, systemDiskTotalMb: true, systemDiskFreeMb: true, liveSampledAt: true,
              pendingUpdateCount: true, rebootRequired: true, updatesCheckedAt: true,
            } },
          },
        });
        if (ep) {
          const ev = endpointEvidence(ep, new Date());
          segments.push(...ev.segments);
          evidence.push(...ev.evidence);
          for (const e of ev.evidence) observedFacts.push({ statement: e.summary, evidence_refs: [e.ref] });
        }
      }
    }
    const refs = segments.map((s) => s.ref);
    const flags = injectionFlags(segments.filter((s) => s.author_role !== 'rem0te'));

    // 0.154 (R11): one decision for this claim, shared by every run that fails transiently in it.
    const again = transientRetry({ attempts: job.attempts, createdAt: job.createdAt.getTime(), expiresAt: job.expiresAt.getTime(), now: Date.now(), windowMs: TRANSIENT_WINDOW_MS });
    let transientPending = false;
    for (const profile of job.modelProfiles) {
      const run = job.runs.find((r) => r.modelProfile === profile);
      if (!run || run.status !== 'PENDING') continue;
      // Re-check before every paid call: a role revoked mid-job stops the job here.
      // 0.186 (§176, R07): and everything else the job was authorized on —
      // the peer, the mapping's business, the pause and the device — so a
      // retry minutes later is decided on today's facts, not the claim's.
      const still = await this.revalidate(job);
      if (!still.ok) return this.finish(jobId, 'FAILED', null, still.code, still.message);
      if (!(await this.renewLease(jobId))) return; // someone else owns it now
      try {
        const r = await infer(still.peer, job, profile, segments, refs);
        await this.prisma.integrationJobRun.update({
          where: { id: run.id },
          data: {
            status: r.ok ? 'SUCCEEDED' : 'FAILED', attempts: { increment: 1 }, requestId: r.requestId,
            resolvedModel: r.resolved_model, latencyMs: r.latencyMs,
            output: r.output ? (r.output as unknown as Prisma.InputJsonValue) : Prisma.DbNull,
            // The dropped-field count rides with usage so the aggregate step can report it.
            usage: (r.usage || r.dropped_unknown_fields)
              ? ({ ...(r.usage ?? {}), dropped_unknown_fields: r.dropped_unknown_fields } as Prisma.InputJsonValue)
              : Prisma.DbNull,
            errorCode: r.error?.code ?? null, errorMessage: r.error?.message ?? null,
          },
        });
      } catch (e) {
        const ge = e instanceof GatewayError ? e : new GatewayError('INTERNAL', 'unexpected error', true);
        const attempts = run.attempts + 1;
        const giveUp = !ge.transient || !again.retry;
        await this.prisma.integrationJobRun.update({
          where: { id: run.id },
          data: { attempts, status: giveUp ? 'FAILED' : 'PENDING', errorCode: ge.code, errorMessage: ge.message.slice(0, 300) },
        });
        if (!giveUp) transientPending = true;
        this.logger.warn(`job ${jobId} profile ${profile}: ${ge.code}${giveUp ? '' : ' (will retry)'}`);
      }
    }

    if (transientPending && again.retry) {
      await this.prisma.integrationJob.updateMany({
        where: { id: jobId, leaseOwner: this.id },
        data: { status: 'QUEUED', leaseOwner: null, leaseExpiresAt: null, nextAttemptAt: new Date(again.at) },
      });
      return;
    }
    if (transientPending) {
      await this.prisma.integrationJobRun.updateMany({ where: { jobId, status: 'PENDING' }, data: { status: 'FAILED' } });
    }

    const runs = await this.prisma.integrationJobRun.findMany({ where: { jobId } });
    const parsed: ParsedRun[] = job.modelProfiles.map((p) => {
      const r = runs.find((x) => x.modelProfile === p)!;
      const usage = r.usage as { input_tokens?: number; output_tokens?: number; dropped_unknown_fields?: number } | null;
      return {
        model_profile: p, resolved_model: r.resolvedModel, ok: r.status === 'SUCCEEDED',
        output: r.status === 'SUCCEEDED' ? (r.output as never) : null,
        dropped_unknown_fields: usage?.dropped_unknown_fields ?? 0,
        usage: usage && typeof usage.input_tokens === 'number' ? { input_tokens: usage.input_tokens, output_tokens: usage.output_tokens ?? 0 } : null,
        error: r.status === 'SUCCEEDED' ? undefined : { code: r.errorCode ?? 'FAILED', message: r.errorMessage ?? 'failed' },
      };
    });
    const succeeded = parsed.filter((r) => r.ok).length;
    const result = aggregate({ runs: parsed, knownRefs: new Set(refs), evidence, flags, observedFacts });
    const status: IntegrationJobStatus = succeeded === parsed.length ? 'SUCCEEDED' : succeeded > 0 ? 'PARTIAL' : 'FAILED';
    return this.finish(jobId, status, result, status === 'FAILED' ? 'ALL_PROFILES_FAILED' : null, status === 'FAILED' ? 'Every model profile failed' : null);
  }

  /**
   * 0.186 (§176, R07): every fact a job was authorized on, read again
   * immediately before each outbound inference call (each first try and
   * every retry). A failure here is permanent for the job: it is finished
   * FAILED with its code and never requeued as transient.
   */
  private async revalidate(job: { peerId: string; externalOrgId: string; externalTechnicianId: string; customerId: string; endpointId: string | null }): Promise<{ ok: true; peer: Peer } | { ok: false; code: string; message: string }> {
    const peer = loadTrust()?.peers.get(job.peerId);
    if (!peer) return { ok: false, code: 'PEER_REMOVED', message: 'Peer is no longer configured' };
    const access = await this.delegation.checkActor(job.peerId, job.externalOrgId, job.externalTechnicianId);
    if (!access.ok) return { ok: false, code: 'ACTOR_REVOKED', message: access.message };
    if (access.customerId !== job.customerId) return { ok: false, code: 'ACTOR_REVOKED', message: 'Mapping now points at a different business' };
    if (await activePause(this.prisma, 'integration', job.customerId)) {
      return { ok: false, code: 'CONTAINED', message: 'Integration jobs are paused for this business; submit again once the pause is lifted.' };
    }
    // 0.263 (§266): AI off for this business sends nothing to any model, ClientSt0r's included.
    if (!(await customerAiPolicy(this.prisma, job.customerId)).allowed) {
      return { ok: false, code: 'AI_OFF_FOR_CUSTOMER', message: 'AI is switched off for this business in Rem0te; nothing was sent for analysis.' };
    }
    if (job.endpointId) {
      try { await this.delegation.assertEndpoint(access.actor, job.endpointId); } catch {
        return { ok: false, code: 'ENDPOINT_NOT_AVAILABLE', message: 'Endpoint is no longer in scope for this technician' };
      }
    }
    return { ok: true, peer };
  }

  /**
   * 0.186 (§176, R07): park an event that must not be sent, for good, and
   * record why (ids and a closed reason only).
   */
  private async withhold(table: 'integrationEvent' | 'integrationAlertEvent' | 'integrationRequestEvent' | 'integrationInventoryEvent' | 'integrationProposalEvent', ev: { id: string; peerId: string }, reason: string, where: { tenantId?: string | null; customerId?: string | null }) {
    const data = { nextDeliveryAt: NEVER, lastDeliveryError: `withheld: ${reason}` };
    if (table === 'integrationEvent') await this.prisma.integrationEvent.update({ where: { id: ev.id }, data });
    else if (table === 'integrationAlertEvent') await this.prisma.integrationAlertEvent.update({ where: { id: ev.id }, data });
    else if (table === 'integrationInventoryEvent') await this.prisma.integrationInventoryEvent.update({ where: { id: ev.id }, data });
    else if (table === 'integrationProposalEvent') await this.prisma.integrationProposalEvent.update({ where: { id: ev.id }, data });
    else await this.prisma.integrationRequestEvent.update({ where: { id: ev.id }, data });
    await this.audit.log({
      action: 'INTEGRATION_EVENT_WITHHELD', tenantId: where.tenantId ?? undefined, customerId: where.customerId ?? undefined,
      resource: 'integration_event', resourceId: ev.id, meta: { kind: table, peerId: ev.peerId, reason },
    });
  }

  /** The mapping's business now, or null when revoked or absent. */
  private async mappedCustomer(peerId: string, externalOrgId: string): Promise<string | null> {
    const m = await this.prisma.integrationOrgMapping.findUnique({ where: { peerId_externalOrgId: { peerId, externalOrgId } }, select: { customerId: true, revokedAt: true } });
    return m && !m.revokedAt ? m.customerId : null;
  }

  private async deviceCustomer(endpointId: string | null): Promise<string | null | undefined> {
    if (!endpointId) return undefined;
    const e = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { customerId: true } });
    return e?.customerId ?? null;
  }

  /** Terminal write + event, only while we still hold the lease. */
  private async finish(jobId: string, status: IntegrationJobStatus, result: unknown, code: string | null, message: string | null) {
    const done = await this.prisma.$transaction(async (tx) => {
      const r = await tx.integrationJob.updateMany({
        where: { id: jobId, leaseOwner: this.id, status: 'RUNNING' },
        data: {
          status, result: result ? (result as Prisma.InputJsonValue) : Prisma.DbNull,
          errorCode: code, errorMessage: message, completedAt: new Date(), leaseOwner: null, leaseExpiresAt: null,
        },
      });
      if (r.count !== 1) return null;
      await appendEvent(tx, jobId, EVENT_FOR_STATUS[status] as never);
      return tx.integrationJob.findUnique({ where: { id: jobId } });
    });
    if (done) {
      await this.audit.log({
        action: 'INTEGRATION_JOB_FINISHED', tenantId: done.tenantId, customerId: done.customerId, actorId: done.actorUserId,
        resource: 'integration_job', resourceId: jobId, meta: { status, code },
      });
    }
  }

  /**
   * Push undelivered events. A 2xx is the acknowledgement; anything else is
   * retried with backoff. The peer de-duplicates by event_id and orders by
   * sequence, and can always recover by polling — so a lost ack costs a
   * duplicate delivery, never a lost result.
   */
  async deliverEvents() {
    const trust = loadTrust();
    if (!trust) return;
    const due = await this.prisma.integrationEvent.findMany({
      where: { ackedAt: null, nextDeliveryAt: { lte: new Date() } }, orderBy: [{ createdAt: 'asc' }, { sequence: 'asc' }], take: 20,
      include: { job: { select: { tenantId: true, customerId: true, peerId: true, externalOrgId: true, externalTechnicianId: true, endpointId: true } } },
    });
    for (const ev of due) {
      const peer: Peer | undefined = trust.peers.get(ev.peerId);
      if (!peer) continue;
      if (Date.now() - ev.createdAt.getTime() > EVENT_GIVE_UP_MS) {
        await this.prisma.integrationEvent.update({ where: { id: ev.id }, data: { nextDeliveryAt: NEVER, lastDeliveryError: 'gave up; recover by polling' } });
        continue;
      }
      // 0.186 (§176, R07): revalidated before every push and every retry.
      const j = ev.job;
      let requesterAllowed: boolean | undefined;
      if (RESULT_EVENTS.has(ev.type)) {
        const a = await this.delegation.checkActor(j.peerId, j.externalOrgId, j.externalTechnicianId);
        requesterAllowed = a.ok && a.customerId === j.customerId;
        if (requesterAllowed && a.ok && j.endpointId) requesterAllowed = await this.delegation.assertEndpoint(a.actor, j.endpointId).then(() => true, () => false);
      }
      const d: OutboundDecision = outboundDecision({
        peerConfigured: true,
        mappingCustomerId: await this.mappedCustomer(j.peerId, j.externalOrgId),
        expectedCustomerId: j.customerId,
        deviceCustomerId: await this.deviceCustomer(j.endpointId),
        requesterAllowed,
        paused: !!(await activePause(this.prisma, 'integration', j.customerId)),
      });
      if (d.action === 'hold') {
        await this.prisma.integrationEvent.update({ where: { id: ev.id }, data: { nextDeliveryAt: new Date(Date.now() + 60_000), lastDeliveryError: 'held: integration paused' } });
        continue;
      }
      if (d.action === 'withhold') { await this.withhold('integrationEvent', ev, d.reason, j); continue; }
      let error: string | null = null;
      try {
        const r = await signedPost(peer, 'events', JSON.stringify({ event: ev.body, signature: { alg: 'Ed25519', kid: ev.keyId, sig: ev.signature } }), 10_000, 16 * 1024);
        if (isPermanentRefusal(r.status)) { await this.withhold('integrationEvent', ev, 'PEER_REFUSED_UNAUTHORIZED', j); continue; }
        if (r.status < 200 || r.status >= 300) error = `HTTP ${r.status}`;
      } catch (e) { error = (e as Error).name || 'network error'; }
      const attempts = ev.deliveryAttempts + 1;
      await this.prisma.integrationEvent.update({
        where: { id: ev.id },
        data: error
          ? { deliveryAttempts: attempts, lastDeliveryError: error, nextDeliveryAt: new Date(Date.now() + Math.min(3600_000, 2000 * 2 ** attempts)) }
          : { deliveryAttempts: attempts, ackedAt: new Date(), lastDeliveryError: null },
      });
    }
    await this.deliverAlertEvents(trust);
    await this.deliverRequestEvents(trust);
    await this.deliverInventoryEvents(trust);
    await this.deliverProposalEvents(trust);
  }

  /**
   * Monitoring alert events (v0.29), to the same events URL, under their own
   * envelope key (`alert_event`) and signing prefix. Same rules: 2xx is the
   * ack, anything else backs off, and the peer recovers by polling
   * GET /api/integration/v1/alerts/events.
   */
  private async deliverAlertEvents(trust: NonNullable<ReturnType<typeof loadTrust>>) {
    const due = await this.prisma.integrationAlertEvent.findMany({
      where: { ackedAt: null, nextDeliveryAt: { lte: new Date() } }, orderBy: [{ createdAt: 'asc' }, { sequence: 'asc' }], take: 20,
    });
    for (const ev of due) {
      const peer: Peer | undefined = trust.peers.get(ev.peerId);
      if (!peer) continue;
      if (Date.now() - ev.createdAt.getTime() > EVENT_GIVE_UP_MS) {
        await this.prisma.integrationAlertEvent.update({ where: { id: ev.id }, data: { nextDeliveryAt: NEVER, lastDeliveryError: 'gave up; recover by polling' } });
        continue;
      }
      // 0.186 (§176, R07): the alert's business must still be this
      // organization's, its computer still that business's, and no pause.
      const a = await this.prisma.monitorAlert.findUnique({ where: { id: ev.alertId }, select: { tenantId: true, customerId: true, endpointId: true } });
      if (!a?.customerId) { await this.withhold('integrationAlertEvent', ev, 'NOT_MAPPED', {}); continue; }
      const d: OutboundDecision = outboundDecision({
        peerConfigured: true,
        mappingCustomerId: await this.mappedCustomer(ev.peerId, ev.externalOrgId),
        expectedCustomerId: a.customerId,
        deviceCustomerId: await this.deviceCustomer(a.endpointId),
        paused: !!(await activePause(this.prisma, 'integration', a.customerId)),
      });
      if (d.action === 'hold') {
        await this.prisma.integrationAlertEvent.update({ where: { id: ev.id }, data: { nextDeliveryAt: new Date(Date.now() + 60_000), lastDeliveryError: 'held: integration paused' } });
        continue;
      }
      if (d.action === 'withhold') { await this.withhold('integrationAlertEvent', ev, d.reason, a); continue; }
      let error: string | null = null;
      try {
        const r = await signedPost(peer, 'events', JSON.stringify({ alert_event: ev.body, signature: { alg: 'Ed25519', kid: ev.keyId, sig: ev.signature } }), 10_000, 16 * 1024);
        if (isPermanentRefusal(r.status)) { await this.withhold('integrationAlertEvent', ev, 'PEER_REFUSED_UNAUTHORIZED', a); continue; }
        if (r.status < 200 || r.status >= 300) error = `HTTP ${r.status}`;
      } catch (e) { error = (e as Error).name || 'network error'; }
      const attempts = ev.deliveryAttempts + 1;
      await this.prisma.integrationAlertEvent.update({
        where: { id: ev.id },
        data: error
          ? { deliveryAttempts: attempts, lastDeliveryError: error, nextDeliveryAt: new Date(Date.now() + Math.min(3600_000, 2000 * 2 ** attempts)) }
          : { deliveryAttempts: attempts, ackedAt: new Date(), lastDeliveryError: null },
      });
    }
  }

  /**
   * Revision 3 diagnostic and fix events (0.158, P3/P5), to the same events
   * URL under the job events' envelope (`event`; the type says which). Held,
   * without spending an attempt, while an `integration` pause covers the
   * request's business: under containment nothing leaves for a peer. The
   * peer recovers by polling …/diagnostics/requests/{id}/events or
   * …/fixes/{id}/events.
   */
  private async deliverRequestEvents(trust: NonNullable<ReturnType<typeof loadTrust>>) {
    const due = await this.prisma.integrationRequestEvent.findMany({
      where: { ackedAt: null, nextDeliveryAt: { lte: new Date() } }, orderBy: [{ createdAt: 'asc' }, { sequence: 'asc' }], take: 20,
      include: { request: { select: { tenantId: true, externalOrgId: true, externalTechnicianId: true, endpointId: true } } },
    });
    for (const ev of due) {
      const peer: Peer | undefined = trust.peers.get(ev.peerId);
      if (!peer) continue;
      if (Date.now() - ev.createdAt.getTime() > EVENT_GIVE_UP_MS) {
        await this.prisma.integrationRequestEvent.update({ where: { id: ev.id }, data: { nextDeliveryAt: NEVER, lastDeliveryError: 'gave up; recover by polling' } });
        continue;
      }
      // 0.186 (§176, R07): the request's organization must still map to its
      // business, its computer still be that business's, and the technician
      // who asked still reach that computer (a result rides on these events).
      const rq = ev.request;
      const asker = await this.delegation.checkActor(ev.peerId, rq.externalOrgId, rq.externalTechnicianId);
      const requesterAllowed = asker.ok && asker.customerId === ev.customerId
        && await this.delegation.assertEndpoint(asker.actor, rq.endpointId).then(() => true, () => false);
      const moved = outboundDecision({
        peerConfigured: true,
        mappingCustomerId: await this.mappedCustomer(ev.peerId, rq.externalOrgId),
        expectedCustomerId: ev.customerId,
        deviceCustomerId: await this.deviceCustomer(rq.endpointId),
        requesterAllowed,
        paused: false,
      });
      if (moved.action === 'withhold') { await this.withhold('integrationRequestEvent', ev, moved.reason, { tenantId: rq.tenantId, customerId: ev.customerId }); continue; }
      if (await activePause(this.prisma, 'integration', ev.customerId)) {
        await this.prisma.integrationRequestEvent.update({ where: { id: ev.id }, data: { nextDeliveryAt: new Date(Date.now() + 60_000), lastDeliveryError: 'held: integration paused' } });
        continue;
      }
      let error: string | null = null;
      try {
        const r = await signedPost(peer, 'events', JSON.stringify({ event: ev.body, signature: { alg: 'Ed25519', kid: ev.keyId, sig: ev.signature } }), 10_000, 16 * 1024);
        if (isPermanentRefusal(r.status)) { await this.withhold('integrationRequestEvent', ev, 'PEER_REFUSED_UNAUTHORIZED', { tenantId: rq.tenantId, customerId: ev.customerId }); continue; }
        if (r.status < 200 || r.status >= 300) error = `HTTP ${r.status}`;
      } catch (e) { error = (e as Error).name || 'network error'; }
      const attempts = ev.deliveryAttempts + 1;
      await this.prisma.integrationRequestEvent.update({
        where: { id: ev.id },
        data: error
          ? { deliveryAttempts: attempts, lastDeliveryError: error, nextDeliveryAt: new Date(Date.now() + Math.min(3600_000, 2000 * 2 ** attempts)) }
          : { deliveryAttempts: attempts, ackedAt: new Date(), lastDeliveryError: null },
      });
    }
  }

  /**
   * 0.289 (§296), PROPOSED P24 behind P19: `inventory.snapshot_taken` events,
   * to the same events URL under their own envelope key (`inventory_event`)
   * and signing prefix. Sent only while the feature is active for the peer
   * (this server's switch, then its signed capabilities); otherwise held
   * without spending a try. The organization must still map to the
   * snapshot's business, and an `integration` pause holds it. Same rules as
   * the alert loop otherwise; the peer recovers by polling
   * GET /api/integration/v1/inventory/events.
   */
  private async deliverInventoryEvents(trust: NonNullable<ReturnType<typeof loadTrust>>) {
    const due = await this.prisma.integrationInventoryEvent.findMany({
      where: { ackedAt: null, nextDeliveryAt: { lte: new Date() } }, orderBy: [{ createdAt: 'asc' }, { sequence: 'asc' }], take: 20,
    });
    for (const ev of due) {
      const peer: Peer | undefined = trust.peers.get(ev.peerId);
      if (!peer) continue;
      if (Date.now() - ev.createdAt.getTime() > EVENT_GIVE_UP_MS) {
        await this.prisma.integrationInventoryEvent.update({ where: { id: ev.id }, data: { nextDeliveryAt: NEVER, lastDeliveryError: 'gave up; recover by polling' } });
        continue;
      }
      if (!(await inventoryFeatureActive(peer)).active) {
        await this.prisma.integrationInventoryEvent.update({ where: { id: ev.id }, data: { nextDeliveryAt: new Date(Date.now() + 60_000), lastDeliveryError: 'held: inventory_snapshots_v1 not active' } });
        continue;
      }
      const d: OutboundDecision = outboundDecision({
        peerConfigured: true,
        mappingCustomerId: await this.mappedCustomer(ev.peerId, ev.externalOrgId),
        expectedCustomerId: ev.customerId,
        paused: !!(await activePause(this.prisma, 'integration', ev.customerId)),
      });
      if (d.action === 'hold') {
        await this.prisma.integrationInventoryEvent.update({ where: { id: ev.id }, data: { nextDeliveryAt: new Date(Date.now() + 60_000), lastDeliveryError: 'held: integration paused' } });
        continue;
      }
      if (d.action === 'withhold') { await this.withhold('integrationInventoryEvent', ev, d.reason, { customerId: ev.customerId }); continue; }
      let error: string | null = null;
      try {
        const r = await signedPost(peer, 'events', JSON.stringify({ inventory_event: ev.body, signature: { alg: 'Ed25519', kid: ev.keyId, sig: ev.signature } }), 10_000, 16 * 1024);
        if (isPermanentRefusal(r.status)) { await this.withhold('integrationInventoryEvent', ev, 'PEER_REFUSED_UNAUTHORIZED', { customerId: ev.customerId }); continue; }
        if (r.status < 200 || r.status >= 300) error = `HTTP ${r.status}`;
      } catch (e) { error = (e as Error).name || 'network error'; }
      const attempts = ev.deliveryAttempts + 1;
      await this.prisma.integrationInventoryEvent.update({
        where: { id: ev.id },
        data: error
          ? { deliveryAttempts: attempts, lastDeliveryError: error, nextDeliveryAt: new Date(Date.now() + Math.min(3600_000, 2000 * 2 ** attempts)) }
          : { deliveryAttempts: attempts, ackedAt: new Date(), lastDeliveryError: null },
      });
    }
  }

  /**
   * 0.295 (§302, PROPOSED P28): action-proposal status events, to the same
   * events URL under their own envelope (`proposal_event`), signed
   * `rem0te-event-v1`. Written only while the feature is offered to the peer
   * (ProposalEventsService); delivered with the same rules as every other
   * stream: the organization must still map to the plan's business and its
   * computer still be that business's, an `integration` pause holds it without
   * spending an attempt, 2xx is the ack, anything else backs off, and the
   * peer recovers by polling GET /action-proposals/{job_id}/events.
   */
  private async deliverProposalEvents(trust: NonNullable<ReturnType<typeof loadTrust>>) {
    const due = await this.prisma.integrationProposalEvent.findMany({
      where: { ackedAt: null, nextDeliveryAt: { lte: new Date() } }, orderBy: [{ createdAt: 'asc' }, { sequence: 'asc' }], take: 20,
      include: { job: { select: { tenantId: true, customerId: true, endpointId: true } } },
    });
    for (const ev of due) {
      const peer: Peer | undefined = trust.peers.get(ev.peerId);
      if (!peer) continue;
      if (Date.now() - ev.createdAt.getTime() > EVENT_GIVE_UP_MS) {
        await this.prisma.integrationProposalEvent.update({ where: { id: ev.id }, data: { nextDeliveryAt: NEVER, lastDeliveryError: 'gave up; recover by polling' } });
        continue;
      }
      const d: OutboundDecision = outboundDecision({
        peerConfigured: true,
        mappingCustomerId: await this.mappedCustomer(ev.peerId, ev.externalOrgId),
        expectedCustomerId: ev.job.customerId,
        deviceCustomerId: await this.deviceCustomer(ev.job.endpointId),
        paused: !!(await activePause(this.prisma, 'integration', ev.job.customerId)),
      });
      if (d.action === 'hold') {
        await this.prisma.integrationProposalEvent.update({ where: { id: ev.id }, data: { nextDeliveryAt: new Date(Date.now() + 60_000), lastDeliveryError: 'held: integration paused' } });
        continue;
      }
      if (d.action === 'withhold') { await this.withhold('integrationProposalEvent', ev, d.reason, ev.job); continue; }
      let error: string | null = null;
      try {
        const r = await signedPost(peer, 'events', JSON.stringify({ proposal_event: ev.body, signature: { alg: 'Ed25519', kid: ev.keyId, sig: ev.signature } }), 10_000, 16 * 1024);
        if (isPermanentRefusal(r.status)) { await this.withhold('integrationProposalEvent', ev, 'PEER_REFUSED_UNAUTHORIZED', ev.job); continue; }
        if (r.status < 200 || r.status >= 300) error = `HTTP ${r.status}`;
      } catch (e) { error = (e as Error).name || 'network error'; }
      const attempts = ev.deliveryAttempts + 1;
      await this.prisma.integrationProposalEvent.update({
        where: { id: ev.id },
        data: error
          ? { deliveryAttempts: attempts, lastDeliveryError: error, nextDeliveryAt: new Date(Date.now() + Math.min(3600_000, 2000 * 2 ** attempts)) }
          : { deliveryAttempts: attempts, ackedAt: new Date(), lastDeliveryError: null },
      });
    }
  }
}
