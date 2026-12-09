import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { SecurityWebhook } from '@prisma/client';
import { randomUUID } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { OutboundError, safePost } from '../common/safe-https';
import { openSecret } from '../common/secret-box';
import { activePause } from '../containment/pause';
import {
  EXPIRY_MS, MAX_ATTEMPTS, MAX_PENDING, PER_WEBHOOK_PER_PASS, RESPONSE_MAX_BYTES, SCAN_BATCH, SCAN_WINDOW_MS, SEND_BATCH, SEND_TIMEOUT_MS, SOURCE_EVENT,
  deliveryBody, driftNotable, eventData, expiringAt, findingNotable, nextAttemptAt, resultCode, signDelivery, type Source, type WebhookEvent,
} from './webhooks';
import { DAY_MS, REMINDER_DAYS } from '../security-center/exception-reminders';

const PURPOSE = 'rem0te-security-webhook-secret-v1';
/** How long a claimed delivery is held by this sender before another may try it. */
const CLAIM_MS = 2 * 60_000;
/** At most this many pages of SCAN_BATCH rows are read per source a pass. */
const SCAN_PAGES = 8;

/** One history row, reduced to what an event may carry (webhooks.ts eventData decides the rest). */
interface SourceRow { source: Source; id: string; at: Date; customerId: string; endpointId: string | null; data: Record<string, unknown> | null }

/** The sweep's settings: on unless exactly 'off'; the pace; the waits shortened only under NODE_ENV=test. */
export function webhookSweepConfig(env: Record<string, string | undefined>) {
  const enabled = env.SECURITY_WEBHOOK_SWEEP !== 'off';
  const seconds = Math.min(3600, Math.max(env.NODE_ENV === 'test' ? 1 : 10, Number(env.SECURITY_WEBHOOK_SWEEP_SECONDS) || 15));
  const scale = env.NODE_ENV === 'test' && Number(env.SECURITY_WEBHOOK_BACKOFF_SCALE) > 0 ? Math.min(1, Number(env.SECURITY_WEBHOOK_BACKOFF_SCALE)) : 1;
  return { enabled, seconds, scale };
}

/**
 * Security event webhooks, the sweep (0.132, sec.webhooks, §124;
 * docs/security-webhooks.md). The only thing that queues or sends a
 * delivery. SECURITY_WEBHOOK_SWEEP=off stops it.
 *
 * **Queue.** It reads the security history the Center already keeps —
 * SecurityFindingEvent, SecurityException (granted, ended and, from 0.134,
 * the moments an open one reaches 14, 3 and 1 days before it expires),
 * SecurityPolicyDrift, (0.134) SecurityScoreBandChange, (0.136)
 * SecurityKevExposureChange and (0.156) SecurityRemediationClose — for rows not yet seen in the last SCAN_WINDOW_MS,
 * of businesses with a webhook switched on. No writer of those tables
 * changes, so a webhook can never slow or fail local work. Each row is
 * marked seen and fanned out in one transaction, to the enabled webhooks of
 * **that row's business only** that subscribe to its event and were on
 * before it happened. A webhook with MAX_PENDING deliveries waiting is not
 * given more; the event is counted as dropped.
 *
 * **Send.** Due deliveries, oldest first, at most PER_WEBHOOK_PER_PASS a
 * webhook and SEND_BATCH a pass, each claimed by a conditional write. A
 * webhook's business under an `integration` or a `notifications` pause is
 * skipped: nothing is tried and no try is spent. A delivery older than
 * EXPIRY_MS (from the start of its current attempt series: a resend starts
 * a new one, 0.134) is expired, never sent late. Each try is one safePost (public
 * name resolved and judged, the checked address, TLS verified, no redirect,
 * SEND_TIMEOUT_MS, RESPONSE_MAX_BYTES), signed with the webhook's secret.
 * A 2xx is delivered; anything else waits by BACKOFF_MS and, after
 * MAX_ATTEMPTS, is failed. The first failure for a webhook ends its pass.
 */
@Injectable()
export class SecurityWebhookSweepService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('SecurityWebhooks');
  private readonly encKey: string | undefined;
  private readonly cfg = webhookSweepConfig(process.env);
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(private readonly prisma: PrismaService, config: ConfigService) {
    this.encKey = config.get<string>('ENCRYPTION_KEY');
  }

  onModuleInit() {
    if (!this.cfg.enabled || process.env.SECURITY_WEBHOOK_SWEEP === 'off') return;
    this.timer = setInterval(() => { void this.sweep(); }, this.cfg.seconds * 1000);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  async sweep(now = Date.now()): Promise<{ queued: number; sent: number; failed: number } | null> {
    if (this.busy) return null;
    this.busy = true;
    try {
      const queued = await this.queue(now);
      const { sent, failed } = await this.send(now);
      await this.prune(now);
      if (queued || sent || failed) this.logger.log(`security webhooks: ${queued} queued, ${sent} delivered, ${failed} failed tries`);
      return { queued, sent, failed };
    } catch (e) {
      // Never the body, a URL or a secret: the message of a database error at most.
      this.logger.warn(`security webhook sweep failed: ${(e as Error).message?.slice(0, 200)}`);
      return null;
    } finally {
      this.busy = false;
    }
  }

  // ── Queue ─────────────────────────────────────────────────────────────────

  private async queue(now: number): Promise<number> {
    const hooks = await this.prisma.securityWebhook.findMany({ where: { enabled: true, deletedAt: null, activeSince: { not: null } } });
    if (!hooks.length) return 0;
    const customers = [...new Set(hooks.map((h) => h.customerId))];
    const earliest = Math.min(...hooks.map((h) => h.activeSince!.getTime()));
    const since = new Date(Math.max(now - SCAN_WINDOW_MS, earliest));
    let queued = 0;
    for (const row of await this.unseen(customers, since, now)) queued += await this.fanOut(row, hooks);
    return queued;
  }

  /**
   * History rows of these businesses since `since` that the sweep has not
   * seen, up to SCAN_BATCH per source, oldest first. Read through Prisma
   * (never raw SQL naming the Center's tables) in pages of SCAN_BATCH, at
   * most SCAN_PAGES pages a source a pass, skipping rows already marked.
   */
  private async unseen(customers: string[], since: Date, nowMs: number): Promise<SourceRow[]> {
    // `keep` drops a row that is not an event at all (an expiring threshold the exception never lived past) before it is counted.
    const collect = async <T extends { id: string }>(prefix: string, read: (page: { cursor?: { id: string }; skip?: number }) => Promise<T[]>, keyOf: (r: T) => string = (r) => r.id, keep: (r: T) => boolean = () => true): Promise<T[]> => {
      const out: T[] = [];
      let after: string | undefined;
      for (let i = 0; i < SCAN_PAGES && out.length < SCAN_BATCH; i++) {
        const rows = await read(after ? { cursor: { id: after }, skip: 1 } : {});
        if (!rows.length) break;
        const marked = await this.prisma.securityWebhookScan.findMany({ where: { sourceKey: { in: rows.map((r) => prefix + keyOf(r)) } }, select: { sourceKey: true } });
        const seen = new Set(marked.map((m) => m.sourceKey));
        for (const r of rows) if (keep(r) && !seen.has(prefix + keyOf(r)) && out.length < SCAN_BATCH) out.push(r);
        if (rows.length < SCAN_BATCH) break;
        after = rows[rows.length - 1].id;
      }
      return out;
    };
    const biz = { in: customers };
    const findings = await collect('finding:', (pg) => this.prisma.securityFindingEvent.findMany({
      where: { customerId: biz, at: { gte: since }, OR: [{ fromStatus: 'fail' }, { toStatus: 'fail' }] },
      select: { id: true, at: true, customerId: true, endpointId: true, controlId: true, fromStatus: true, toStatus: true, checkedAt: true },
      orderBy: [{ at: 'asc' }, { id: 'asc' }], take: SCAN_BATCH, ...pg,
    }));
    const grantedRows = await collect('exception_granted:', (pg) => this.prisma.securityException.findMany({
      where: { customerId: biz, createdAt: { gte: since } },
      select: { id: true, createdAt: true, customerId: true, controlId: true, scopeKind: true, endpointId: true, groupId: true, expiresAt: true },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }], take: SCAN_BATCH, ...pg,
    }));
    const endedRows = await collect('exception_ended:', (pg) => this.prisma.securityException.findMany({
      where: { customerId: biz, endedAt: { gte: since } },
      select: { id: true, endedAt: true, customerId: true, controlId: true, scopeKind: true, endpointId: true, groupId: true, expiresAt: true, endReason: true },
      orderBy: [{ endedAt: 'asc' }, { id: 'asc' }], take: SCAN_BATCH, ...pg,
    }));
    const drift = await collect('drift:', (pg) => this.prisma.securityPolicyDrift.findMany({
      where: { customerId: biz, at: { gte: since }, OR: [{ toState: { in: ['not_compliant', 'conflict'] } }, { fromState: { in: ['not_compliant', 'conflict'] } }] },
      select: { id: true, at: true, customerId: true, endpointId: true, policyId: true, revision: true, fromState: true, toState: true },
      orderBy: [{ at: 'asc' }, { id: 'asc' }], take: SCAN_BATCH, ...pg,
    }));
    // 0.134 (exception.expiring): an open exception's moment `expiresAt - days`, for each threshold, when it fell in the window.
    // The moment is the exception's own (webhooks.ts expiringAt), so it needs no mail claim and does not wait for outbound mail.
    const expiring: { id: string; at: Date; customerId: string; controlId: string; scopeKind: string; endpointId: string | null; groupId: string | null; expiresAt: Date; days: number }[] = [];
    for (const days of REMINDER_DAYS) {
      const rows = await collect(`exception_expiring:`, (pg) => this.prisma.securityException.findMany({
        where: { customerId: biz, endedAt: null, expiresAt: { gte: new Date(since.getTime() + days * DAY_MS), lte: new Date(nowMs + days * DAY_MS) } },
        select: { id: true, customerId: true, controlId: true, scopeKind: true, endpointId: true, groupId: true, expiresAt: true, createdAt: true, endedAt: true },
        orderBy: [{ expiresAt: 'asc' }, { id: 'asc' }], take: SCAN_BATCH, ...pg,
      }), (e) => `${e.id}-${days}`, (e) => expiringAt({ expiresAt: e.expiresAt.getTime(), createdAt: e.createdAt.getTime(), endedAt: null }, days, nowMs) !== null);
      for (const e of rows) {
        const t = expiringAt({ expiresAt: e.expiresAt.getTime(), createdAt: e.createdAt.getTime(), endedAt: e.endedAt ? e.endedAt.getTime() : null }, days, nowMs);
        if (t !== null) expiring.push({ ...e, id: `${e.id}-${days}`, at: new Date(t), days });
      }
    }
    const bands = await collect('score_band:', (pg) => this.prisma.securityScoreBandChange.findMany({
      where: { customerId: biz, at: { gte: since } },
      select: { id: true, at: true, customerId: true, endpointId: true, score: true, fromBand: true, toBand: true, scoresVersion: true },
      orderBy: [{ at: 'asc' }, { id: 'asc' }], take: SCAN_BATCH, ...pg,
    }));
    // 0.136 (kev.exposure_changed): written by the score sweep only while the KEV feed was on and fresh and the scan decided.
    const kevRows = await collect('kev_exposure:', (pg) => this.prisma.securityKevExposureChange.findMany({
      where: { customerId: biz, at: { gte: since } },
      select: { id: true, at: true, customerId: true, endpointId: true, cveId: true, exposed: true, cause: true, scannedAt: true, kevDateAdded: true, kevDueDate: true, ransomware: true },
      orderBy: [{ at: 'asc' }, { id: 'asc' }], take: SCAN_BATCH, ...pg,
    }));
    // 0.156 (remediation.closed, §148): written in the same transaction as each close of a PSA's fix request; ids, a state and times only.
    const closes = await collect('remediation_closed:', (pg) => this.prisma.securityRemediationClose.findMany({
      where: { customerId: biz, at: { gte: since } },
      select: { requestId: true, at: true, customerId: true, endpointId: true, controlId: true, state: true, requestedAt: true, evidenceAt: true },
      // Its key is the request id, so a page continues from that.
      orderBy: [{ at: 'asc' }, { requestId: 'asc' }], take: SCAN_BATCH, ...(pg.cursor ? { cursor: { requestId: pg.cursor.id }, skip: pg.skip } : {}),
    }).then((rows) => rows.map((r) => ({ ...r, id: r.requestId }))), (r) => r.requestId);
    const granted = grantedRows.map((e) => ({ ...e, at: e.createdAt }));
    const ended = endedRows.filter((e) => e.endedAt).map((e) => ({ ...e, at: e.endedAt! }));
    const out: SourceRow[] = [];
    for (const f of findings) {
      out.push({
        source: 'finding', id: f.id, at: f.at, customerId: f.customerId, endpointId: f.endpointId,
        data: findingNotable(f.fromStatus, f.toStatus) ? eventData('finding.status_changed', { endpointId: f.endpointId, controlId: f.controlId, fromStatus: f.fromStatus, toStatus: f.toStatus, checkedAt: f.checkedAt }) : null,
      });
    }
    for (const e of granted) {
      out.push({
        source: 'exception_granted', id: e.id, at: e.at, customerId: e.customerId, endpointId: e.endpointId,
        data: eventData('exception.granted', { exceptionId: e.id, controlId: e.controlId, scopeKind: e.scopeKind, endpointId: e.endpointId, groupId: e.groupId, expiresAt: e.expiresAt }),
      });
    }
    for (const e of ended) {
      out.push({
        source: 'exception_ended', id: e.id, at: e.at, customerId: e.customerId, endpointId: e.endpointId,
        data: eventData('exception.ended', { exceptionId: e.id, controlId: e.controlId, scopeKind: e.scopeKind, endpointId: e.endpointId, groupId: e.groupId, expiresAt: e.expiresAt, cause: e.endReason ?? '', endedAt: e.at }),
      });
    }
    for (const d of drift) {
      out.push({
        source: 'drift', id: d.id, at: d.at, customerId: d.customerId, endpointId: d.endpointId,
        data: driftNotable(d.fromState, d.toState) ? eventData('policy.drift', { policyId: d.policyId, revision: d.revision, endpointId: d.endpointId, fromState: d.fromState, toState: d.toState }) : null,
      });
    }
    for (const e of expiring) {
      out.push({
        source: 'exception_expiring', id: e.id, at: e.at, customerId: e.customerId, endpointId: e.endpointId,
        data: eventData('exception.expiring', { exceptionId: e.id.slice(0, e.id.lastIndexOf('-')), controlId: e.controlId, scopeKind: e.scopeKind, endpointId: e.endpointId, groupId: e.groupId, expiresAt: e.expiresAt, days: e.days }),
      });
    }
    for (const b of bands) {
      out.push({
        source: 'score_band', id: b.id, at: b.at, customerId: b.customerId, endpointId: b.endpointId,
        data: eventData('score.band_changed', { endpointId: b.endpointId, score: b.score, fromBand: b.fromBand, toBand: b.toBand, scoresVersion: b.scoresVersion, at: b.at }),
      });
    }
    const ymd = (d: Date | null) => (d ? d.toISOString().slice(0, 10) : null);
    for (const k of kevRows) {
      out.push({
        source: 'kev_exposure', id: k.id, at: k.at, customerId: k.customerId, endpointId: k.endpointId,
        data: eventData('kev.exposure_changed', {
          endpointId: k.endpointId, cveId: k.cveId, exposed: k.exposed, cause: k.cause, scannedAt: k.scannedAt,
          kevDateAdded: ymd(k.kevDateAdded), kevDueDate: ymd(k.kevDueDate), ransomware: k.ransomware, at: k.at,
        }),
      });
    }
    for (const r of closes) {
      out.push({
        source: 'remediation_closed', id: r.requestId, at: r.at, customerId: r.customerId, endpointId: r.endpointId,
        data: eventData('remediation.closed', { requestId: r.requestId, endpointId: r.endpointId, controlId: r.controlId, state: r.state, requestedAt: r.requestedAt, closedAt: r.at, passCheckedAt: r.evidenceAt }),
      });
    }
    return out.sort((a, b) => a.at.getTime() - b.at.getTime() || (a.id < b.id ? -1 : 1));
  }

  /**
   * Mark one row seen and queue it, in one transaction, for the webhooks of
   * its own business that subscribe to its event and were on before it.
   * A row already seen (another sweeper) queues nothing.
   */
  private async fanOut(row: SourceRow, hooks: SecurityWebhook[]): Promise<number> {
    const type: WebhookEvent = SOURCE_EVENT[row.source];
    const sourceKey = `${row.source}:${row.id}`;
    const targets = hooks.filter((h) => h.customerId === row.customerId && h.events.includes(type) && h.activeSince! <= row.at);
    try {
      return await this.prisma.$transaction(async (tx) => {
        const mark = await tx.securityWebhookScan.createMany({ data: [{ sourceKey, at: row.at }], skipDuplicates: true });
        if (!mark.count || !row.data || !targets.length) return 0;
        // A computer that has since left the business is not reported to its old webhooks.
        if (row.endpointId && !(await tx.endpoint.findFirst({ where: { id: row.endpointId, customerId: row.customerId }, select: { id: true } }))) return 0;
        let n = 0;
        for (const h of targets) {
          const waiting = await tx.securityWebhookDelivery.count({ where: { webhookId: h.id, state: 'pending' } });
          if (waiting >= MAX_PENDING) {
            await tx.securityWebhook.update({ where: { id: h.id }, data: { droppedCount: { increment: 1 } } });
            continue;
          }
          const w = await tx.securityWebhook.updateMany({ where: { id: h.id, enabled: true, deletedAt: null, customerId: row.customerId }, data: { lastSequence: { increment: 1 } } });
          if (!w.count) continue;
          const { lastSequence } = await tx.securityWebhook.findUniqueOrThrow({ where: { id: h.id }, select: { lastSequence: true } });
          const id = randomUUID();
          await tx.securityWebhookDelivery.create({
            data: {
              id, webhookId: h.id, tenantId: h.tenantId, customerId: h.customerId, type, sequence: lastSequence, sourceKey, endpointId: row.endpointId,
              body: deliveryBody({ id, type, sequence: lastSequence, occurredAt: row.at, businessId: h.customerId, data: row.data }),
            },
          });
          n++;
        }
        return n;
      });
    } catch (e) {
      if ((e as { code?: string })?.code === 'P2002') return 0;
      throw e;
    }
  }

  // ── Send ──────────────────────────────────────────────────────────────────

  private async send(now: number): Promise<{ sent: number; failed: number }> {
    const at = new Date(now);
    // Older than EXPIRY_MS, counted from the start of the current series (a resend starts one): never sent late.
    const stale = new Date(now - EXPIRY_MS);
    await this.prisma.securityWebhookDelivery.updateMany({
      where: { state: 'pending', OR: [{ seriesStartedAt: null, createdAt: { lt: stale } }, { seriesStartedAt: { lt: stale } }] },
      data: { state: 'expired', finishedAt: at, lastResult: 'EXPIRED' },
    });
    const due = await this.prisma.securityWebhookDelivery.findMany({
      where: {
        state: 'pending', nextAttemptAt: { lte: at }, OR: [{ claimedUntil: null }, { claimedUntil: { lt: at } }],
        webhook: { enabled: true, deletedAt: null },
      },
      orderBy: [{ nextAttemptAt: 'asc' }, { sequence: 'asc' }], take: SEND_BATCH * 2,
      select: { id: true, webhookId: true },
    });
    const byHook = new Map<string, string[]>();
    for (const d of due) {
      const l = byHook.get(d.webhookId) ?? [];
      if (l.length < PER_WEBHOOK_PER_PASS) l.push(d.id);
      byHook.set(d.webhookId, l);
    }
    let sent = 0, failed = 0, budget = SEND_BATCH;
    for (const [hookId, ids] of byHook) {
      if (budget <= 0) break;
      const h = await this.prisma.securityWebhook.findUnique({ where: { id: hookId } });
      if (!h || !h.enabled || h.deletedAt || !h.url || !h.secretEnc) continue;
      // Either pause holds every delivery of the business: nothing is tried, no try is spent.
      if ((await activePause(this.prisma, 'integration', h.customerId)) || (await activePause(this.prisma, 'notifications', h.customerId))) {
        if (h.lastResult !== 'PAUSED') await this.prisma.securityWebhook.updateMany({ where: { id: h.id }, data: { lastResult: 'PAUSED' } });
        continue;
      }
      let secret: string | null;
      try { secret = openSecret(this.encKey, PURPOSE, h.secretEnc); } catch { secret = null; }
      if (!secret) {
        await this.prisma.securityWebhook.updateMany({ where: { id: h.id }, data: { lastResult: 'SECRET_UNREADABLE', lastAttemptAt: at } });
        continue;
      }
      for (const id of ids) {
        if (budget-- <= 0) break;
        const r = await this.tryOne(h, id, secret, now);
        if (r === 'delivered') sent++;
        else if (r === 'failed') { failed++; break; }
      }
    }
    return { sent, failed };
  }

  /** Claim, send and record one delivery. */
  private async tryOne(h: SecurityWebhook, id: string, secret: string, now: number): Promise<'delivered' | 'failed' | 'skipped'> {
    const at = new Date(now);
    const until = new Date(now + CLAIM_MS);
    const claim = await this.prisma.securityWebhookDelivery.updateMany({
      where: { id, webhookId: h.id, state: 'pending', OR: [{ claimedUntil: null }, { claimedUntil: { lt: at } }] },
      data: { claimedUntil: until },
    });
    if (!claim.count) return 'skipped';
    const d = await this.prisma.securityWebhookDelivery.findUniqueOrThrow({ where: { id } });
    const attempt = d.attempts + 1;
    const ts = String(Math.floor(Date.now() / 1000));
    const headers = {
      'content-type': 'application/json', 'user-agent': 'rem0te-security-webhooks/1', 'x-rem0te-event': d.type, 'x-rem0te-event-id': d.id,
      'x-rem0te-timestamp': ts, 'x-rem0te-signature': signDelivery(secret, ts, d.body), 'x-rem0te-attempt': String(attempt),
      // 0.134: a resent delivery says which series this is; the body, and so the event id, are unchanged.
      ...(d.series > 0 ? { 'x-rem0te-resend': String(d.series) } : {}),
    };
    let ok = false, result: string;
    try {
      const res = await safePost(h.url!, headers, d.body, { timeoutMs: SEND_TIMEOUT_MS, maxBytes: RESPONSE_MAX_BYTES });
      ok = res.status >= 200 && res.status < 300;
      result = resultCode({ status: res.status });
    } catch (e) {
      result = resultCode({ code: e instanceof OutboundError ? e.code : 'NETWORK' });
    }
    const done = new Date();
    const next = ok ? null : nextAttemptAt(attempt, done.getTime(), this.cfg.scale);
    const state = ok ? 'delivered' : next === null || attempt >= MAX_ATTEMPTS ? 'failed' : 'pending';
    await this.prisma.$transaction([
      this.prisma.securityWebhookDelivery.updateMany({
        where: { id, state: 'pending', claimedUntil: until },
        data: {
          attempts: attempt, lastResult: result, lastAttemptAt: done, claimedUntil: null, state,
          ...(state === 'pending' ? { nextAttemptAt: new Date(next!) } : { finishedAt: done }),
          ...(ok ? { deliveredAt: done } : {}),
        },
      }),
      this.prisma.securityWebhook.updateMany({
        where: { id: h.id },
        data: ok ? { lastAttemptAt: done, lastSuccessAt: done, lastResult: result, failuresInRow: 0 } : { lastAttemptAt: done, lastResult: result, failuresInRow: { increment: 1 } },
      }),
    ]);
    return ok ? 'delivered' : 'failed';
  }

  /** Seen-marks older than the scan window (and a margin) can never be read again. */
  private async prune(now: number) {
    const old = await this.prisma.securityWebhookScan.findMany({ where: { scannedAt: { lt: new Date(now - SCAN_WINDOW_MS * 2) }, at: { lt: new Date(now - SCAN_WINDOW_MS * 2) } }, select: { sourceKey: true }, take: 1000 });
    if (old.length) await this.prisma.securityWebhookScan.deleteMany({ where: { sourceKey: { in: old.map((o) => o.sourceKey) } } });
  }
}
