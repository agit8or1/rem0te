import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { metricConfig } from '../metrics/metrics-math';
import {
  RETENTION_TABLES, SECURITY_HISTORY_RETENTION_DAYS, cutoffs, drain, perPassCap, retentionConfig, securityHistoryCutoff, sweepEnabled,
  type RetentionConfig, type TableEntry,
} from './retention-policy';

/**
 * Data retention (0.34): one sweep for the tables that grow without bound,
 * in the style of the metric sweep (metrics.service.ts).
 *
 *   every RETENTION_SWEEP_SECONDS (1 h)  → prune each table past its window,
 *                                          RETENTION_BATCH rows per statement,
 *                                          at most RETENTION_BATCHES per table
 *   a pass that removed anything         → one RETENTION_PRUNED audit entry
 *   RETENTION_SWEEP=off                  → no sweep in this process
 *
 * What it never touches (check-security-invariants §33):
 *   - the audit chain. ActivityLog, AuditCheckpoint and AuditChainState are
 *     not named in any statement here; the one audit entry per pass is an
 *     insert through AuditService, which the chain allows;
 *   - anything still open: a PENDING or DISPATCHED command, a diagnostic not
 *     finished, an alert that is OPEN or ACKNOWLEDGED (or an outage alert
 *     with a child that is), a session that has not ended, a token or grant
 *     that has not expired — every statement names the finished states;
 *   - the last result: the newest command of each type per computer, and the
 *     newest that succeeded, at any age; likewise per diagnostic key;
 *   - (0.139, §131) the current security finding (EndpointSecurityFinding),
 *     each computer's newest daily score row at any age, and any security
 *     webhook delivery still pending. The delivery log is deleted only inside
 *     a transaction that sets `rem0te.security_prune` locally, which 0128's
 *     triggers require along with the final state and the 400 days;
 *   - (0.144, §136) the newest row of every chain of the KEV exposure
 *     history (computer, CVE), the score band changes (computer, score) and
 *     the policy drift history (computer, policy), at any age. Those are
 *     deleted only under the same flag, which 0133's guards require along
 *     with the 400 days and a newer row of the same chain;
 *   - (0.152, §144) an open security remediation request, at any age. Only
 *     a request dismissed more than 400 days ago is deleted, under the same
 *     flag, which 0140's guard requires along with the dismissal and the 400
 *     days.
 *
 * Idempotent: each statement deletes by cutoff and state, so a second pass,
 * or a second API process, finds nothing more to do. Alert deletion locks its
 * batch with SKIP LOCKED, so two sweepers do not wait on each other.
 */

const DONE_COMMAND = Prisma.raw(`('SUCCEEDED','FAILED','EXPIRED')`);
const DONE_DIAGNOSTIC = Prisma.raw(`('COMPLETED','FAILED','EXPIRED')`);
const DONE_SESSION = Prisma.raw(`('SESSION_COMPLETED','FAILED','CANCELED','STATUS_UNKNOWN')`);
const DONE_DELIVERY = Prisma.raw(`('delivered','failed','expired','cancelled')`);

export type PassCounts = {
  commands: number; diagnostics: number; changes: number; alerts: number; alertEvents: number;
  sessionEventsTrimmed: number; launcherTokens: number; connectionGrants: number; privileged: number;
  securityFindingEvents: number; securityScores: number; securityWebhookDeliveries: number; securityWebhookResends: number;
  securityKevExposure: number; securityBandChanges: number; securityPolicyDrift: number;
  securityRemediationRequests: number;
  patchHistory: number; availabilityHistory: number;
  inventorySnapshots: number;
};

export interface PassResult {
  at: string;
  counts: PassCounts;
  total: number;
  /** Tables that hit the per-pass cap: there is more to do next pass. */
  capped: string[];
  ms: number;
}

const STATUS_CACHE_MS = 60_000;

@Injectable()
export class RetentionService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('Retention');
  private readonly cfg: RetentionConfig = retentionConfig(process.env);
  private readonly enabled = sweepEnabled(process.env);
  private timer: ReturnType<typeof setInterval> | null = null;
  private first: ReturnType<typeof setTimeout> | null = null;
  private busy = false;
  private last: PassResult | null = null;
  private lastError: { at: string; message: string } | null = null;
  private statusCache: { at: number; data: unknown } | null = null;

  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService) {}

  onModuleInit() {
    if (!this.enabled) return;
    const every = this.cfg.sweepSeconds * 1000;
    // The first pass waits a little: a restart is not the moment to add load.
    this.first = setTimeout(() => { void this.sweep(); }, Math.min(120_000, every));
    this.timer = setInterval(() => { void this.sweep(); }, every);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); if (this.first) clearTimeout(this.first); }

  get config(): RetentionConfig { return this.cfg; }

  /** One pass over every table. Returns null when a pass is already running or it failed. */
  async sweep(now = new Date()): Promise<PassResult | null> {
    if (this.busy) return null;
    this.busy = true;
    const t0 = Date.now();
    try {
      const counts = await this.prune(now);
      const total = Object.values(counts).reduce((a, b) => a + b, 0);
      const cap = perPassCap(this.cfg);
      const capped = (Object.keys(counts) as (keyof PassCounts)[]).filter((k) => k !== 'alertEvents' && k !== 'securityWebhookResends' && counts[k] >= cap);
      const result: PassResult = { at: now.toISOString(), counts, total, capped, ms: Date.now() - t0 };
      this.last = result;
      if (total > 0) {
        this.logger.log(`pruned ${Object.entries(counts).filter(([, v]) => v).map(([k, v]) => `${k} ${v}`).join(', ')}${capped.length ? ` (more due: ${capped.join(', ')})` : ''} in ${result.ms} ms`);
        // One entry per pass that removed anything: an insert into the chain,
        // which is how the chain records it. Never an update of it.
        await this.audit.log({
          action: 'RETENTION_PRUNED', resource: 'retention',
          meta: { counts, capped, windowsDays: this.windows(), perPassCap: cap },
        });
        this.statusCache = null;
      }
      return result;
    } catch (e) {
      this.lastError = { at: now.toISOString(), message: String(e).slice(0, 300) };
      this.logger.warn(`sweep failed: ${String(e)}`);
      return null;
    } finally {
      this.busy = false;
    }
  }

  private windows() {
    const c = this.cfg;
    return {
      commands: c.commandDays, diagnostics: c.diagnosticDays, changes: c.changeDays, alerts: c.alertDays,
      sessionDetail: c.sessionDetailDays, tokens: c.tokenDays, privileged: c.privilegedDays,
      securityHistory: SECURITY_HISTORY_RETENTION_DAYS,
    };
  }

  /** Every statement is bounded by `n` rows and repeated at most `batches` times per table. */
  async prune(now = new Date()): Promise<PassCounts> {
    const c = cutoffs(now.getTime(), this.cfg);
    const iso = (t: number) => new Date(t).toISOString();
    const n = this.cfg.batch, k = this.cfg.batches;
    const run = (one: () => Promise<number>) => drain(one, n, k);
    const cmd = iso(c.commands), diag = iso(c.diagnostics), chg = iso(c.changes), alr = iso(c.alerts);
    const ses = iso(c.sessionDetail), tok = iso(c.tokens), prv = iso(c.privileged);

    // Finished commands past the window, keeping the newest of each type per
    // computer and the newest that succeeded (the "last result" the tabs show).
    const commands = await run(() => this.prisma.$executeRaw`
      DELETE FROM "EndpointCommand" WHERE "status" IN ${DONE_COMMAND} AND "id" = ANY(ARRAY(
        SELECT c."id" FROM "EndpointCommand" c
        WHERE c."createdAt" < (${cmd}::timestamptz AT TIME ZONE 'UTC') AND c."status" IN ${DONE_COMMAND}
          AND EXISTS (SELECT 1 FROM "EndpointCommand" x WHERE x."endpointId" = c."endpointId" AND x."type" = c."type"
                      AND (x."createdAt", x."id") > (c."createdAt", c."id"))
          AND (c."status" <> 'SUCCEEDED' OR EXISTS (
                SELECT 1 FROM "EndpointCommand" x WHERE x."endpointId" = c."endpointId" AND x."type" = c."type"
                  AND x."status" = 'SUCCEEDED' AND (x."createdAt", x."id") > (c."createdAt", c."id")))
        ORDER BY c."createdAt" LIMIT ${n}))`);

    // Finished diagnostic runs, the same way per diagnostic key.
    const diagnostics = await run(() => this.prisma.$executeRaw`
      DELETE FROM "DiagnosticRun" WHERE "status" IN ${DONE_DIAGNOSTIC} AND "id" = ANY(ARRAY(
        SELECT r."id" FROM "DiagnosticRun" r
        WHERE r."requestedAt" < (${diag}::timestamptz AT TIME ZONE 'UTC') AND r."status" IN ${DONE_DIAGNOSTIC}
          AND EXISTS (SELECT 1 FROM "DiagnosticRun" x WHERE x."endpointId" = r."endpointId" AND x."key" = r."key"
                      AND (x."requestedAt", x."id") > (r."requestedAt", r."id"))
          AND (r."status" <> 'COMPLETED' OR EXISTS (
                SELECT 1 FROM "DiagnosticRun" x WHERE x."endpointId" = r."endpointId" AND x."key" = r."key"
                  AND x."status" = 'COMPLETED' AND (x."requestedAt", x."id") > (r."requestedAt", r."id")))
        ORDER BY r."requestedAt" LIMIT ${n}))`);

    const changes = await run(() => this.prisma.$executeRaw`
      DELETE FROM "EndpointChange" WHERE "id" = ANY(ARRAY(
        SELECT "id" FROM "EndpointChange" WHERE "detectedAt" < (${chg}::timestamptz AT TIME ZONE 'UTC')
        ORDER BY "detectedAt" LIMIT ${n}))`);

    // Resolved alerts past the window, with their events, one locked batch at
    // a time. An outage alert whose grouped child is still open stays.
    let alertEvents = 0;
    const alerts = await run(() => this.prisma.$transaction(async (tx) => {
      const ids = (await tx.$queryRaw<{ id: string }[]>`
        SELECT a."id" FROM "MonitorAlert" a
        WHERE a."state" = 'RESOLVED' AND a."resolvedAt" < (${alr}::timestamptz AT TIME ZONE 'UTC')
          AND NOT EXISTS (SELECT 1 FROM "MonitorAlert" k WHERE k."parentId" = a."id" AND k."state" <> 'RESOLVED')
        ORDER BY a."resolvedAt" LIMIT ${n}
        FOR UPDATE OF a SKIP LOCKED`).map((r) => r.id);
      if (!ids.length) return 0;
      alertEvents += await tx.$executeRaw`DELETE FROM "MonitorAlertEvent" WHERE "alertId" = ANY(${ids}::text[])`;
      return tx.$executeRaw`DELETE FROM "MonitorAlert" WHERE "state" = 'RESOLVED' AND "id" = ANY(${ids}::text[])`;
    }));

    // Session rows stay; on finished sessions, old events lose their detail.
    const sessionEventsTrimmed = await run(() => this.prisma.$executeRaw`
      UPDATE "SupportSessionEvent" SET "metadata" = NULL WHERE "metadata" IS NOT NULL AND "id" = ANY(ARRAY(
        SELECT e."id" FROM "SupportSessionEvent" e JOIN "SupportSession" s ON s."id" = e."supportSessionId"
        WHERE e."metadata" IS NOT NULL AND e."timestamp" < (${ses}::timestamptz AT TIME ZONE 'UTC')
          AND s."status"::text IN ${DONE_SESSION}
        ORDER BY e."timestamp" LIMIT ${n}))`);

    // Never used and long expired. A used one is evidence of access (offboarding reads it).
    const launcherTokens = await run(() => this.prisma.$executeRaw`
      DELETE FROM "LauncherToken" WHERE "usedAt" IS NULL AND "id" = ANY(ARRAY(
        SELECT "id" FROM "LauncherToken" WHERE "usedAt" IS NULL AND "expiresAt" < (${tok}::timestamptz AT TIME ZONE 'UTC')
        ORDER BY "expiresAt" LIMIT ${n}))`);
    const connectionGrants = await run(() => this.prisma.$executeRaw`
      DELETE FROM "ConnectionGrant" WHERE "usedAt" IS NULL AND "id" = ANY(ARRAY(
        SELECT "id" FROM "ConnectionGrant" WHERE "usedAt" IS NULL AND "expiresAt" < (${tok}::timestamptz AT TIME ZONE 'UTC')
        ORDER BY "expiresAt" LIMIT ${n}))`);

    const privileged = await run(() => this.prisma.$executeRaw`
      DELETE FROM "PrivilegedActivity" WHERE "id" = ANY(ARRAY(
        SELECT "id" FROM "PrivilegedActivity" WHERE "at" < (${prv}::timestamptz AT TIME ZONE 'UTC')
        ORDER BY "at" LIMIT ${n}))`);

    // ── Security history (0.139, §131): a fixed 400 days ───────────────────────
    const sec = iso(securityHistoryCutoff(now.getTime()));

    // Finding status changes. The current finding (EndpointSecurityFinding) is
    // not named here: only its history ages out.
    const securityFindingEvents = await run(() => this.prisma.$executeRaw`
      DELETE FROM "SecurityFindingEvent" WHERE "id" = ANY(ARRAY(
        SELECT "id" FROM "SecurityFindingEvent" WHERE "at" < (${sec}::timestamptz AT TIME ZONE 'UTC')
        ORDER BY "at" LIMIT ${n}))`);

    // Daily score rows by day, keeping each computer's newest row at any age:
    // the score sweep's band-change detection reads the newest earlier row,
    // and drift-alert freshness the newest computedAt.
    const securityScores = await run(() => this.prisma.$executeRaw`
      DELETE FROM "EndpointScoreDaily" WHERE "id" = ANY(ARRAY(
        SELECT s."id" FROM "EndpointScoreDaily" s
        WHERE s."day" < (${sec}::timestamptz AT TIME ZONE 'UTC')::date
          AND EXISTS (SELECT 1 FROM "EndpointScoreDaily" x WHERE x."endpointId" = s."endpointId" AND x."day" > s."day")
        ORDER BY s."day" LIMIT ${n}))`);

    // Final webhook deliveries whose last activity is past the window, with
    // their resend records first (0128 refuses a delivery that still has one),
    // one locked batch at a time, inside a transaction that sets the prune's
    // own flag. Never a pending delivery. The webhook sweep reads history only
    // inside its two-hour scan window, so a pruned delivery's event, 400 days
    // old, is never fanned out again.
    let securityWebhookResends = 0;
    const securityWebhookDeliveries = await run(() => this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT set_config('rem0te.security_prune', 'on', true)`;
      const ids = (await tx.$queryRaw<{ id: string }[]>`
        SELECT d."id" FROM "SecurityWebhookDelivery" d
        WHERE d."state" IN ${DONE_DELIVERY} AND d."finishedAt" < (${sec}::timestamptz AT TIME ZONE 'UTC')
          AND d."createdAt" < (${sec}::timestamptz AT TIME ZONE 'UTC')
          AND (d."lastAttemptAt" IS NULL OR d."lastAttemptAt" < (${sec}::timestamptz AT TIME ZONE 'UTC'))
        ORDER BY d."finishedAt" LIMIT ${n}
        FOR UPDATE OF d SKIP LOCKED`).map((r) => r.id);
      if (!ids.length) return 0;
      securityWebhookResends += await tx.$executeRaw`DELETE FROM "SecurityWebhookResend" WHERE "deliveryId" = ANY(${ids}::text[])`;
      return tx.$executeRaw`DELETE FROM "SecurityWebhookDelivery" WHERE "state" IN ${DONE_DELIVERY} AND "id" = ANY(${ids}::text[])`;
    }));

    // ── The chained security histories (0.144, §136): the same 400 days ──────
    // Each statement deletes rows past the window that a strictly newer row of
    // the same chain follows, so every chain's newest row stays at any age:
    // KEV exposure's record() reads it as the open set and names it as
    // previousId, and drift's writer and alerts read theirs. Each batch runs
    // in a transaction that sets the prune's own flag, under which 0133's
    // guards refuse anything else. Older rows are never what a writer
    // follows, so no writer's lock is needed; the webhook sweep reads only
    // its two-hour scan window.
    const securityKevExposure = await run(() => this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT set_config('rem0te.security_prune', 'on', true)`;
      return tx.$executeRaw`
        DELETE FROM "SecurityKevExposureChange" WHERE "id" = ANY(ARRAY(
          SELECT c."id" FROM "SecurityKevExposureChange" c
          WHERE c."at" < (${sec}::timestamptz AT TIME ZONE 'UTC')
            AND EXISTS (SELECT 1 FROM "SecurityKevExposureChange" x WHERE x."endpointId" = c."endpointId" AND x."cveId" = c."cveId" AND x."at" > c."at")
          ORDER BY c."at" LIMIT ${n}))`;
    }));
    const securityBandChanges = await run(() => this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT set_config('rem0te.security_prune', 'on', true)`;
      return tx.$executeRaw`
        DELETE FROM "SecurityScoreBandChange" WHERE "id" = ANY(ARRAY(
          SELECT c."id" FROM "SecurityScoreBandChange" c
          WHERE c."at" < (${sec}::timestamptz AT TIME ZONE 'UTC')
            AND EXISTS (SELECT 1 FROM "SecurityScoreBandChange" x WHERE x."endpointId" = c."endpointId" AND x."score" = c."score" AND x."at" > c."at")
          ORDER BY c."at" LIMIT ${n}))`;
    }));
    const securityPolicyDrift = await run(() => this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT set_config('rem0te.security_prune', 'on', true)`;
      return tx.$executeRaw`
        DELETE FROM "SecurityPolicyDrift" WHERE "id" = ANY(ARRAY(
          SELECT c."id" FROM "SecurityPolicyDrift" c
          WHERE c."at" < (${sec}::timestamptz AT TIME ZONE 'UTC')
            AND EXISTS (SELECT 1 FROM "SecurityPolicyDrift" x WHERE x."endpointId" = c."endpointId" AND x."policyId" = c."policyId" AND x."at" > c."at")
          ORDER BY c."at" LIMIT ${n}))`;
    }));

    // ── Dismissed remediation requests (0.152, §144): the same 400 days ──────
    // Only a request dismissed past the window; an open one is never named, at
    // any age (0140's guard refuses it under the flag too). Dismissal is final
    // (0138's trigger), so a pruned row is never one a writer still moves, and
    // the one-open index is about open rows only.
    const securityRemediationRequests = await run(() => this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT set_config('rem0te.security_prune', 'on', true)`;
      return tx.$executeRaw`
        DELETE FROM "SecurityRemediationRequest" WHERE "state" = 'dismissed' AND "id" = ANY(ARRAY(
          SELECT r."id" FROM "SecurityRemediationRequest" r
          WHERE r."state" = 'dismissed' AND r."dismissedAt" < (${sec}::timestamptz AT TIME ZONE 'UTC')
          ORDER BY r."dismissedAt" LIMIT ${n}))`;
    }));

    // ── Period histories (0.284, §291): the same 400 days, by day ────────────
    // Nothing reads a newest row of either, so each is a plain cut by day.
    const patchHistory = await run(() => this.prisma.$executeRaw`
      DELETE FROM "EndpointPatchDaily" WHERE "id" = ANY(ARRAY(
        SELECT "id" FROM "EndpointPatchDaily" WHERE "day" < (${sec}::timestamptz AT TIME ZONE 'UTC')::date
        ORDER BY "day" LIMIT ${n}))`);
    const availabilityHistory = await run(() => this.prisma.$executeRaw`
      DELETE FROM "EndpointAvailabilityDaily" WHERE "id" = ANY(ARRAY(
        SELECT "id" FROM "EndpointAvailabilityDaily" WHERE "day" < (${sec}::timestamptz AT TIME ZONE 'UTC')::date
        ORDER BY "day" LIMIT ${n}))`);

    // ── Inventory snapshots (0.285, §292): the same 400 days ──────────────────
    // A snapshot taken before the window goes with its members (ON DELETE
    // CASCADE) when a newer snapshot of the same customer exists, so every
    // customer keeps its newest at any age (the next snapshot's changes are
    // measured from it). 0232's guards refuse any other delete: under the flag,
    // only past 400 days and not the newest; a member only with its snapshot.
    const inventorySnapshots = await run(() => this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT set_config('rem0te.security_prune', 'on', true)`;
      return tx.$executeRaw`
        DELETE FROM "InventorySnapshot" WHERE "id" = ANY(ARRAY(
          SELECT s."id" FROM "InventorySnapshot" s
          WHERE s."takenAt" < (${sec}::timestamptz AT TIME ZONE 'UTC')
            AND EXISTS (SELECT 1 FROM "InventorySnapshot" x WHERE x."customerId" = s."customerId" AND x."takenAt" > s."takenAt")
          ORDER BY s."takenAt" LIMIT ${n}))`;
    }));

    return {
      commands, diagnostics, changes, alerts, alertEvents, sessionEventsTrimmed, launcherTokens, connectionGrants, privileged, patchHistory, availabilityHistory,
      securityFindingEvents, securityScores, securityWebhookDeliveries, securityWebhookResends,
      securityKevExposure, securityBandChanges, securityPolicyDrift, securityRemediationRequests, inventorySnapshots,
    };
  }

  // ── Status (Administration → System status) ─────────────────────────────────────

  /** Real counts, cached for a minute: count(*) over the audit log is not free. */
  async status(fresh = false) {
    if (!fresh && this.statusCache && Date.now() - this.statusCache.at < STATUS_CACHE_MS) return this.statusCache.data;
    const m = metricConfig(process.env);
    const tables = [];
    for (const t of RETENTION_TABLES) tables.push({ ...t, ...(await this.countOf(t)), windowDays: this.windowDays(t, m) });
    const data = {
      generatedAt: new Date().toISOString(),
      sweep: {
        enabled: this.enabled, everySeconds: this.cfg.sweepSeconds, batch: this.cfg.batch, batches: this.cfg.batches,
        perPassCap: perPassCap(this.cfg), lastPass: this.last, lastError: this.lastError,
      },
      metricSweep: process.env.METRIC_SWEEP !== 'off',
      tables,
    };
    this.statusCache = { at: Date.now(), data };
    return data;
  }

  private windowDays(t: TableEntry, m: ReturnType<typeof metricConfig>): number | null {
    if (t.windowKey) return this.cfg[t.windowKey];
    if (t.fixedDays) return t.fixedDays;
    if (t.key === 'metricRaw') return Math.round((m.rawHours / 24) * 10) / 10;
    if (t.key === 'metricHourly' || t.key === 'metricDisk') return m.hourlyDays;
    return null;
  }

  // Table and column names come only from RETENTION_TABLES (constants), never from a request.
  private async countOf(t: TableEntry): Promise<{ rows: number; oldest: string | null; oldestNote?: string }> {
    const where = t.key === 'sessionEvents' ? 'WHERE "metadata" IS NOT NULL' : '';
    const table = Prisma.raw(`"${t.table}"`), col = Prisma.raw(`"${t.timeColumn}"`);
    const [r] = await this.prisma.$queryRaw<{ n: bigint; oldest: Date | null }[]>`
      SELECT count(*)::bigint AS n, (SELECT min(${col}) FROM ${table} ${Prisma.raw(where)}) AS oldest FROM ${table}`;
    return {
      rows: Number(r?.n ?? 0),
      oldest: r?.oldest ? new Date(r.oldest).toISOString() : null,
      ...(where ? { oldestNote: 'oldest event that still has its detail' } : {}),
    };
  }
}
