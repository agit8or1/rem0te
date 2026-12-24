import { ForbiddenException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { isWindows } from '../diagnostics-catalog/snapshot-schedule';
import { interpret } from '../diagnostics-catalog/interpret';
import { HEARTBEAT_STALE_MS } from '../common/connectivity';
import { servedAgentVersion } from '../common/served-version';
import { CONTROLS, FINDING_CONTROLS, effectiveStatus } from './controls';
import { assessedPlatform } from './posix-facts';
import { SecurityExceptionsService } from './security-exceptions.service';
import { SecurityPolicyDriftService } from './security-policy-drift.service';
import { SecurityExceptionRemindersService } from './security-exception-reminders.service';
import {
  SCORES_VERSION, healthScore, postureScore, scoreSweepConfig, scoreSweepEnabled, utcDay,
  type BackupFact, type Band, type HealthFacts, type PostureInput,
} from './scores';
import { bandChanges } from './band-changes';
import { SecurityKevExposureService } from './security-kev-exposure.service';
import { SecurityScoreWeightsService, type WeightsInForce } from './security-score-weights.service';
import { deviceExposure, feedState, type FeedState } from './vulnerabilities';
import { vulnFactor, type VulnFactor } from './score-factors';
import { BackupsService } from '../backups/backups.service';
import { assetState } from '../backups/state';
import { MonitoringAdminService } from '../monitoring/monitoring-admin.service';
import { PATCH_INVENTORY_SELECT } from '../patching/compliance';
import { factsOf } from '../linux-updates/linux-updates';
import { patchDayOf } from '../reports/period-history';

const DAY_MS = 86_400_000;
/** The daily rows returned with the live scores. */
export const HISTORY_DAYS = 90;

/**
 * The Security Posture and Endpoint Health scores (0.122, sec.scores, §115).
 *
 * Both are computed by scores.ts, which is pure; this service only reads the
 * facts it needs and stores one row a day.
 *
 *   GET /endpoints/:id/security-score  → forDevice: the live scores and the
 *                                        last 90 daily rows, under the same
 *                                        scope and visibility rule as the
 *                                        findings (computers:view)
 *   sweep (SCORE_SWEEP, every 10 min)  → snapshot today's row for up to 200
 *                                        assigned computers whose row is
 *                                        missing or more than six hours old,
 *                                        and (0.128) record each one's policy
 *                                        drift (SecurityPolicyDriftService);
 *                                        and first (0.133) send the exception
 *                                        expiry reminders that are due
 *                                        (SecurityExceptionRemindersService)
 *                                        and (0.136) each one's KEV exposure
 *                                        changes (SecurityKevExposureService)
 *
 * The only writer of EndpointScoreDaily. It upserts today's row (UTC) and
 * never another day's; migration 0114's trigger refuses any other day too.
 *
 * 0.134 (sec.webhooks-score-events, §126): the only writer of
 * SecurityScoreBandChange too. In the same transaction as the upsert it
 * compares the bands with the newest row it already stored for that computer
 * (band-changes.ts decides) and records one row per band that moved —
 * "not enough evidence" counting as a band of its own, a first row recording
 * nothing. The daily row is still overwritten in place; the band history is
 * what keeps the moves.
 * Nothing is audited per row (a daily row for every computer would bury the
 * audit log, as the findings would), and nothing here logs a score.
 */
@Injectable()
export class SecurityScoresService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('SecurityScores');
  private readonly cfg = scoreSweepConfig(process.env);
  private timer: ReturnType<typeof setInterval> | null = null;
  private first: ReturnType<typeof setTimeout> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly exceptions: SecurityExceptionsService,
    private readonly drift: SecurityPolicyDriftService,
    private readonly reminders: SecurityExceptionRemindersService,
    private readonly kev: SecurityKevExposureService,
    private readonly weights: SecurityScoreWeightsService,
    private readonly backups: BackupsService,
    private readonly alerts: MonitoringAdminService,
  ) {}

  onModuleInit() {
    // SCORE_SWEEP=off (exactly): this process writes no daily row. The live scores still work.
    if (!scoreSweepEnabled(process.env)) return;
    const every = this.cfg.sweepSeconds * 1000;
    this.first = setTimeout(() => { void this.sweep(); }, Math.min(60_000, every));
    this.timer = setInterval(() => { void this.sweep(); }, every);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); if (this.first) clearTimeout(this.first); }

  // ── Facts ─────────────────────────────────────────────────────────────────

  /** Everything both scores need for one computer, read from what the server already stores. */
  private async facts(endpointId: string, now: number): Promise<{ windows: boolean; assessed: boolean; customerId: string | null; lastSeenAt: Date | null; posture: PostureInput[]; vuln: VulnFactor; health: HealthFacts } | null> {
    const ep = await this.prisma.endpoint.findUnique({
      where: { id: endpointId },
      select: {
        platform: true, lastSeenAt: true, agentVersion: true, customerId: true,
        inventory: { select: { systemDiskFreeMb: true, systemDiskTotalMb: true, liveSampledAt: true, rebootRequired: true, updatesCheckedAt: true, patchScannedAt: true, monitorReport: true, monitorReportedAt: true, pendingUpdates: true } },
      },
    });
    if (!ep) return null;
    const windows = isWindows(ep.platform);
    // 0.126: macOS and Linux have controls too (sec.assessment-posix); each platform is scored on its own.
    const platform = assessedPlatform(ep.platform);
    const since = new Date(now - DAY_MS);
    const [rows, metrics, shutdown] = await Promise.all([
      platform ? this.prisma.endpointSecurityFinding.findMany({ where: { endpointId }, select: { id: true, endpointId: true, customerId: true, controlId: true, status: true, fingerprint: true, checkedAt: true } }) : Promise.resolve([] as { id: string; endpointId: string; customerId: string; controlId: string; status: string; fingerprint: string; checkedAt: Date }[]),
      this.prisma.endpointMetricSample.aggregate({ where: { endpointId, at: { gte: since } }, _avg: { cpu: true, memory: true }, _count: { _all: true }, _max: { at: true } }),
      windows ? this.prisma.diagnosticRun.findFirst({ where: { endpointId, key: 'unexpected_shutdowns', status: 'COMPLETED', completedAt: { not: null } }, orderBy: { completedAt: 'desc' }, select: { result: true, completedAt: true } }) : Promise.resolve(null),
    ]);

    const byId = new Map(rows.map((r) => [r.controlId, r]));
    // 0.124 (sec.exceptions): the exceptions that hold on this computer's current failures (exceptions.ts decides).
    const fails = rows.filter((r) => { const c = CONTROLS.find((x) => x.id === r.controlId); return !!c && c.platform === platform && effectiveStatus(c, r.status, r.checkedAt, now) === 'fail'; });
    const held = await this.exceptions.holdingFor(fails, now);
    // 0.267 (§270): the policy-only controls are never stored or scored.
    const posture: PostureInput[] = FINDING_CONTROLS.map((c) => {
      const r = byId.get(c.id);
      return {
        controlId: c.id, category: c.category, severity: c.severity, critical: c.critical, freshnessMs: c.freshnessMs,
        // A control of another platform (or a platform with none) is unsupported, which is not a failure.
        status: c.platform === platform ? (r?.status ?? null) : 'unsupported',
        checkedAt: r ? r.checkedAt.getTime() : null,
        // An exception that holds: counted apart, never as passing (scores.ts scoredStatus).
        excepted: !!r && held.has(r.id),
      };
    });

    const inv = ep.inventory;
    const disk = inv?.systemDiskTotalMb && inv.systemDiskFreeMb !== null && inv.systemDiskFreeMb !== undefined && inv.liveSampledAt
      ? { freePercent: (100 * inv.systemDiskFreeMb) / inv.systemDiskTotalMb, at: inv.liveSampledAt.getTime() } : null;
    const restartAt = [inv?.updatesCheckedAt, inv?.patchScannedAt].filter((d): d is Date => !!d).map((d) => d.getTime());
    const restart = windows && inv && typeof inv.rebootRequired === 'boolean' && restartAt.length ? { required: inv.rebootRequired, at: Math.max(...restartAt) } : null;
    let services: HealthFacts['services'] = null;
    if (windows && inv?.monitorReportedAt && inv.monitorReport && typeof inv.monitorReport === 'object') {
      const list = (inv.monitorReport as { services?: unknown }).services;
      if (Array.isArray(list)) {
        // A service a monitor watches, installed and not disabled: is it running?
        const watched = list.filter((s): s is { status: string; startType?: string } => !!s && typeof s === 'object' && typeof (s as { status?: unknown }).status === 'string')
          .filter((s) => s.status !== 'Missing' && s.startType !== 'Disabled');
        if (watched.length) services = { watched: watched.length, running: watched.filter((s) => s.status === 'Running').length, at: inv.monitorReportedAt.getTime() };
      }
    }
    let shutdowns: HealthFacts['shutdowns'] = null;
    if (shutdown?.completedAt) {
      const i = interpret('unexpected_shutdowns', shutdown.result, shutdown.completedAt.toISOString());
      if (i && (i.overall === 'healthy' || i.overall === 'warning' || i.overall === 'critical')) shutdowns = { state: i.overall, at: shutdown.completedAt.getTime() };
    }
    // 0.141 (sec.vuln-score): the KEV exposure factor, one more posture input when the KEV feed is on.
    const vuln = await this.vulnFactorOf(ep, now);
    if (vuln.input) posture.push(vuln.input);
    const served = servedAgentVersion();
    const health: HealthFacts = {
      windows,
      lastSeenAt: ep.lastSeenAt ? ep.lastSeenAt.getTime() : null,
      reportingMs: HEARTBEAT_STALE_MS,
      agentVersion: ep.agentVersion ?? null,
      servedVersion: served === 'unknown' ? null : served,
      disk,
      metrics: metrics._count._all > 0 && metrics._max.at
        ? { cpuAvg: metrics._avg.cpu ?? null, memoryAvg: metrics._avg.memory ?? null, samples: metrics._count._all, at: metrics._max.at.getTime() } : null,
      services,
      restart,
      shutdowns,
    };
    return { windows, assessed: platform !== null, customerId: ep.customerId, lastSeenAt: ep.lastSeenAt, posture, vuln, health };
  }

  /**
   * 0.141 (sec.vuln-score, §133): the KEV exposure factor (score-factors.ts
   * decides). The KEV feed's setting first: off is no factor at all, and an
   * off feed's rows are never read. Then the computer's exposure
   * (vulnerabilities.ts); only a fresh feed and a decided exposure read the
   * catalogue, and only for the CVEs that scan names.
   */
  private async vulnFactorOf(ep: { platform: string | null; agentVersion: string | null; inventory: { updatesCheckedAt: Date | null; pendingUpdates: unknown } | null }, now: number): Promise<VulnFactor> {
    const setting = await this.prisma.vulnFeedSetting.findUnique({ where: { feed: 'kev' }, select: { enabled: true, lastSuccessAt: true } });
    const feed: FeedState = setting ? feedState({ enabled: setting.enabled, lastSuccessAt: setting.lastSuccessAt?.getTime() ?? null }, now) : 'off';
    if (feed === 'off') return vulnFactor({ feed, exposure: { state: 'unknown', scannedAt: null }, kevCves: 0 });
    const exposure = deviceExposure({ platform: ep.platform, agentVersion: ep.agentVersion, scannedAt: ep.inventory?.updatesCheckedAt?.getTime() ?? null, pendingUpdates: ep.inventory?.pendingUpdates ?? null }, now);
    let kevCves = 0;
    if (feed === 'fresh' && exposure.state === 'exposed') {
      const named = exposure.cves.map((c) => c.cve);
      kevCves = named.length ? await this.prisma.vulnKev.count({ where: { cveId: { in: named } } }) : 0;
    }
    return vulnFactor({ feed, exposure, kevCves });
  }

  /**
   * 0.141 (sec.score-health-permissions, §133): the backups and open alerts
   * this reader may see on this computer, through the backups and monitoring
   * modules' own read rules (BackupsService.assetWhere,
   * MonitoringAdminService.alertWhere), asked as the reader. Either rule
   * refusing (no backups:view, no monitoring:alerts) leaves its input
   * undefined: not included for this reader, never a number. Never called
   * for a stored row.
   */
  private async readerFacts(actor: ActorContext, endpointId: string, customerId: string | null, lastSeenAt: Date | null, now: number): Promise<Pick<HealthFacts, 'backups' | 'alerts'>> {
    const out: Pick<HealthFacts, 'backups' | 'alerts'> = {};
    let assetWhere: ReturnType<BackupsService['assetWhere']> | null = null;
    try { assetWhere = this.backups.assetWhere(actor, customerId); } catch (e) { if (!(e instanceof ForbiddenException)) throw e; }
    if (assetWhere) {
      const assets = await this.prisma.backupProtectedAsset.findMany({
        where: { AND: [assetWhere, { endpointId }] }, take: 50,
        include: {
          objective: true, connection: { select: { lastSyncAt: true } },
          jobs: { orderBy: [{ startedAt: 'desc' }, { id: 'asc' }], take: 20 },
          recoveryPoints: { orderBy: [{ pointAt: 'desc' }, { id: 'asc' }], take: 5 },
          drills: { orderBy: [{ startedAt: 'desc' }, { id: 'asc' }], take: 10 },
        },
      });
      const biz = assets.length && customerId ? await this.prisma.backupObjective.findFirst({ where: { customerId, assetId: null } }) : null;
      out.backups = assets.map((a): BackupFact => {
        const st = assetState({ firstSeenAt: a.firstSeenAt, jobs: a.jobs, points: a.recoveryPoints, drills: a.drills, objective: a.objective, businessObjective: biz }, new Date(now));
        return { backup: st.backup, drill: st.drill, syncedAt: a.connection.lastSyncAt ? a.connection.lastSyncAt.getTime() : null };
      });
    }
    let alertWhere: ReturnType<MonitoringAdminService['alertWhere']> | null = null;
    try { alertWhere = this.alerts.alertWhere(actor, customerId); } catch (e) { if (!(e instanceof ForbiddenException)) throw e; }
    if (alertWhere) {
      if (!lastSeenAt) out.alerts = null;
      else {
        const g = await this.prisma.monitorAlert.groupBy({
          by: ['severity'], where: { AND: [alertWhere, { endpointId, state: { in: ['OPEN', 'ACKNOWLEDGED'] }, suppressed: false }] }, _count: { _all: true },
        });
        const n = (sev: string) => g.find((x) => x.severity === sev)?._count._all ?? 0;
        out.alerts = { critical: n('CRITICAL'), warning: n('WARNING'), info: n('INFO'), at: lastSeenAt.getTime() };
      }
    }
    return out;
  }

  /**
   * Both scores for one computer. `weights` are its customer's in force
   * (0.141), read here when not handed in. `reader` adds the reader-gated
   * health inputs to `health`; `storedHealth` is always without them, and is
   * what a daily row keeps, so a row can never carry a backup or an alert.
   */
  private async compute(endpointId: string, now: number, weights: WeightsInForce | null, reader: ActorContext | null) {
    const f = await this.facts(endpointId, now);
    if (!f) return null;
    const w = weights ?? await this.weights.inForce(f.customerId);
    const storedHealth = healthScore(f.health, now);
    const health = reader ? healthScore({ ...f.health, ...(await this.readerFacts(reader, endpointId, f.customerId, f.lastSeenAt, now)) }, now) : storedHealth;
    return {
      windows: f.windows, assessed: f.assessed, weights: w, vuln: f.vuln,
      posture: postureScore(f.posture, now, w.weights.categories, w.weights.criticalCap),
      health, storedHealth,
    };
  }

  // ── Read ──────────────────────────────────────────────────────────────────

  /**
   * One computer's scores, live, and its last 90 daily rows. The same scope
   * and visibility rule as its findings (SecurityFindingsService.forDevice).
   */
  async forDevice(actor: ActorContext, endpointId: string) {
    this.acl.assertCapability(actor, 'computers:view');
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.prisma.endpoint.findFirst({ where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] }, select: { id: true } });
    if (!ep) throw new NotFoundException('Computer not found');
    const now = Date.now();
    const [scores, history] = await Promise.all([
      this.compute(endpointId, now, null, actor),
      this.prisma.endpointScoreDaily.findMany({
        where: { endpointId, day: { gte: new Date(utcDay(now) - (HISTORY_DAYS - 1) * DAY_MS) } },
        orderBy: { day: 'asc' },
        select: { day: true, scoresVersion: true, postureScore: true, postureBand: true, postureCoverage: true, postureConfidence: true, healthScore: true, healthBand: true, healthCoverage: true, healthConfidence: true, postureExcepted: true, weightsDigest: true, computedAt: true, customerId: true },
      }),
    ]);
    if (!scores) throw new NotFoundException('Computer not found');
    // 0.141: what each history row's weights were. A row from before 0.141 has none: it was scored with the defaults.
    const known = history.length ? await this.weights.describeDigests(history[history.length - 1].customerId, history.map((h) => h.weightsDigest)) : new Map<string, { revision: number | null; isDefault: boolean }>();
    const iso = (ms: number | null) => (ms === null ? null : new Date(ms).toISOString());
    return {
      version: SCORES_VERSION,
      computedAt: new Date(now).toISOString(),
      supported: scores.assessed,
      posture: { ...scores.posture, oldestAt: iso(scores.posture.oldestAt) },
      health: { ...scores.health, oldestAt: iso(scores.health.oldestAt), inputs: scores.health.inputs.map((x) => ({ ...x, at: iso(x.at) })) },
      // 0.141 (sec.score-health-permissions): the health score a daily row keeps, without the reader-gated inputs.
      storedHealth: { score: scores.storedHealth.score, band: scores.storedHealth.band, label: scores.storedHealth.label, coverage: scores.storedHealth.coverage },
      // 0.141 (sec.score-weights): the weights the posture score was computed with.
      weights: SecurityScoreWeightsService.viewOf(scores.weights),
      // 0.141 (sec.vuln-score): the KEV exposure factor, or why it is not one.
      vulnerability: { state: scores.vuln.state, kevCves: scores.vuln.kevCves, detail: scores.vuln.detail },
      history: {
        days: HISTORY_DAYS,
        from: new Date(utcDay(now) - (HISTORY_DAYS - 1) * DAY_MS).toISOString(),
        to: new Date(utcDay(now) + DAY_MS).toISOString(),
        rows: history.map(({ customerId: _c, ...h }) => {
          const d = h.weightsDigest ? known.get(h.weightsDigest) : { revision: null, isDefault: true };
          return { ...h, day: h.day.toISOString().slice(0, 10), weights: d ? { revision: d.revision, isDefault: d.isDefault } : null };
        }),
      },
    };
  }

  // ── Daily snapshots ───────────────────────────────────────────────────────

  /**
   * Today's row for one computer: an upsert keyed on (endpointId, today).
   * Never another day's — the day is always today's, and 0114's trigger
   * refuses anything else.
   */
  async snapshot(endpointId: string, now = Date.now()): Promise<boolean> {
    const ep = await this.prisma.endpoint.findUnique({ where: { id: endpointId }, select: { tenantId: true, customerId: true } });
    // A pooled computer has no business to keep history for (§70).
    if (!ep?.tenantId || !ep.customerId) return false;
    // 0.141: the customer's weights in force, and never a reader: the row is the permission-free score.
    const s = await this.compute(endpointId, now, await this.weights.inForce(ep.customerId), null);
    if (!s) return false;
    const data = {
      tenantId: ep.tenantId, customerId: ep.customerId, scoresVersion: SCORES_VERSION,
      postureScore: s.posture.score, postureBand: s.posture.band, postureCoverage: s.posture.coverage, postureConfidence: s.posture.confidence,
      healthScore: s.storedHealth.score, healthBand: s.storedHealth.band, healthCoverage: s.storedHealth.coverage, healthConfidence: s.storedHealth.confidence,
      postureExcepted: s.posture.counts.excepted,
      weightsDigest: s.weights.digest,
      computedAt: new Date(now),
    };
    const day = new Date(utcDay(now));
    try {
      await this.prisma.$transaction(async (tx) => {
        // One snapshot of one computer at a time, so two sweepers never both record the same move.
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`score-band:${endpointId}`}))`;
        const previous = await tx.endpointScoreDaily.findFirst({ where: { endpointId }, orderBy: { day: 'desc' }, select: { postureBand: true, healthBand: true } });
        await tx.endpointScoreDaily.upsert({
          where: { endpointId_day: { endpointId, day } },
          create: { endpointId, day, ...data },
          update: data,
        });
        const moves = bandChanges(
          previous ? { postureBand: previous.postureBand as Band | null, healthBand: previous.healthBand as Band | null } : null,
          { postureBand: s.posture.band, healthBand: s.storedHealth.band },
        );
        for (const m of moves) {
          await tx.securityScoreBandChange.create({
            data: {
              id: randomBytes(16).toString('hex'), endpointId, tenantId: ep.tenantId!, customerId: ep.customerId!,
              score: m.score, fromBand: m.fromBand, toBand: m.toBand, scoresVersion: SCORES_VERSION, at: new Date(now),
            },
          });
        }
      });
      return true;
    } catch (e) {
      // Two sweepers on the same computer: the first one wrote today's row.
      if ((e as { code?: string })?.code === 'P2002') return false;
      throw e;
    }
  }

  /**
   * 0.284 (§291, rep.patch-compliance-history): today's patch-compliance row
   * for one computer, beside its score row and on the same visits, so a
   * period's compliance is answerable later. Upserted on (endpointId, today):
   * the row a past day keeps is that day's last reading. Unknown (no scan, a
   * stale scan, no patch evidence on the platform) is stored as unknown and is
   * never compliant (period-history.ts patchDayOf; 0231 CHECKs it).
   */
  async recordPatchDay(endpointId: string, now = Date.now()): Promise<boolean> {
    const ep = await this.prisma.endpoint.findUnique({
      where: { id: endpointId },
      select: { tenantId: true, customerId: true, platform: true, isOnline: true, lastSeenAt: true, inventory: { select: PATCH_INVENTORY_SELECT } },
    });
    if (!ep?.tenantId || !ep.customerId) return false;
    const linux = (ep.platform ?? '').toLowerCase().startsWith('linux');
    const [inv, groups] = linux ? await Promise.all([
      this.prisma.linuxUpdateInventory.findUnique({ where: { endpointId } }),
      this.prisma.linuxPackageUpdate.groupBy({ by: ['security'], where: { endpointId }, _count: { _all: true } }),
    ]) : [null, []];
    const n = (sec: boolean | null) => groups.find((g) => g.security === sec)?._count._all ?? 0;
    const d = patchDayOf({
      platform: ep.platform, isOnline: ep.isOnline, lastSeenAt: ep.lastSeenAt, windows: ep.inventory,
      linux: linux ? { facts: factsOf(inv), total: groups.reduce((a, g) => a + g._count._all, 0), security: n(true), unknownSecurity: n(null) } : null,
    }, new Date(now));
    const day = new Date(utcDay(now));
    const data = {
      tenantId: ep.tenantId, customerId: ep.customerId, state: d.state, detail: d.detail, source: d.source,
      pendingCount: d.pendingCount, pendingSecurity: d.pendingSecurity, scanAt: d.scanAt, scanAgeHours: d.scanAgeHours, computedAt: new Date(now),
    };
    // The customer is the one the computer had when the day was first written: a move mid-day never hands the old customer's day to the new one.
    const { tenantId: _t, customerId: _c, ...update } = data;
    await this.prisma.endpointPatchDaily.upsert({ where: { endpointId_day: { endpointId, day } }, create: { endpointId, day, ...data }, update });
    return true;
  }

  /** One bounded pass: up to `batch` assigned, active computers whose row for today is missing or older than `refreshHours`. */
  async sweep(now = Date.now()): Promise<{ written: number; failed: number } | null> {
    if (this.busy) return null;
    this.busy = true;
    try {
      // 0.124: end expired exceptions and one-computer exceptions whose evidence changed, before today's rows are written.
      await this.exceptions.reconcile(now);
      // 0.133 (sec.exception-reminders, §125): expiry reminders for the exceptions still open, after the expired ones ended. Never throws.
      await this.reminders.pass(now);
      const day = new Date(utcDay(now));
      const fresh = new Date(now - this.cfg.refreshHours * 3_600_000);
      const due = await this.prisma.endpoint.findMany({
        where: {
          tenantId: { not: null }, customerId: { not: null }, status: 'ACTIVE',
          scoreDaily: { none: { day, computedAt: { gt: fresh } } },
        },
        select: { id: true }, orderBy: { id: 'asc' }, take: this.cfg.batch,
      });
      let written = 0, failed = 0, drifted = 0, kevChanged = 0;
      for (const e of due) {
        try { if (await this.snapshot(e.id, now)) written++; } catch { failed++; }
        // 0.284 (§291): the day's patch-compliance row, on the same visit. A failure here costs only this row.
        try { await this.recordPatchDay(e.id, now); } catch { failed++; }
        // 0.128 (sec.policy-drift, §121): each policy's change on this computer, history only. A failure here costs only this pass's row.
        try { drifted += await this.drift.record(e.id, now); } catch { failed++; }
        // 0.136 (sec.webhooks-kev-events, §128): KEV exposure that began or ended, history only, only while the KEV feed is on and fresh.
        try { kevChanged += await this.kev.record(e.id, now); } catch { failed++; }
      }
      if (kevChanged) this.logger.log(`KEV exposure: ${kevChanged} change${kevChanged === 1 ? '' : 's'} recorded`);
      // 0.137 (sec.kev-exposure-on-scan, §129): what the prompt paths (after a scan, after a KEV refresh) recorded or left to this sweep. Counts only.
      const t = this.kev.drainTally();
      if (t.scanRecorded || t.scanFailed || t.refreshRecorded || t.refreshFailed || t.refreshDeferred) {
        this.logger.log(`KEV exposure since the last pass: ${t.scanRecorded} after scans, ${t.refreshRecorded} after KEV refreshes; ${t.scanFailed + t.refreshFailed} failed and ${t.refreshDeferred} refresh${t.refreshDeferred === 1 ? '' : 'es'} cut short, left to this sweep`);
      }
      if (drifted) this.logger.log(`policy drift: ${drifted} change${drifted === 1 ? '' : 's'} recorded`);
      if (written || failed) this.logger.log(`daily scores: ${written} written, ${failed} failed`);
      return { written, failed };
    } catch (e) {
      this.logger.warn(`score sweep failed: ${String(e)}`);
      return null;
    } finally {
      this.busy = false;
    }
  }
}
