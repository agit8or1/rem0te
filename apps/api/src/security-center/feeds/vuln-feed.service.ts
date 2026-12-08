import { BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../../audit/audit.service';
import type { ActorContext } from '../../rbac/access-control.service';
import { assertFresh } from '../../security-controls/review';
import { activePause } from '../../containment/pause';
import {
  FEEDS, FEED_LABEL, FEED_STATE_LABEL, CVE_RE, epssBatches, feedDue, feedState, parseEpss, parseKev, vulnFeedSweepEnabled,
  type EpssFacts, type Feed, type FeedState, type KevFacts,
} from '../vulnerabilities';
import { FEED_HOST_OF, fetchEpss, fetchKev } from './client';
import { SecurityKevExposureService } from '../security-kev-exposure.service';

/** Distinct CVEs read from the computers' stored scans for one EPSS pass, at most. */
export const EPSS_CANDIDATES_MAX = 5_000;

const SetBody = z.object({ enabled: z.boolean() }).strict();
const day = (s: string) => new Date(`${s}T00:00:00.000Z`);
const ymd = (d: Date | null) => (d ? d.toISOString().slice(0, 10) : null);

/** What each feed sends, said on the settings card before anyone switches it on. */
export const FEED_SENDS: Readonly<Record<Feed, string>> = {
  kev: 'Nothing about this server or its devices: one fixed download of the whole catalogue, once a day.',
  epss: 'The CVE ids Windows Update named on this server\'s computers (no computer, customer or count), at most 35 to a request, once a day.',
};

export interface FeedView {
  feed: Feed; label: string; host: string; sends: string;
  enabled: boolean; state: FeedState; stateLabel: string;
  lastAttemptAt: string | null; lastSuccessAt: string | null; lastResult: string | null;
  ageHours: number | null; rows: number; dropped: number; sourceVersion: string | null;
}

/**
 * The vulnerability feeds (0.125, sec.vulnerabilities, §118;
 * docs/vulnerabilities.md): CISA KEV and FIRST EPSS.
 *
 * Owner decision D2: **off until a Platform Admin switches a feed on.** The
 * two settings rows are made off by migration 0116 and only setEnabled
 * changes them. Switching one on asks to confirm it is you (security.feeds,
 * §62, default off); switching it off never asks. Both are audited
 * (VULN_FEED_CHANGED) in the same transaction as the conditional write.
 *
 * Nothing is fetched except from the sweep (VULN_FEED_SWEEP=off stops it):
 * with no feed on it reads one table and returns; under a global
 * `integration` containment pause it records PAUSED and fetches nothing.
 * Each feed is fetched at most once a day (an hour after a failure), KEV as
 * one bounded GET, EPSS as at most EPSS_MAX_REQUESTS bounded GETs. Every row
 * is parsed strictly (vulnerabilities.ts parseKev / parseEpss) and a bad row
 * is dropped and counted. Only this service writes VulnFeedSetting, VulnKev
 * and VulnEpss.
 */
@Injectable()
export class VulnFeedService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('VulnFeeds');
  private timer: ReturnType<typeof setInterval> | null = null;
  private first: ReturnType<typeof setTimeout> | null = null;
  private busy = false;

  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService, private readonly kevExposure: SecurityKevExposureService) {}

  onModuleInit() {
    if (!vulnFeedSweepEnabled(process.env)) return;
    const every = Math.max(2, Number(process.env.VULN_FEED_SWEEP_SECONDS) || 3600) * 1000;
    this.first = setTimeout(() => { void this.sweep(); }, Math.min(60_000, every));
    this.timer = setInterval(() => { void this.sweep(); }, every);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); if (this.first) clearTimeout(this.first); }

  // ── Settings (Platform Admin) ──────────────────────────────────────────────

  private view(r: Prisma.VulnFeedSettingGetPayload<object>, now: number): FeedView {
    const feed = r.feed as Feed;
    const state = feedState({ enabled: r.enabled, lastSuccessAt: r.lastSuccessAt?.getTime() ?? null }, now);
    return {
      feed, label: FEED_LABEL[feed], host: FEED_HOST_OF[feed], sends: FEED_SENDS[feed],
      enabled: r.enabled, state, stateLabel: FEED_STATE_LABEL[state],
      lastAttemptAt: r.lastAttemptAt?.toISOString() ?? null, lastSuccessAt: r.lastSuccessAt?.toISOString() ?? null, lastResult: r.lastResult,
      ageHours: r.lastSuccessAt ? Math.max(0, Math.floor((now - r.lastSuccessAt.getTime()) / 3_600_000)) : null,
      rows: r.rows, dropped: r.dropped, sourceVersion: r.sourceVersion,
    };
  }

  private async rows() {
    const rows = await this.prisma.vulnFeedSetting.findMany();
    return FEEDS.map((f) => rows.find((r) => r.feed === f)).filter((r): r is NonNullable<typeof r> => !!r);
  }

  /** Every feed's state, for the settings card and the Vulnerabilities page. Reads only. */
  async views(now = Date.now()): Promise<FeedView[]> {
    return (await this.rows()).map((r) => this.view(r, now));
  }

  async settings(actor: ActorContext) {
    if (!actor.isPlatformAdmin) throw new ForbiddenException('Platform Admin only');
    return { feeds: await this.views(), sweep: { enabled: vulnFeedSweepEnabled(process.env) } };
  }

  /**
   * Switch one feed on or off. On asks to confirm it is you (security.feeds);
   * off never does. A conditional write from the value read, with its audit
   * row in the same transaction; no change is no write and no audit.
   */
  async setEnabled(actor: ActorContext, feedRaw: string, body: unknown, freshMethod: string | null) {
    if (!actor.isPlatformAdmin) throw new ForbiddenException('Platform Admin only');
    const feed = (FEEDS as readonly string[]).includes(feedRaw) ? feedRaw as Feed : null;
    if (!feed) throw new BadRequestException({ code: 'UNKNOWN_FEED', message: `There is no vulnerability feed called "${String(feedRaw).slice(0, 20)}".` });
    const d = SetBody.safeParse(body ?? {});
    if (!d.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'Send { "enabled": true } or { "enabled": false }.' });
    const cur = await this.prisma.vulnFeedSetting.findUnique({ where: { feed } });
    if (!cur) throw new NotFoundException('Feed not found');
    const enabled = d.data.enabled;
    if (cur.enabled === enabled) return this.view(cur, Date.now());
    if (enabled) {
      assertFresh(freshMethod, { action: 'security.feeds', message: `Switching on ${FEED_LABEL[feed]} makes this server fetch it from ${FEED_HOST_OF[feed]} every day. Confirm it is you.` });
    }
    const now = new Date();
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.vulnFeedSetting.updateMany({
        where: { feed, enabled: cur.enabled },
        // Switched on: due at the next sweep. Switched off: its rows stay, unused, until it is switched on and fetched again.
        data: { enabled, updatedById: actor.userId, updatedAt: now, ...(enabled ? { lastAttemptAt: null, lastResult: null } : {}) },
      });
      if (!u.count) throw new ConflictException({ code: 'VULN_FEED_CHANGED', message: 'The feed changed while you were editing it. Reload and try again.' });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'VULN_FEED_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: actor.tenantId ?? undefined,
          resource: 'vuln_feed', resourceId: feed,
          meta: { feed, before: cur.enabled, after: enabled },
        }),
      });
    });
    const row = await this.prisma.vulnFeedSetting.findUniqueOrThrow({ where: { feed } });
    return this.view(row, now.getTime());
  }

  // ── What the pages read ───────────────────────────────────────────────────

  /** KEV and EPSS facts for these CVEs, only from a feed that is on (an off feed's rows are never read). */
  async factsFor(cves: readonly string[], views: readonly FeedView[]): Promise<{ kev: Map<string, KevFacts>; epss: Map<string, EpssFacts> }> {
    const on = (f: Feed) => views.some((v) => v.feed === f && v.enabled);
    const ids = cves.filter((c) => CVE_RE.test(c));
    const [kev, epss] = await Promise.all([
      on('kev') && ids.length ? this.prisma.vulnKev.findMany({ where: { cveId: { in: ids } } }) : Promise.resolve([]),
      on('epss') && ids.length ? this.prisma.vulnEpss.findMany({ where: { cveId: { in: ids } } }) : Promise.resolve([]),
    ]);
    return {
      kev: new Map(kev.map((k) => [k.cveId, { dateAdded: ymd(k.dateAdded)!, dueDate: ymd(k.dueDate), ransomware: k.ransomware }])),
      epss: new Map(epss.map((e) => [e.cveId, { score: e.score, percentile: e.percentile, scoreDate: ymd(e.scoreDate) }])),
    };
  }

  /** The KEV ids, for a "KEV only" filter (only when the feed is on). */
  async kevIds(views: readonly FeedView[]): Promise<Set<string> | null> {
    if (!views.some((v) => v.feed === 'kev' && v.enabled)) return null;
    return new Set((await this.prisma.vulnKev.findMany({ select: { cveId: true } })).map((r) => r.cveId));
  }

  // ── The sweep ─────────────────────────────────────────────────────────────

  async sweep(now = Date.now()) {
    if (this.busy) return;
    this.busy = true;
    try { await this.tick(now); } catch (e) { this.logger.error(`vulnerability feed sweep: ${(e as Error).message}`); } finally { this.busy = false; }
  }

  private async tick(now: number) {
    const due = (await this.rows()).filter((r) => feedDue({ enabled: r.enabled, lastAttemptAt: r.lastAttemptAt?.getTime() ?? null, lastResult: r.lastResult }, now));
    if (!due.length) return;
    // A global integration pause stops every outbound feed request (§16).
    const pause = await activePause(this.prisma, 'integration', null);
    if (pause) {
      await this.prisma.vulnFeedSetting.updateMany({ where: { feed: { in: due.map((r) => r.feed) }, enabled: true }, data: { lastResult: 'PAUSED' } });
      return;
    }
    for (const r of due) {
      if (r.feed === 'kev') await this.fetchKevNow(new Date(now));
      else if (r.feed === 'epss') await this.fetchEpssNow(new Date(now));
    }
  }

  private async record(feed: Feed, at: Date, result: string, ok: { rows: number; dropped: number; version: string | null } | null) {
    await this.prisma.vulnFeedSetting.updateMany({
      where: { feed, enabled: true },
      data: { lastAttemptAt: at, lastResult: result, ...(ok ? { lastSuccessAt: at, rows: ok.rows, dropped: Math.min(ok.dropped, 1_000_000), sourceVersion: ok.version } : {}) },
    });
  }

  private async fetchKevNow(at: Date) {
    const r = await fetchKev();
    if (!r.ok) return this.record('kev', at, r.code, null);
    const p = parseKev(r.json);
    if (!p.ok) return this.record('kev', at, p.code, null);
    // 0.137 (§129): what the catalogue and the feed were before, so the KEV exposure history can be asked about what moved.
    const [beforeSetting, beforeRows] = await Promise.all([
      this.prisma.vulnFeedSetting.findUnique({ where: { feed: 'kev' }, select: { enabled: true, lastSuccessAt: true } }),
      this.prisma.vulnKev.findMany({ select: { cveId: true } }),
    ]);
    const wasFresh = !!beforeSetting && feedState({ enabled: beforeSetting.enabled, lastSuccessAt: beforeSetting.lastSuccessAt?.getTime() ?? null }, at.getTime()) === 'fresh';
    // The catalogue is replaced whole: an entry CISA removed goes with it.
    await this.prisma.$transaction([
      this.prisma.vulnKev.deleteMany({}),
      this.prisma.vulnKev.createMany({ data: p.rows.map((k) => ({ cveId: k.cveId, dateAdded: day(k.dateAdded), dueDate: day(k.dueDate), ransomware: k.ransomware, fetchedAt: at })) }),
    ]);
    await this.record('kev', at, 'OK', { rows: p.rows.length, dropped: p.dropped, version: p.version });
    // 0.137 (sec.kev-exposure-on-scan, §129): exposure that began or ended with this refresh, now rather than at the
    // next score-sweep visit, for a bounded set of computers; the rest wait for the sweep. Never throws; counts only.
    const k = await this.kevExposure.afterKevRefresh({ before: beforeRows.map((r) => r.cveId), after: p.rows.map((r) => r.cveId), wasFresh });
    if (k.recorded || k.failed || k.deferred) {
      this.logger.log(`KEV refresh: ${k.recorded} exposure change${k.recorded === 1 ? '' : 's'} recorded on ${k.computers} computer${k.computers === 1 ? '' : 's'}${k.failed ? `, ${k.failed} failed` : ''}${k.deferred ? ', the rest left to the score sweep' : ''}`);
    }
  }

  /** The CVEs the computers' stored scans name: those with no EPSS row first, then the oldest. */
  private async candidates(): Promise<string[]> {
    const raw = await this.prisma.$queryRaw<{ cve: string }[]>(Prisma.sql`
      SELECT DISTINCT c AS cve
      FROM "EndpointInventory" i
      JOIN "Endpoint" e ON e."id" = i."endpointId" AND e."status" = 'ACTIVE'
      CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(i."pendingUpdates") = 'array' THEN i."pendingUpdates" ELSE '[]'::jsonb END) u
      CROSS JOIN LATERAL jsonb_array_elements_text(CASE WHEN jsonb_typeof(u->'cves') = 'array' THEN u->'cves' ELSE '[]'::jsonb END) c
      LIMIT ${EPSS_CANDIDATES_MAX}`);
    const ids = raw.map((x) => x.cve).filter((c) => CVE_RE.test(c));
    const have = new Map((await this.prisma.vulnEpss.findMany({ where: { cveId: { in: ids } }, select: { cveId: true, fetchedAt: true } })).map((e) => [e.cveId, e.fetchedAt.getTime()]));
    return ids.sort((a, b) => (have.get(a) ?? -1) - (have.get(b) ?? -1) || a.localeCompare(b));
  }

  private async fetchEpssNow(at: Date) {
    const batches = epssBatches(await this.candidates());
    let dropped = 0, failed: string | null = null, version: string | null = null;
    for (const ids of batches) {
      const r = await fetchEpss(ids);
      if (!r.ok) { failed = r.code; break; }
      const p = parseEpss(r.json, new Set(ids));
      if (!p.ok) { failed = p.code; break; }
      dropped += p.dropped;
      version = p.version ?? version;
      if (p.rows.length) {
        await this.prisma.$transaction(p.rows.map((e) => this.prisma.vulnEpss.upsert({
          where: { cveId: e.cveId },
          create: { cveId: e.cveId, score: e.score, percentile: e.percentile, scoreDate: e.scoreDate ? day(e.scoreDate) : null, fetchedAt: at },
          update: { score: e.score, percentile: e.percentile, scoreDate: e.scoreDate ? day(e.scoreDate) : null, fetchedAt: at },
        })));
      }
    }
    if (failed) return this.record('epss', at, failed, null);
    await this.record('epss', at, 'OK', { rows: await this.prisma.vulnEpss.count(), dropped, version });
  }
}
