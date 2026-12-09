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
  type CvssFacts, type EpssFacts, type Feed, type FeedState, type KevFacts,
} from '../vulnerabilities';
import { NVD_CANDIDATES_MAX, nvdDue, parseNvd } from '../vuln-cvss';
import { parseMsrcDoc, parseMsrcUpdates, type Family, type MsrcRow } from '../vuln-msrc';
import { APPS_CANDIDATE_ROWS_MAX, APPS_KEYS_MAX, appKey, appPlatform, appsDue, parseAppCves, parseAppKey, type AppAnswer } from '../vuln-apps';
import {
  OSV_CANDIDATES_MAX, decideDistro, distroDue, distroEcosystem, distroPackage, parseDistroKey, parseOsv,
  type DistroAnswer, type DistroVerdictState,
} from '../vuln-distro';
import { FEED_HOST_OF, fetchEpss, fetchKev, fetchMsrcDoc, fetchMsrcUpdates, fetchNvd, fetchNvdApps, fetchOsv, nvdKeyedPaceMs, nvdPaceMs } from './client';
import { NvdKeyService } from './nvd-key.service';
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
  nvd: 'The CVE ids Windows Update or a build match named on this server\'s computers (no computer, customer or count), one id to a request, paced under the NVD\'s public rate, at most 100 a pass.',
  msrc: 'Nothing about this server or its devices: the list of monthly Security Update Guide documents, then the newest six documents, once a day.',
  apps: 'The vendor, product and version guessed for each third-party program your computers reported (never a computer, customer, hostname or count, and never Microsoft\'s programs), one product to a request, paced under the NVD\'s rate, at most 50 a pass (500 with an NVD API key).',
  osv: 'For each Debian, Ubuntu, AlmaLinux or Rocky Linux package behind a third-party possible match: the distribution release, the package name and its full installed version (never a computer, customer, hostname or count), two requests a package, at most 100 packages a pass. Needs the third-party application feed on.',
};

export interface FeedView {
  feed: Feed; label: string; host: string; sends: string;
  enabled: boolean; state: FeedState; stateLabel: string;
  lastAttemptAt: string | null; lastSuccessAt: string | null; lastResult: string | null;
  ageHours: number | null; rows: number; dropped: number; sourceVersion: string | null;
}

/**
 * The vulnerability feeds (0.125, sec.vulnerabilities, §118;
 * docs/vulnerabilities.md): CISA KEV and FIRST EPSS; from 0.143 (§135) also
 * the NVD's CVSS scores and the Microsoft Security Update Guide's Windows
 * builds, under exactly the same rules.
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

  constructor(
    private readonly prisma: PrismaService, private readonly audit: AuditService, private readonly kevExposure: SecurityKevExposureService,
    private readonly nvdKey: NvdKeyService,
  ) {}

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
    // 0.147 (§139): whether an NVD API key is saved, and its last four characters; never the key.
    return { feeds: await this.views(), sweep: { enabled: vulnFeedSweepEnabled(process.env) }, nvdKey: await this.nvdKey.view() };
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
      // 0.148 (§140): the third-party feed sends the names of the products the fleet runs, so it has its own confirmation key.
      if (feed === 'apps') assertFresh(freshMethod, { action: 'security.appfeed', message: `Switching on ${FEED_LABEL[feed]} makes this server send ${FEED_HOST_OF[feed]} the products and versions your computers run. Confirm it is you.` });
      // 0.157 (§149): the distribution advisory feed sends Linux package names and versions, so it has its own key too.
      else if (feed === 'osv') assertFresh(freshMethod, { action: 'security.osvfeed', message: `Switching on ${FEED_LABEL[feed]} makes this server send ${FEED_HOST_OF[feed]} the Linux packages and versions your computers run. Confirm it is you.` });
      else assertFresh(freshMethod, { action: 'security.feeds', message: `Switching on ${FEED_LABEL[feed]} makes this server fetch it from ${FEED_HOST_OF[feed]} every day. Confirm it is you.` });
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

  /** KEV, EPSS and (0.143) CVSS facts for these CVEs, only from a feed that is on (an off feed's rows are never read). */
  async factsFor(cves: readonly string[], views: readonly FeedView[]): Promise<{ kev: Map<string, KevFacts>; epss: Map<string, EpssFacts>; cvss: Map<string, CvssFacts> }> {
    const on = (f: Feed) => views.some((v) => v.feed === f && v.enabled);
    const ids = cves.filter((c) => CVE_RE.test(c));
    const [kev, epss, cvss] = await Promise.all([
      on('kev') && ids.length ? this.prisma.vulnKev.findMany({ where: { cveId: { in: ids } } }) : Promise.resolve([]),
      on('epss') && ids.length ? this.prisma.vulnEpss.findMany({ where: { cveId: { in: ids } } }) : Promise.resolve([]),
      on('nvd') && ids.length ? this.prisma.vulnCvss.findMany({ where: { cveId: { in: ids }, score: { not: null } } }) : Promise.resolve([] as Prisma.VulnCvssGetPayload<object>[]),
    ]);
    return {
      kev: new Map(kev.map((k) => [k.cveId, { dateAdded: ymd(k.dateAdded)!, dueDate: ymd(k.dueDate), ransomware: k.ransomware }])),
      epss: new Map(epss.map((e) => [e.cveId, { score: e.score, percentile: e.percentile, scoreDate: ymd(e.scoreDate) }])),
      cvss: new Map(cvss.filter((c) => c.score !== null && c.version && c.severity).map((c) => [c.cveId, { score: c.score!, version: c.version!, severity: c.severity! }])),
    };
  }

  /**
   * 0.143 (sec.vuln-msrc-builds): the stored Security Update Guide rows for
   * these Windows build numbers, only when the msrc feed is on (an off
   * feed's rows are never read). Whether they are current is the caller's
   * (vuln-msrc.ts buildExposure takes the feed's state).
   */
  async msrcRowsFor(builds: readonly string[], views: readonly FeedView[]): Promise<Map<string, MsrcRow[]>> {
    const out = new Map<string, MsrcRow[]>();
    const ids = [...new Set(builds.filter((b) => /^[1-9][0-9]{3,4}$/.test(b)))];
    if (!ids.length || !views.some((v) => v.feed === 'msrc' && v.enabled)) return out;
    const rows = await this.prisma.vulnMsrcFix.findMany({ where: { build: { in: ids } }, select: { cveId: true, build: true, family: true, fixedRevision: true, kb: true } });
    for (const r of rows) {
      const row: MsrcRow = { cveId: r.cveId, build: r.build, family: r.family as Family, fixedRevision: r.fixedRevision, kb: r.kb };
      const l = out.get(r.build);
      if (l) l.push(row); else out.set(r.build, [row]);
    }
    return out;
  }

  /**
   * 0.148 (sec.vuln-third-party, §140): the stored NVD answers for these
   * guessed products, only when the apps feed is on (an off feed's rows are
   * never read). Whether they are current is the caller's (vuln-apps.ts
   * deviceAppExposure takes the feed's state).
   */
  async appAnswersFor(keys: readonly string[], views: readonly FeedView[]): Promise<Map<string, AppAnswer>> {
    const out = new Map<string, AppAnswer>();
    const ids = [...new Set(keys.filter((k) => parseAppKey(k) !== null))];
    if (!ids.length || !views.some((v) => v.feed === 'apps' && v.enabled)) return out;
    for (let i = 0; i < ids.length; i += 5_000) {
      const rows = await this.prisma.vulnAppQuery.findMany({ where: { key: { in: ids.slice(i, i + 5_000) } }, select: { key: true, ok: true, total: true, truncated: true, fetchedAt: true, matches: { select: { cveId: true } } } });
      for (const r of rows) out.set(r.key, { ok: r.ok, total: r.total, truncated: r.truncated, fetchedAt: r.fetchedAt.getTime(), cves: r.matches.map((m) => m.cveId).filter((c) => CVE_RE.test(c)).sort((a, b) => b.localeCompare(a, 'en', { numeric: true })) });
    }
    return out;
  }

  /**
   * 0.157 (sec.vuln-third-party-backports, §149): the stored distribution
   * answers for these Linux packages (`ecosystem|name|version`), only when
   * the osv feed is on (an off feed's rows are never read). Whether they are
   * current is the caller's (vuln-distro.ts applyDistro takes the feed's state).
   */
  async distroAnswersFor(keys: readonly string[], views: readonly FeedView[]): Promise<Map<string, DistroAnswer>> {
    const out = new Map<string, DistroAnswer>();
    const ids = [...new Set(keys.filter((k) => parseDistroKey(k) !== null))];
    if (!ids.length || !views.some((v) => v.feed === 'osv' && v.enabled)) return out;
    for (let i = 0; i < ids.length; i += 5_000) {
      const rows = await this.prisma.vulnDistroQuery.findMany({ where: { key: { in: ids.slice(i, i + 5_000) } }, select: { key: true, ok: true, fetchedAt: true, verdicts: { select: { cveId: true, state: true, advisory: true } } } });
      for (const r of rows) {
        out.set(r.key, {
          ok: r.ok, fetchedAt: r.fetchedAt.getTime(),
          verdicts: new Map(r.verdicts.filter((v) => CVE_RE.test(v.cveId) && (v.state === 'affected' || v.state === 'fixed')).map((v) => [v.cveId, { state: v.state as DistroVerdictState, advisory: v.advisory }])),
        });
      }
    }
    return out;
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
    // 0.143: the guide before the NVD, so the CVEs a newly stored month names for the fleet's builds are scored in the same pass.
    // 0.148: the third-party products last; they share the NVD's rate, so they wait for the CVSS pass.
    // 0.157: the distribution advisories after them, so a product the NVD just answered is checked in the same pass.
    const order: Record<string, number> = { kev: 0, epss: 1, msrc: 2, nvd: 3, apps: 4, osv: 5 };
    due.sort((a, b) => (order[a.feed] ?? 9) - (order[b.feed] ?? 9));
    for (const r of due) {
      if (r.feed === 'kev') await this.fetchKevNow(new Date(now));
      else if (r.feed === 'epss') await this.fetchEpssNow(new Date(now));
      else if (r.feed === 'msrc') await this.fetchMsrcNow(new Date(now));
      else if (r.feed === 'nvd') await this.fetchNvdNow(new Date(now));
      else if (r.feed === 'apps') await this.fetchAppsNow(new Date(now));
      else if (r.feed === 'osv') await this.fetchOsvNow(new Date(now));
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

  // ── 0.143 (sec.vuln-cvss): the NVD, one CVE id to a request, paced ─────────

  /** The CVEs to score: those the stored scans name, then (msrc on) those the stored guide rows name for builds the computers report. */
  private async nvdCandidates(): Promise<string[]> {
    const scans = await this.candidates();
    const msrcOn = (await this.prisma.vulnFeedSetting.findUnique({ where: { feed: 'msrc' }, select: { enabled: true } }))?.enabled === true;
    const builds = msrcOn ? await this.prisma.$queryRaw<{ cve: string }[]>(Prisma.sql`
      SELECT DISTINCT f."cveId" AS cve
      FROM "VulnMsrcFix" f
      JOIN "EndpointInventory" i ON i."osBuild" = f."build"
      JOIN "Endpoint" e ON e."id" = i."endpointId" AND e."status" = 'ACTIVE'
      LIMIT ${NVD_CANDIDATES_MAX}`) : [];
    return [...new Set([...scans, ...builds.map((b) => b.cve)])].filter((c) => CVE_RE.test(c)).slice(0, NVD_CANDIDATES_MAX);
  }

  /**
   * Ask the NVD about the CVEs that are due (vuln-cvss.ts nvdDue: never
   * asked first, at most NVD_MAX_REQUESTS), one at a time, NVD_PACE_MS
   * apart. A refusal (403 or 429 when the rate is exceeded) stops the pass
   * and keeps what was stored. With more still due the result is PARTIAL,
   * and the sweep asks again after an hour rather than a day.
   *
   * 0.147 (§139): with an NVD API key (NvdKeyService.forSweep, opened here
   * and handed only to fetchNvd) the pace is NVD_KEYED_PACE_MS and the bound
   * NVD_KEYED_MAX_REQUESTS. A saved key this server cannot open stops the
   * pass (KEY_UNREADABLE) rather than quietly asking at the public rate.
   */
  private async fetchNvdNow(at: Date) {
    const k = await this.nvdKey.forSweep();
    if (k.kind === 'unreadable') return this.record('nvd', at, 'KEY_UNREADABLE', null);
    const apiKey = k.kind === 'key' ? k.key : null;
    const keyed = apiKey !== null;
    const ids = await this.nvdCandidates();
    const have = new Map((await this.prisma.vulnCvss.findMany({ where: { cveId: { in: ids } }, select: { cveId: true, fetchedAt: true, score: true } }))
      .map((c) => [c.cveId, { fetchedAt: c.fetchedAt.getTime(), scored: c.score !== null }]));
    const due = nvdDue(ids, have, at.getTime(), keyed);
    let dropped = 0, failed: string | null = null;
    for (let i = 0; i < due.length; i++) {
      if (i > 0) await new Promise((r) => setTimeout(r, keyed ? nvdKeyedPaceMs() : nvdPaceMs()));
      const id = due[i];
      const r = await fetchNvd(id, apiKey);
      if (!r.ok) { failed = r.code; break; }
      const p = parseNvd(r.json, id);
      if (!p.ok) { failed = p.code; break; }
      dropped += p.dropped;
      const data = p.row
        ? { found: true, score: p.row.score, version: p.row.version, severity: p.row.severity, vector: p.row.vector, source: p.row.source, fetchedAt: at }
        : { found: p.found, score: null, version: null, severity: null, vector: null, source: null, fetchedAt: at };
      await this.prisma.vulnCvss.upsert({ where: { cveId: id }, create: { cveId: id, ...data }, update: data });
      have.set(id, { fetchedAt: at.getTime(), scored: true });
    }
    if (failed) return this.record('nvd', at, failed, null);
    const left = nvdDue(ids, have, at.getTime(), keyed).length;
    await this.record('nvd', at, left ? 'PARTIAL' : 'OK', { rows: await this.prisma.vulnCvss.count({ where: { score: { not: null } } }), dropped, version: null });
  }

  // ── 0.143 (sec.vuln-msrc-builds): the Security Update Guide, by month ─────

  /**
   * The list of months, then each of the newest MSRC_MONTHS that is not
   * stored or was revised since, each replaced whole; months that fell out
   * of the newest six are deleted. The first failure stops the pass and
   * keeps what was stored.
   */
  private async fetchMsrcNow(at: Date) {
    const u = await fetchMsrcUpdates();
    if (!u.ok) return this.record('msrc', at, u.code, null);
    const list = parseMsrcUpdates(u.json);
    if (!list.ok) return this.record('msrc', at, list.code, null);
    const stored = new Map((await this.prisma.vulnMsrcDoc.findMany({ select: { docId: true, releasedAt: true } })).map((d) => [d.docId, d.releasedAt.getTime()]));
    let dropped = list.dropped;
    for (const ref of list.docs) {
      const have = stored.get(ref.id);
      if (have !== undefined && have >= ref.releasedAt) continue;
      const r = await fetchMsrcDoc(ref.id);
      if (!r.ok) return this.record('msrc', at, r.code, null);
      const p = parseMsrcDoc(r.json);
      if (!p.ok) return this.record('msrc', at, p.code, null);
      dropped += p.dropped;
      await this.prisma.$transaction(async (tx) => {
        await tx.vulnMsrcDoc.deleteMany({ where: { docId: ref.id } });
        await tx.vulnMsrcDoc.create({ data: { docId: ref.id, releasedAt: new Date(ref.releasedAt), fetchedAt: at, rows: p.rows.length } });
        for (let i = 0; i < p.rows.length; i += 5_000) {
          await tx.vulnMsrcFix.createMany({ data: p.rows.slice(i, i + 5_000).map((x) => ({ docId: ref.id, ...x })) });
        }
      }, { timeout: 120_000 });
    }
    await this.prisma.vulnMsrcDoc.deleteMany({ where: { docId: { notIn: list.docs.map((d) => d.id) } } });
    await this.record('msrc', at, 'OK', { rows: await this.prisma.vulnMsrcFix.count(), dropped, version: list.docs[0]?.id ?? null });
  }

  // ── 0.148 (sec.vuln-third-party, §140): the NVD, one guessed product to a request ──

  /**
   * The guessed products to ask about: every program the active computers'
   * stored inventories list, turned into `vendor:product:version` by
   * vuln-apps.ts appKey (Microsoft's skipped), once each, at most
   * APPS_KEYS_MAX. Only the program's name, version and publisher and the
   * platform are read; nothing about a computer leaves this function.
   */
  private async appCandidates(): Promise<string[]> {
    const raw = await this.prisma.$queryRaw<{ platform: string | null; name: string | null; version: string | null; publisher: string | null }[]>(Prisma.sql`
      SELECT DISTINCT e."platform" AS platform, s->>'name' AS name, s->>'version' AS version, s->>'publisher' AS publisher
      FROM "EndpointInventory" i
      JOIN "Endpoint" e ON e."id" = i."endpointId" AND e."status" = 'ACTIVE'
      CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(i."software") = 'array' THEN i."software" ELSE '[]'::jsonb END) s
      LIMIT ${APPS_CANDIDATE_ROWS_MAX}`);
    const keys = new Set<string>();
    for (const r of raw) {
      const plat = appPlatform(r.platform);
      if (!plat) continue;
      const k = appKey({ name: r.name, version: r.version, publisher: r.publisher }, plat);
      if (k.ok) keys.add(k.app.key);
      if (keys.size >= APPS_KEYS_MAX) break;
    }
    return [...keys];
  }

  /**
   * Ask the NVD about the products that are due (vuln-apps.ts appsDue: never
   * asked first, at most APPS_MAX_REQUESTS, or APPS_KEYED_MAX_REQUESTS with
   * an API key), one at a time, each request after the NVD's pace (the CVSS
   * pass may just have asked). A refused request (403 or 429 when the rate
   * is exceeded, a network failure) stops the pass and keeps what was
   * stored. An answer that is malformed or over the cap is about that one
   * product: it is stored as refused (asked again after a day) and the pass
   * goes on. With more still due the result is PARTIAL.
   */
  private async fetchAppsNow(at: Date) {
    const k = await this.nvdKey.forSweep();
    if (k.kind === 'unreadable') return this.record('apps', at, 'KEY_UNREADABLE', null);
    const apiKey = k.kind === 'key' ? k.key : null;
    const keyed = apiKey !== null;
    const keys = await this.appCandidates();
    const have = new Map<string, { fetchedAt: number; ok: boolean }>();
    for (let i = 0; i < keys.length; i += 5_000) {
      for (const q of await this.prisma.vulnAppQuery.findMany({ where: { key: { in: keys.slice(i, i + 5_000) } }, select: { key: true, fetchedAt: true, ok: true } })) {
        have.set(q.key, { fetchedAt: q.fetchedAt.getTime(), ok: q.ok });
      }
    }
    const due = appsDue(keys, have, at.getTime(), keyed);
    let dropped = 0, failed: string | null = null;
    for (const key of due) {
      await new Promise((r) => setTimeout(r, keyed ? nvdKeyedPaceMs() : nvdPaceMs()));
      const a = parseAppKey(key);
      if (!a) continue;
      const r = await fetchNvdApps(key, apiKey);
      if (!r.ok && r.code !== 'RESPONSE_TOO_LARGE' && r.code !== 'BAD_JSON') { failed = r.code; break; }
      const p = r.ok ? parseAppCves(r.json, a) : { ok: false as const, code: r.code };
      const base = { vendor: a.vendor, product: a.product, version: a.version, fetchedAt: at };
      const data = p.ok ? { ...base, ok: true, total: p.total, truncated: p.truncated } : { ...base, ok: false, total: 0, truncated: false };
      if (p.ok) dropped += p.dropped; else dropped++;
      await this.prisma.$transaction(async (tx) => {
        await tx.vulnAppMatch.deleteMany({ where: { key } });
        await tx.vulnAppQuery.upsert({ where: { key }, create: { key, ...data }, update: data });
        if (p.ok && p.cves.length) await tx.vulnAppMatch.createMany({ data: p.cves.map((cveId) => ({ key, cveId })) });
      });
      have.set(key, { fetchedAt: at.getTime(), ok: p.ok });
    }
    if (failed) return this.record('apps', at, failed, null);
    const left = appsDue(keys, have, at.getTime(), keyed).length;
    await this.record('apps', at, left ? 'PARTIAL' : 'OK', { rows: await this.prisma.vulnAppMatch.count(), dropped, version: null });
  }

  // ── 0.157 (sec.vuln-third-party-backports, §149): OSV.dev, one Linux package at a time ──

  /**
   * The Linux packages to ask about: for every program the active Linux
   * computers' stored inventories list, the package as its distribution
   * names it (vuln-distro.ts distroPackage: the release from the computer's
   * os-release name, the package name without `:arch`, the full installed
   * version), kept only when the NVD's stored answer for its guessed product
   * lists a possible CVE. Once each, at most OSV_CANDIDATES_MAX. Nothing about
   * a computer leaves this function: only the package and the product's CVEs.
   */
  private async osvCandidates(): Promise<{ key: string; appFetchedAt: number; cves: string[] }[]> {
    const raw = await this.prisma.$queryRaw<{ platform: string | null; caption: string | null; name: string | null; version: string | null; publisher: string | null }[]>(Prisma.sql`
      SELECT DISTINCT e."platform" AS platform, i."osCaption" AS caption, s->>'name' AS name, s->>'version' AS version, s->>'publisher' AS publisher
      FROM "EndpointInventory" i
      JOIN "Endpoint" e ON e."id" = i."endpointId" AND e."status" = 'ACTIVE'
      CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(i."software") = 'array' THEN i."software" ELSE '[]'::jsonb END) s
      LIMIT ${APPS_CANDIDATE_ROWS_MAX}`);
    const pkgOf = new Map<string, string>();
    for (const r of raw) {
      if (appPlatform(r.platform) !== 'linux') continue;
      const k = appKey({ name: r.name, version: r.version, publisher: r.publisher }, 'linux');
      const d = k.ok ? distroPackage(distroEcosystem(r.caption), r.name, r.version) : null;
      if (k.ok && d && !pkgOf.has(d.key)) pkgOf.set(d.key, k.app.key);
      if (pkgOf.size >= OSV_CANDIDATES_MAX) break;
    }
    const appKeys = [...new Set(pkgOf.values())];
    const answered = new Map<string, { fetchedAt: number; cves: string[] }>();
    for (let i = 0; i < appKeys.length; i += 5_000) {
      for (const q of await this.prisma.vulnAppQuery.findMany({ where: { key: { in: appKeys.slice(i, i + 5_000) }, ok: true }, select: { key: true, fetchedAt: true, matches: { select: { cveId: true } } } })) {
        const cves = q.matches.map((m) => m.cveId).filter((c) => CVE_RE.test(c));
        if (cves.length) answered.set(q.key, { fetchedAt: q.fetchedAt.getTime(), cves });
      }
    }
    return [...pkgOf].flatMap(([key, app]) => { const a = answered.get(app); return a ? [{ key, appFetchedAt: a.fetchedAt, cves: a.cves }] : []; });
  }

  /**
   * Ask OSV.dev about the packages that are due (vuln-distro.ts distroDue:
   * never asked first, at most OSV_MAX_PACKAGES), each twice: with the full
   * version (the advisories affecting it) and without (every advisory for the
   * package). It runs only with the third-party feed on, since its packages
   * are the ones behind that feed's possible matches. A refused request (a
   * network failure, a 4xx or 5xx) stops the pass and keeps what was stored;
   * a malformed or oversized answer is about that one package and is stored
   * as refused (no verdict, asked again after a day). The verdicts are
   * decideDistro's: affected, fixed, or none.
   */
  private async fetchOsvNow(at: Date) {
    const appsOn = (await this.prisma.vulnFeedSetting.findUnique({ where: { feed: 'apps' }, select: { enabled: true } }))?.enabled === true;
    if (!appsOn) return this.record('osv', at, 'NEEDS_APPS_FEED', null);
    const cands = await this.osvCandidates();
    const cvesOf = new Map(cands.map((c) => [c.key, c.cves]));
    const have = new Map<string, { fetchedAt: number; ok: boolean }>();
    for (let i = 0; i < cands.length; i += 5_000) {
      for (const q of await this.prisma.vulnDistroQuery.findMany({ where: { key: { in: cands.slice(i, i + 5_000).map((c) => c.key) } }, select: { key: true, fetchedAt: true, ok: true } })) {
        have.set(q.key, { fetchedAt: q.fetchedAt.getTime(), ok: q.ok });
      }
    }
    const due = distroDue(cands, have, at.getTime());
    let dropped = 0, failed: string | null = null;
    for (const key of due) {
      const p = parseDistroKey(key);
      if (!p) continue;
      const affecting = await fetchOsv(key, true);
      if (!affecting.ok && affecting.code !== 'RESPONSE_TOO_LARGE' && affecting.code !== 'BAD_JSON') { failed = affecting.code; break; }
      const all = affecting.ok ? await fetchOsv(key, false) : affecting;
      if (!all.ok && all.code !== 'RESPONSE_TOO_LARGE' && all.code !== 'BAD_JSON') { failed = all.code; break; }
      const pa = affecting.ok ? parseOsv(affecting.json, p) : null;
      const pl = all.ok ? parseOsv(all.json, p) : null;
      const kept = pa?.ok && pl?.ok ? { a: pa, l: pl } : null;
      const verdicts = kept ? decideDistro(cvesOf.get(key) ?? [], kept.a, kept.l) : [];
      if (kept) dropped += kept.a.dropped + kept.l.dropped; else dropped++;
      const data = { ecosystem: p.ecosystem, name: p.name, version: p.version, ok: !!kept, complete: !!kept && kept.a.complete, fetchedAt: at };
      await this.prisma.$transaction(async (tx) => {
        await tx.vulnDistroVerdict.deleteMany({ where: { key } });
        await tx.vulnDistroQuery.upsert({ where: { key }, create: { key, ...data }, update: data });
        if (verdicts.length) await tx.vulnDistroVerdict.createMany({ data: verdicts.map((v) => ({ key, cveId: v.cveId, state: v.state, advisory: v.advisory })) });
      });
      have.set(key, { fetchedAt: at.getTime(), ok: !!kept });
    }
    if (failed) return this.record('osv', at, failed, null);
    const left = distroDue(cands, have, at.getTime()).length;
    await this.record('osv', at, left ? 'PARTIAL' : 'OK', { rows: await this.prisma.vulnDistroVerdict.count(), dropped, version: null });
  }
}
