import { Injectable } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { deviceExposure, feedState, type FeedState } from './vulnerabilities';
import { KEV_REFRESH_MAX_COMPUTERS, kevExposureChanges, kevHold, kevRefreshIds } from './kev-exposure';

type Db = PrismaService | Prisma.TransactionClient;

/** What happened to the prompt recordings since the score sweep last asked (counts only, never a computer or a CVE). */
export interface KevPromptTally { scanRecorded: number; scanFailed: number; refreshRecorded: number; refreshFailed: number; refreshDeferred: number }
const emptyTally = (): KevPromptTally => ({ scanRecorded: 0, scanFailed: 0, refreshRecorded: 0, refreshFailed: 0, refreshDeferred: 0 });

/**
 * KEV exposure history (0.136, sec.webhooks-kev-events, §128; 0.137,
 * sec.kev-exposure-on-scan, §129; docs/vulnerabilities.md).
 *
 * The only writer of SecurityKevExposureChange, and `record` its only
 * writing method. It is reached from exactly three places:
 *
 *   - SecurityScoresService.sweep, for each computer it visits (0.136: a
 *     computer is visited when its daily score row is missing or more than
 *     six hours old), so the score sweep's off switch stops that path;
 *   - `afterScan`, which EndpointInventoryService calls right after it
 *     stores a Windows Update scan (recordUpdateScan, and recordPatchPosture
 *     when the posture carried a scan), so a change is recorded within the
 *     scan's own request rather than hours later;
 *   - `afterKevRefresh`, which VulnFeedService calls after a successful KEV
 *     download, for at most KEV_REFRESH_MAX_COMPUTERS computers whose stored
 *     scan or history names a CVE that entered or left the catalogue
 *     (kevRefreshIds); the rest are left to the sweep.
 *
 * `afterScan` and `afterKevRefresh` never throw: a failure is counted
 * (`drainTally`, logged by the score sweep as counts) and left to the
 * sweep, so recording can never fail a scan's ingestion or a feed refresh.
 *
 * **Concurrency.** The three paths can reach one computer at once. `record`
 * decides a cheap hold first (feed off or not fresh, computer not decided)
 * and returns without locking; otherwise it takes a per-computer
 * transaction-level advisory lock and reads every input again under it
 * (the computer's scan, the feed setting, the catalogue rows, the history),
 * so a caller that read an older scan before another stored a newer one
 * decides from the newer one. Each row names the newest row of its chain as
 * `previousId`, and its time is after that row's. 0125's unique indexes and
 * chain trigger, and 0126's lock inside that trigger, refuse a second copy
 * of the same change from any writer; such a refusal records nothing.
 *
 * It reads the KEV feed's setting (never writes it), the computer's stored
 * Windows Update scan and, only when the feed is on and fresh and the scan
 * decided, the catalogue rows for the CVEs that scan names. kev-exposure.ts
 * decides; this service inserts. An off feed's rows are never read.
 *
 * **History only.** A row writes no audit entry, sends nothing and logs no
 * CVE or computer. The security webhook sweep reads the rows (§124, §128).
 */
@Injectable()
export class SecurityKevExposureService {
  private tally = emptyTally();

  constructor(private readonly prisma: PrismaService) {}

  /** The inputs of one decision, or null when held (nothing to decide). */
  private async inputs(db: Db, endpointId: string, now: number) {
    const ep = await db.endpoint.findUnique({
      where: { id: endpointId },
      select: { tenantId: true, customerId: true, platform: true, agentVersion: true, inventory: { select: { pendingUpdates: true, updatesCheckedAt: true } } },
    });
    // A pooled computer has no business to keep history for (§70).
    if (!ep?.tenantId || !ep.customerId) return null;
    const setting = await db.vulnFeedSetting.findUnique({ where: { feed: 'kev' }, select: { enabled: true, lastSuccessAt: true } });
    const feed: FeedState = setting ? feedState({ enabled: setting.enabled, lastSuccessAt: setting.lastSuccessAt?.getTime() ?? null }, now) : 'off';
    const scannedAt = ep.inventory?.updatesCheckedAt ?? null;
    const exposure = deviceExposure({ platform: ep.platform, agentVersion: ep.agentVersion, scannedAt: scannedAt?.getTime() ?? null, pendingUpdates: ep.inventory?.pendingUpdates ?? null }, now);
    // Held before anything else is read: the feed off or not fresh, or the computer not decided.
    if (kevHold(feed, exposure) || !scannedAt) return null;
    return { tenantId: ep.tenantId, customerId: ep.customerId, feed, exposure, scannedAt };
  }

  /** Record one computer's KEV exposure changes. Returns how many rows were written. */
  async record(endpointId: string, now = Date.now()): Promise<number> {
    // A cheap look first: a held computer takes no lock.
    if (!(await this.inputs(this.prisma, endpointId, now))) return 0;
    try {
      return await this.prisma.$transaction(async (tx) => {
        // One decision for one computer at a time, from any of the three paths.
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`kev-exposure:${endpointId}`}))`;
        // Everything again, under the lock: another path may have stored a newer scan or recorded a change meanwhile.
        const inp = await this.inputs(tx, endpointId, now);
        if (!inp) return 0;
        const { tenantId, customerId, feed, exposure, scannedAt } = inp;
        const named = exposure.cves.map((c) => c.cve);
        const kevRows = named.length
          ? await tx.vulnKev.findMany({ where: { cveId: { in: named } }, select: { cveId: true, dateAdded: true, dueDate: true, ransomware: true } })
          : [];
        const kev = new Map(kevRows.map((k) => [k.cveId, k]));
        const last = await tx.securityKevExposureChange.findMany({
          where: { endpointId },
          orderBy: [{ cveId: 'asc' }, { at: 'desc' }, { id: 'desc' }], distinct: ['cveId'],
          select: { id: true, cveId: true, exposed: true, at: true },
        });
        const prev = new Map(last.map((r) => [r.cveId, r]));
        let n = 0;
        const { changes } = kevExposureChanges({ feed, exposure, kev: new Set(kev.keys()), open: last.filter((r) => r.exposed).map((r) => r.cveId) });
        for (const c of changes) {
          const k = c.exposed ? kev.get(c.cveId) : undefined;
          if (c.exposed && !k) continue;
          const p = prev.get(c.cveId);
          // After the row it follows, whichever path wrote that one and with whatever clock (0125's trigger).
          const at = new Date(Math.max(now, p ? p.at.getTime() + 1 : 0));
          await tx.securityKevExposureChange.create({
            data: {
              id: randomBytes(16).toString('hex'), endpointId, tenantId, customerId,
              cveId: c.cveId, exposed: c.exposed, cause: c.cause, previousId: p?.id ?? null,
              scannedAt, kevDateAdded: k?.dateAdded ?? null, kevDueDate: k?.dueDate ?? null, ransomware: k ? k.ransomware : null,
              at,
            },
          });
          n++;
        }
        return n;
      }, { maxWait: 10_000, timeout: 30_000 });
    } catch (e) {
      // Another writer recorded this computer's change first (previousId is unique; the first row is unique).
      if ((e as { code?: string })?.code === 'P2002') return 0;
      throw e;
    }
  }

  /**
   * Right after a Windows Update scan was stored for this computer
   * (EndpointInventoryService). Never throws: a failure is counted and left
   * to the score sweep, and the scan stays stored.
   */
  async afterScan(endpointId: string, now = Date.now()): Promise<number> {
    try {
      const n = await this.record(endpointId, now);
      this.tally.scanRecorded += n;
      return n;
    } catch {
      this.tally.scanFailed++;
      return 0;
    }
  }

  /**
   * After a successful KEV download (VulnFeedService). `before` and `after`
   * are the catalogue's ids either side of it, and `wasFresh` whether the
   * feed was fresh before it. Asks `record` for at most
   * KEV_REFRESH_MAX_COMPUTERS assigned, active computers whose stored scan
   * names one of kevRefreshIds' CVEs, or whose history does; the rest are
   * left to the score sweep (`deferred`). Never throws.
   */
  async afterKevRefresh(i: { before: readonly string[]; after: readonly string[]; wasFresh: boolean }, now = Date.now()): Promise<{ computers: number; recorded: number; failed: number; deferred: boolean }> {
    const out = { computers: 0, recorded: 0, failed: 0, deferred: false };
    try {
      const ids = kevRefreshIds(i);
      if (!ids.length) return out;
      const cap = KEV_REFRESH_MAX_COMPUTERS;
      const scanned = await this.prisma.$queryRaw<{ id: string }[]>(Prisma.sql`
        SELECT DISTINCT e."id" AS id
        FROM "EndpointInventory" i
        JOIN "Endpoint" e ON e."id" = i."endpointId" AND e."status" = 'ACTIVE' AND e."tenantId" IS NOT NULL AND e."customerId" IS NOT NULL
        CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(i."pendingUpdates") = 'array' THEN i."pendingUpdates" ELSE '[]'::jsonb END) u
        CROSS JOIN LATERAL jsonb_array_elements_text(CASE WHEN jsonb_typeof(u->'cves') = 'array' THEN u->'cves' ELSE '[]'::jsonb END) c
        WHERE c = ANY(${ids}::text[])
        ORDER BY e."id" LIMIT ${cap + 1}`);
      const recorded = await this.prisma.securityKevExposureChange.findMany({
        where: { cveId: { in: ids } }, distinct: ['endpointId'], orderBy: { endpointId: 'asc' }, take: cap + 1, select: { endpointId: true },
      });
      const all = [...new Set([...scanned.map((r) => r.id), ...recorded.map((r) => r.endpointId)])].sort();
      out.deferred = all.length > cap || scanned.length > cap || recorded.length > cap;
      const todo = all.slice(0, cap);
      out.computers = todo.length;
      for (const id of todo) {
        try { out.recorded += await this.record(id, now); } catch { out.failed++; }
      }
    } catch {
      out.failed++;
    }
    this.tally.refreshRecorded += out.recorded;
    this.tally.refreshFailed += out.failed;
    if (out.deferred) this.tally.refreshDeferred++;
    return out;
  }

  /** The prompt paths' counts since the last call, then zeroed (the score sweep logs them). */
  drainTally(): KevPromptTally {
    const t = this.tally;
    this.tally = emptyTally();
    return t;
  }
}
