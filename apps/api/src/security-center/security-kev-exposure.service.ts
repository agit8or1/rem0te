import { Injectable } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { deviceExposure, feedState, type FeedState } from './vulnerabilities';
import { kevExposureChanges, kevHold } from './kev-exposure';

/**
 * KEV exposure history (0.136, sec.webhooks-kev-events, §128;
 * docs/vulnerabilities.md).
 *
 * The only writer of SecurityKevExposureChange. `record` is called from one
 * place, SecurityScoresService.sweep, for each computer it visits (the drift
 * history's place and cadence: a computer is visited when its daily score
 * row is missing or more than six hours old), so the score sweep's off
 * switch stops it.
 *
 * It reads the KEV feed's setting (never writes it), the computer's stored
 * Windows Update scan and, only when the feed is on and fresh and the scan
 * decided, the catalogue rows for the CVEs that scan names. kev-exposure.ts
 * decides; this service inserts. An off feed's rows are never read.
 *
 * Each row names the row it follows for the same computer and CVE
 * (`previousId`, unique), and 0125's trigger accepts only the next change in
 * that chain (an end follows an open, an open follows an end or nothing), so
 * two sweepers reaching the same computer cannot both record the same
 * change: the second insert fails and is dropped. Rows are never updated.
 *
 * **History only.** A row writes no audit entry, sends nothing and logs no
 * CVE or computer. The security webhook sweep reads the rows (§124, §128).
 */
@Injectable()
export class SecurityKevExposureService {
  constructor(private readonly prisma: PrismaService) {}

  /** Record one computer's KEV exposure changes. Returns how many rows were written. */
  async record(endpointId: string, now = Date.now()): Promise<number> {
    const ep = await this.prisma.endpoint.findUnique({
      where: { id: endpointId },
      select: { tenantId: true, customerId: true, platform: true, agentVersion: true, inventory: { select: { pendingUpdates: true, updatesCheckedAt: true } } },
    });
    // A pooled computer has no business to keep history for (§70).
    if (!ep?.tenantId || !ep.customerId) return 0;
    const setting = await this.prisma.vulnFeedSetting.findUnique({ where: { feed: 'kev' }, select: { enabled: true, lastSuccessAt: true } });
    const feed: FeedState = setting ? feedState({ enabled: setting.enabled, lastSuccessAt: setting.lastSuccessAt?.getTime() ?? null }, now) : 'off';
    const scannedAt = ep.inventory?.updatesCheckedAt ?? null;
    const exposure = deviceExposure({ platform: ep.platform, agentVersion: ep.agentVersion, scannedAt: scannedAt?.getTime() ?? null, pendingUpdates: ep.inventory?.pendingUpdates ?? null }, now);
    // Held before anything else is read: the feed off or not fresh, or the computer not decided.
    if (kevHold(feed, exposure) || !scannedAt) return 0;
    const named = exposure.cves.map((c) => c.cve);
    const kevRows = named.length
      ? await this.prisma.vulnKev.findMany({ where: { cveId: { in: named } }, select: { cveId: true, dateAdded: true, dueDate: true, ransomware: true } })
      : [];
    const kev = new Map(kevRows.map((k) => [k.cveId, k]));
    try {
      return await this.prisma.$transaction(async (tx) => {
        // One visit of one computer at a time.
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`kev-exposure:${endpointId}`}))`;
        const last = await tx.securityKevExposureChange.findMany({
          where: { endpointId },
          orderBy: [{ cveId: 'asc' }, { at: 'desc' }], distinct: ['cveId'],
          select: { id: true, cveId: true, exposed: true },
        });
        const prev = new Map(last.map((r) => [r.cveId, r]));
        let n = 0;
        const { changes } = kevExposureChanges({ feed, exposure, kev: new Set(kev.keys()), open: last.filter((r) => r.exposed).map((r) => r.cveId) });
        for (const c of changes) {
          const k = c.exposed ? kev.get(c.cveId) : undefined;
          if (c.exposed && !k) continue;
          await tx.securityKevExposureChange.create({
            data: {
              id: randomBytes(16).toString('hex'), endpointId, tenantId: ep.tenantId!, customerId: ep.customerId!,
              cveId: c.cveId, exposed: c.exposed, cause: c.cause, previousId: prev.get(c.cveId)?.id ?? null,
              scannedAt, kevDateAdded: k?.dateAdded ?? null, kevDueDate: k?.dueDate ?? null, ransomware: k ? k.ransomware : null,
              at: new Date(now),
            },
          });
          n++;
        }
        return n;
      });
    } catch (e) {
      // Another sweeper recorded this computer's change first (previousId is unique).
      if ((e as { code?: string })?.code === 'P2002') return 0;
      throw e;
    }
  }
}
