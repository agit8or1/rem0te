// 0.326 (§352, pm.quality-update-staleness): what qualityUpdateLag
// (os-support-fleet.ts) reads, from rows the msrc feed already stores. Reads
// only; no network (the feed's own daily fetch is VulnFeedService's).
import { Prisma, type PrismaClient } from '@prisma/client';
import { feedState, type FeedState } from '../security-center/vulnerabilities';
import type { Family } from '../security-center/vuln-msrc';
import type { QualityFix } from './os-support-fleet';

type Db = Pick<PrismaClient, '$queryRaw' | 'vulnFeedSetting'>;

/** The msrc feed's state now; off when it has no setting row. */
export async function msrcFeedState(prisma: Db, now: number): Promise<FeedState> {
  const s = await prisma.vulnFeedSetting.findUnique({ where: { feed: 'msrc' }, select: { enabled: true, lastSuccessAt: true } });
  return s ? feedState({ enabled: s.enabled, lastSuccessAt: s.lastSuccessAt?.getTime() ?? null }, now) : 'off';
}

/**
 * For each stored monthly document, build and family: the highest fixed
 * revision it lists (that month's cumulative update) with its KB, and the
 * document's release time. Nothing is read when the feed is off.
 */
export async function qualityFixesFor(prisma: Db, builds: readonly string[], feed: FeedState): Promise<Map<string, QualityFix[]>> {
  const out = new Map<string, QualityFix[]>();
  const ids = [...new Set(builds.filter((b) => /^[1-9][0-9]{3,4}$/.test(b)))];
  if (!ids.length || feed === 'off') return out;
  const rows = await prisma.$queryRaw<{ build: string; family: string; fixedRevision: number; kb: string | null; releasedAt: Date }[]>(Prisma.sql`
    SELECT DISTINCT ON (f."docId", f.build, f.family) f.build, f.family, f."fixedRevision", f.kb, d."releasedAt"
      FROM "VulnMsrcFix" f JOIN "VulnMsrcDoc" d ON d."docId" = f."docId"
     WHERE f.build = ANY(${ids}::text[])
     ORDER BY f."docId", f.build, f.family, f."fixedRevision" DESC`);
  for (const r of rows) {
    if (r.family !== 'client' && r.family !== 'server') continue;
    const fix: QualityFix = { build: r.build, family: r.family as Family, fixedRevision: r.fixedRevision, kb: r.kb, releasedAt: r.releasedAt.getTime() };
    const l = out.get(r.build);
    if (l) l.push(fix); else out.set(r.build, [fix]);
  }
  return out;
}
