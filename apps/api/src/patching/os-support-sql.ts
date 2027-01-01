// 0.326 (§352, pm.os-support-fleet-warning): the support state in SQL, for
// the device list's `osSupport` filter and the dashboard's count. It needs
// `e` (Endpoint) and `i` (its EndpointInventory) in scope.
//
// The (build, channel) pairs in the filter's state are decided by osSupport()
// itself at `now` (os-support-fleet.ts supportPairs) and bound as two arrays;
// the channel is osChannel() in SQL (OS_CHANNEL_SQL, a constant). A computer
// matches only when it reports a Windows platform, a non-empty caption and a
// build whose pair is in the arrays, so a build the table does not know, a
// missing build and a table older than a year (no pairs at all) never match:
// Unknown is never ended.
import { Prisma } from '@prisma/client';
import { OS_CHANNEL_SQL, supportPairs, type OsSupportFilter } from './os-support-fleet';

export function osSupportSql(filter: OsSupportFilter, now: number): Prisma.Sql {
  const { builds, channels } = supportPairs(filter, now);
  return Prisma.sql`(e.platform ILIKE 'win%' AND btrim(i."osCaption") <> '' AND EXISTS (
    SELECT 1 FROM unnest(${builds}::text[], ${channels}::text[]) AS p(b, ch)
     WHERE p.b = btrim(i."osBuild", E' \t\r\n') AND p.ch = ${Prisma.raw(OS_CHANNEL_SQL)}))`;
}
