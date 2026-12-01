// 0.108 (UX P1-16): related rows for a large read, loaded by id afterwards.
//
// Prisma 5 stitches a nested `select` of a relation in the engine, row by
// row, and on a read of thousands of rows that costs more than the query:
// the alert-frequency report spent 1.1 s of its 1.3 s at 5,000 devices
// turning `customer`, `site` and `endpoint` into objects, against 32 ms of
// SQL. Reading the scalars and ids, then each relation once by its ids,
// halves those reads (docs/server-sizing.md).
//
// Visibility is unchanged: the caller's own scoped `where` selects the rows,
// and these helpers only name what it returned, by the ids on those rows. They
// take no `where` and widen nothing.
import type { Prisma } from '@prisma/client';
import type { PrismaService } from '../prisma/prisma.service';

export type Ref = { id: string; name: string };
export type DeviceRef = { id: string; name: string; hostname: string | null };

/** Well under PostgreSQL's 32,767 bind parameters. */
const CHUNK = 10_000;

function distinct(ids: Iterable<string | null | undefined>): string[] {
  return [...new Set([...ids].filter((x): x is string => !!x))];
}

async function chunked<T>(ids: string[], load: (part: string[]) => Promise<T[]>): Promise<T[]> {
  if (!ids.length) return [];
  if (ids.length <= CHUNK) return load(ids);
  const out: T[] = [];
  for (let i = 0; i < ids.length; i += CHUNK) out.push(...(await load(ids.slice(i, i + CHUNK))));
  return out;
}

/** `customer` and `site` as `{ id, name }` (or null) on each row, by its `customerId` and `siteId`. */
export async function withBusinessAndSite<R extends { customerId: string | null; siteId: string | null }>(
  prisma: PrismaService, rows: R[],
): Promise<(R & { customer: Ref | null; site: Ref | null })[]> {
  const [cs, ss] = await Promise.all([
    chunked(distinct(rows.map((r) => r.customerId)), (part) => prisma.customer.findMany({ where: { id: { in: part } }, select: { id: true, name: true } })),
    chunked(distinct(rows.map((r) => r.siteId)), (part) => prisma.site.findMany({ where: { id: { in: part } }, select: { id: true, name: true } })),
  ]);
  const c = new Map(cs.map((x) => [x.id, x]));
  const s = new Map(ss.map((x) => [x.id, x]));
  return rows.map((r) => ({ ...r, customer: (r.customerId && c.get(r.customerId)) || null, site: (r.siteId && s.get(r.siteId)) || null }));
}

/** `endpoint` as `{ id, name, hostname }` (or null) on each row, by its `endpointId`. */
export async function withDevice<R extends { endpointId: string | null }>(
  prisma: PrismaService, rows: R[],
): Promise<(R & { endpoint: DeviceRef | null })[]> {
  const es = await chunked(distinct(rows.map((r) => r.endpointId)), (part) =>
    prisma.endpoint.findMany({ where: { id: { in: part } }, select: { id: true, name: true, hostname: true } }));
  const m = new Map(es.map((x) => [x.id, x]));
  return rows.map((r) => ({ ...r, endpoint: (r.endpointId && m.get(r.endpointId)) || null }));
}

/** Each computer's inventory row (the given columns), keyed by endpoint id. A computer with none is absent. */
export async function inventoriesOf<S extends Prisma.EndpointInventorySelect>(
  prisma: PrismaService, endpointIds: string[], select: S,
): Promise<Map<string, Prisma.EndpointInventoryGetPayload<{ select: S }>>> {
  type Row = Prisma.EndpointInventoryGetPayload<{ select: S }>;
  const rows = await chunked(distinct(endpointIds), (part) =>
    prisma.endpointInventory.findMany({ where: { endpointId: { in: part } }, select: { ...select, endpointId: true } as Prisma.EndpointInventorySelect }) as Promise<unknown[]>);
  return new Map(rows.map((r) => [(r as { endpointId: string }).endpointId, r as Row]));
}
