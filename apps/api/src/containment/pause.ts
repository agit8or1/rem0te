/**
 * Containment pauses (v0.28): the one question every write path asks.
 * Plain Prisma, no Nest — the integration worker asks it too, and loads no
 * portal module.
 */
import type { ContainmentPause, PrismaClient } from '@prisma/client';

/**
 * `notifications` (0.34) stops every email this server sends: alert emails,
 * scheduled reports, confirmation and test messages. It is its own kind, not
 * part of `integration`, because the two answer different incidents — a
 * business suspending ClientSt0r jobs still wants to hear about a disk
 * filling, and stopping mail (say, a report schedule leaking a fleet list)
 * should not stop ticket analysis. Alert webhooks are not covered: they go
 * to destinations the MSP or business configured as its own systems, and
 * monitoring keeps telling people during a pause by design (0.29).
 *
 * 0.132 (§124): security webhooks are held by either `integration` (every
 * outbound integration consults it, 0.102) or `notifications` (PSA tickets,
 * the same destinations, stop under it, 0.48). Held, not dropped: queued
 * events wait, consume no try, and expire after 72 hours.
 */
export const KINDS = ['actions', 'remote', 'updates', 'integration', 'notifications'] as const;
export type Kind = (typeof KINDS)[number];

export const KIND_LABEL: Record<Kind, string> = {
  actions: 'approved actions, patch rings and mobile lost-device commands', remote: 'remote connections and chat', updates: 'agent and RustDesk updates', integration: 'integrations (ClientSt0r jobs, warranty lookups, mobile device sync, backup pulls, vulnerability feeds and security webhooks)',
  notifications: 'outbound emails and security webhooks',
};

type Db = Pick<PrismaClient, 'containmentPause'>;

/** The pause that blocks `kind` for this business (or everywhere), if any. Global first. */
export async function activePause(db: Db, kind: Kind, customerId: string | null | undefined): Promise<ContainmentPause | null> {
  const rows = await db.containmentPause.findMany({
    where: { clearedAt: null, kinds: { has: kind }, OR: [{ scope: 'GLOBAL' }, ...(customerId ? [{ scope: 'BUSINESS' as const, customerId }] : [])] },
    orderBy: [{ scope: 'asc' }, { createdAt: 'asc' }], take: 1,
  });
  return rows[0] ?? null;
}

/**
 * 0.298.1 (perf.capabilities-pause-batch): which kinds are paused for each of
 * `customerIds`, in ONE read whatever their number. The answer for each
 * customer is exactly `KINDS.filter((k) => activePause(db, k, id))`, in KINDS
 * order: a kind is paused when an uncleared GLOBAL pause or an uncleared
 * BUSINESS pause of that customer lists it. Until 0.298.1 ticket-rmm-v1's
 * GET /capabilities asked activePause five times per mapped organization, one
 * after another: 2,507 queries and 3.2 s (p50) at 500 organizations (R16).
 */
export async function pausedKindsByCustomer(db: Db, customerIds: readonly string[]): Promise<Map<string, Kind[]>> {
  const ids = [...new Set(customerIds)];
  const out = new Map<string, Kind[]>(ids.map((id) => [id, []]));
  if (!ids.length) return out;
  const rows = await db.containmentPause.findMany({
    where: { clearedAt: null, kinds: { hasSome: [...KINDS] }, OR: [{ scope: 'GLOBAL' }, { scope: 'BUSINESS', customerId: { in: ids } }] },
    select: { scope: true, customerId: true, kinds: true },
  });
  const global = new Set<string>();
  const byCustomer = new Map<string, Set<string>>();
  for (const r of rows) {
    if (r.scope === 'GLOBAL') { for (const k of r.kinds) global.add(k); continue; }
    if (!r.customerId) continue;
    const set = byCustomer.get(r.customerId) ?? new Set<string>();
    for (const k of r.kinds) set.add(k);
    byCustomer.set(r.customerId, set);
  }
  for (const id of ids) out.set(id, KINDS.filter((k) => global.has(k) || !!byCustomer.get(id)?.has(k)));
  return out;
}

export function pauseMessage(p: ContainmentPause, kind: Kind): string {
  const who = p.scope === 'GLOBAL' ? 'A global write pause' : p.setBy === 'customer' ? 'This business has suspended' : 'This business is suspended:';
  return p.scope === 'GLOBAL'
    ? `${who} is in effect: ${KIND_LABEL[kind]} are stopped. Reason: ${p.reason}`
    : p.setBy === 'customer'
      ? `${who} ${KIND_LABEL[kind]}. Only the business can lift it. Reason: ${p.reason}`
      : `${who} ${KIND_LABEL[kind]} are stopped. Reason: ${p.reason}`;
}
