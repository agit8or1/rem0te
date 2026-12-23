import type { Prisma, PrismaClient } from '@prisma/client';
import { randomUUID } from 'node:crypto';
import type { SyncChange } from './vendor/agit8or-connect/src/sync.ts';
import { connectEnabled } from './connect-env';
import { ConnectSyncOutbox } from './connect-sync-outbox';
import { runSql } from './connect-sync-pg';
import { registerSyncProfile, syncProfile, usableRoutes, type InboundContext, type PublishResult, type SyncItem, type SyncProfile, type SyncScope } from './connect-sync-registry';

/**
 * rem0te-clientst0r/1 (0.274, §277, K4): endpoint alerts and device health to
 * ClientSt0r, ClientSt0r ticket status back. The catalog's profile at the
 * pinned upstream commit (integration-profiles/rem0te-clientst0r-1.json):
 *
 *   alert.raised / alert.updated / alert.resolved   out, rem0te.alert/1        (realtime)
 *   rem0te.device.health                            out, rem0te.device.health/1 (health cadence, 5 min)
 *   clientst0r.ticket.status                        in,  msp.ticket/1
 *
 * The data is exactly what those schemas allow (additionalProperties false):
 * an alert is its id (the incident id), its computer's id, a severity and a
 * condition; health is a computer's id and online, offline or unknown. No
 * name, address, user, password, secret, key, token or session credential is
 * ever in an item, and the outbox refuses one that looked like it anyway.
 * MSP_INTEROP.md restricts rem0te alerts to device or patch conditions, so
 * only two monitor kinds are carried: OFFLINE (device_offline) and
 * UPDATES_MISSING (patch_overdue). Every other alert stays on ticket-rmm-v1
 * (where its contract carries it) or is not sent to the hub at all.
 *
 * Hard rules (the owner's directive §7 and §10, MSP_INTEROP.md host step 5):
 *   - a ticket status is a VIEW. The inbound handler writes a ConnectTicketLink
 *     and, when the incident is one of this business's alerts, a line in the
 *     alert's history. It never acknowledges, resolves or reopens an alert,
 *     never changes an endpoint, and a resolved or closed ticket never marks a
 *     computer healthy or closes an alert (health is measured here only);
 *   - nothing inbound runs an action, a script, a patch, remote access or a
 *     policy change: this file imports no such service (§275's rule, §277);
 *   - a maintenance window holds alert.raised exactly as it holds the
 *     ticket-rmm-v1 event: AlertEventsService.emit is called for a raise only
 *     after MonitoringService.notifyOne's suppression check (§17). Containment
 *     is not touched;
 *   - one path per alert, for its whole life (the dedupe with ticket-rmm-v1):
 *     see ConnectAlertBridge.
 */
export const PROFILE_ID = 'rem0te-clientst0r/1';
export const EXT_CLIENTST0R = 'rem0te-clientst0r';
export const ALERT_RAISED = 'alert.raised';
export const ALERT_UPDATED = 'alert.updated';
export const ALERT_RESOLVED = 'alert.resolved';
export const ALERT_TYPES = [ALERT_RAISED, ALERT_UPDATED, ALERT_RESOLVED] as const;
export type AlertEventType = (typeof ALERT_TYPES)[number];
export const HEALTH_TYPE = 'rem0te.device.health';
export const TICKET_TYPE = 'clientst0r.ticket.status';
export const ALERT_SCHEMA = 'rem0te.alert/1';
export const HEALTH_SCHEMA = 'rem0te.device.health/1';
/** The monitor kinds rem0te-clientst0r/1 carries, and the contract's word for each (MSP_INTEROP.md: device or patch only). */
export const CARRIED_CONDITIONS: Readonly<Record<string, 'device_offline' | 'patch_overdue'>> = Object.freeze({ OFFLINE: 'device_offline', UPDATES_MISSING: 'patch_overdue' });
export const TICKET_STATES = ['open', 'acknowledged', 'resolved', 'closed'] as const;
/** At most this many objects of one business in one snapshot (alerts: the most recently changed). */
export const SNAPSHOT_CAP = 5000;

const ID = /^[A-Za-z0-9._:-]{1,128}$/;
const unix = (d: Date) => Math.max(1, Math.floor(d.getTime() / 1000));
type Db = Prisma.TransactionClient | PrismaClient;

export interface AlertFacts {
  id: string; kind: string; severity: string; state: string; endpointId: string | null; firstSeenAt: Date; resolvedAt: Date | null;
}

/**
 * One alert as a rem0te.alert/1 item, or null when the contract cannot carry
 * it (a kind outside device and patch, or no computer). observed_at is when
 * rem0te first saw the problem (raised, updated) or resolved it, so the same
 * alert in the same state is the same data and is never re-sent as a change.
 */
export function alertItem(a: AlertFacts, type: AlertEventType): SyncItem | null {
  const condition = CARRIED_CONDITIONS[a.kind];
  if (!condition || !a.endpointId || !ID.test(a.id) || !ID.test(a.endpointId)) return null;
  const severity = a.severity.toLowerCase();
  if (!['info', 'warning', 'critical'].includes(severity)) return null;
  const at = type === ALERT_RESOLVED ? (a.resolvedAt ?? a.firstSeenAt) : a.firstSeenAt;
  return { type, objectId: a.id, data: { schema: ALERT_SCHEMA, observed_at: unix(at), incident_id: a.id, asset_id: a.endpointId, severity, condition } };
}

export type HealthState = 'online' | 'offline' | 'unknown';

/** What rem0te measured: never reported in (unknown), else the stale sweep's isOnline. A ticket is never an input. */
export function healthState(e: { isOnline: boolean; lastSeenAt: Date | null }): HealthState {
  if (!e.lastSeenAt) return 'unknown';
  return e.isOnline ? 'online' : 'offline';
}

export function healthItem(endpointId: string, state: HealthState, since: Date): SyncItem | null {
  if (!ID.test(endpointId)) return null;
  return { type: HEALTH_TYPE, objectId: endpointId, data: { schema: HEALTH_SCHEMA, observed_at: unix(since), device_id: endpointId, state } };
}

// ── the route switch (ticket-rmm-v1 or Agit8or Connect) ─────────────────────

/** One business's alert emission and its route switch are serialized on this lock (in the caller's transaction). */
export async function lockAlertRoute(tx: Prisma.TransactionClient, customerId: string): Promise<void> {
  // $executeRaw: pg_advisory_xact_lock returns void, which a query that reads rows cannot deserialize.
  await tx.$executeRawUnsafe(`SELECT pg_advisory_xact_lock(hashtextextended('rem0te.alert-route:' || $1::text, 0))`, customerId);
}

/** Whether this alert went to the hub over Agit8or Connect (its first event made it a source object of this profile). */
export async function pinnedToConnect(db: Db, alertId: string): Promise<boolean> {
  const r = await db.connectSyncSource.findFirst({ where: { profile: PROFILE_ID, schema: ALERT_SCHEMA, objectId: alertId }, select: { id: true } });
  return !!r;
}

/**
 * ticket-rmm-v1's guard, inside its own write transaction (AlertEventsService):
 * an alert that went to the hub over Agit8or Connect is never raised over
 * ticket-rmm-v1 too. With no route switched anywhere it never refuses.
 */
export async function legacyMayRaise(tx: Prisma.TransactionClient, customerId: string, alertId: string): Promise<boolean> {
  await lockAlertRoute(tx, customerId);
  return !(await pinnedToConnect(tx, alertId));
}

/** An active grant of this business carries alert.raised to a connection that can take it now (active or paused). */
export async function hasAlertDestination(db: Db, tenantId: string, customerId: string): Promise<boolean> {
  const rows = (await runSql(db, `SELECT c."remoteAppType", c."negotiatedExtensions" FROM "ConnectTenantGrant" g JOIN "ConnectConnection" c ON c."id" = g."connectionId" AND c."tenantId" = g."tenantId"
    WHERE g."tenantId" = $1 AND g."customerId" = $2 AND g."status" = 'active' AND c."state" IN ('active', 'suspended')
      AND $3 = ANY(g."outboundEvents") AND 'events:publish' = ANY(c."outboundScopes")`, [tenantId, customerId, ALERT_RAISED])).rows;
  return rows.some((r) => usableRoutes(r.remoteAppType, r.negotiatedExtensions).some((x) => x.direction === 'out' && x.profile === PROFILE_ID && x.type === ALERT_RAISED));
}

export type AlertPath = 'connect' | 'legacy';

/**
 * The alert side of the dedupe with ticket-rmm-v1 (0.274, §277). Called first
 * by AlertEventsService.emit for every alert event; ticket-rmm-v1 goes on only
 * when this answers `legacy`.
 *
 * One path per alert, for its whole life, decided at its raise under the
 * business's route lock:
 *   - an alert already pinned to Connect stays on Connect (its updated and
 *     resolved go there; ticket-rmm-v1 sends nothing for it, and its own
 *     guard refuses a raise for it);
 *   - a raise goes over Connect only when Connect is on, the business was
 *     switched to Connect by an administrator, the contract carries the
 *     alert's kind, ticket-rmm-v1 has not already raised it, and an active
 *     grant carries alert.raised to a connection that can take it; then the
 *     first event pins it. Otherwise it stays with ticket-rmm-v1, unchanged;
 *   - updated and resolved of an alert never raised over Connect: ticket-rmm-v1
 *     (which sends them only to peers it raised the alert to).
 * The publish, its revision and the alert's history line commit together.
 */
export class ConnectAlertBridge {
  private readonly outbox: ConnectSyncOutbox;
  constructor(private readonly prisma: PrismaClient) { this.outbox = new ConnectSyncOutbox(prisma); }

  async emit(alertId: string, type: AlertEventType): Promise<AlertPath> {
    // The common case costs one indexed read and no transaction: Connect off, or not a raise, and not pinned
    // (only a raise pins; ticket-rmm-v1's own guard closes the race with a concurrent raise).
    if (!connectEnabled() || type !== ALERT_RAISED) {
      if (!(await pinnedToConnect(this.prisma, alertId))) return 'legacy';
      if (!connectEnabled()) return 'connect';
    }
    const a = await this.prisma.monitorAlert.findUnique({
      where: { id: alertId },
      select: { id: true, kind: true, severity: true, state: true, endpointId: true, firstSeenAt: true, resolvedAt: true, customerId: true, customer: { select: { tenantId: true } } },
    });
    if (!a?.customerId || !a.customer) return 'legacy';
    const scope: SyncScope = { tenantId: a.customer.tenantId, customerId: a.customerId };
    return this.prisma.$transaction(async (tx) => {
      await lockAlertRoute(tx, scope.customerId);
      if (await pinnedToConnect(tx, a.id)) {
        const item = connectEnabled() && syncProfile(PROFILE_ID) ? alertItem(a, type) : null;
        if (item) await this.record(tx, a.id, type, await this.outbox.publish(tx, scope, PROFILE_ID, item));
        return 'connect';
      }
      if (type !== ALERT_RAISED || !connectEnabled() || !syncProfile(PROFILE_ID)) return 'legacy';
      const route = await tx.connectAlertRoute.findUnique({ where: { customerId: scope.customerId }, select: { route: true } });
      if (route?.route !== 'connect') return 'legacy';
      const item = alertItem(a, type);
      if (!item) return 'legacy';
      if (await tx.integrationAlertEvent.findFirst({ where: { alertId: a.id }, select: { id: true } })) return 'legacy';
      if (!(await hasAlertDestination(tx, scope.tenantId, scope.customerId))) return 'legacy';
      const r = await this.outbox.publish(tx, scope, PROFILE_ID, item);
      // Pinned only when the outbox kept the source object (queued, or queued later by catch-up); a refused or
      // rolled-back publish leaves no trace and the alert stays with ticket-rmm-v1.
      if (!(await pinnedToConnect(tx, a.id))) return 'legacy';
      await this.record(tx, a.id, type, r);
      return 'connect';
    }, { timeout: 30_000, maxWait: 10_000 });
  }

  private async record(tx: Prisma.TransactionClient, alertId: string, type: AlertEventType, r: PublishResult): Promise<void> {
    if (r.status === 'unchanged') return;
    await tx.monitorAlertEvent.create({ data: { alertId, type: 'ticket_event', detail: { event: type, path: 'agit8or_connect', status: r.status, ...(r.queued !== undefined ? { connections: r.queued } : {}) } } });
  }
}

// ── the profile ─────────────────────────────────────────────────────────────

/**
 * clientst0r.ticket.status, applied inside the engine's transaction on a newer
 * revision only (prepareSync/applySync). The business is the grant's; the
 * incident is correlated only with an alert of that business. Writes a ticket
 * link and a history line. Nothing else: no alert state, no endpoint, no echo.
 */
export async function applyTicketStatus(tx: Prisma.TransactionClient, change: SyncChange, ctx: InboundContext): Promise<'linked' | 'uncorrelated'> {
  const d = change.data as { incident_id: string; ticket_id: string; state: string; observed_at: number };
  if (!ID.test(d.incident_id) || !ID.test(d.ticket_id) || !(TICKET_STATES as readonly string[]).includes(d.state)) throw new Error('ticket status outside the contract');
  const alert = await tx.monitorAlert.findFirst({ where: { id: d.incident_id, customerId: ctx.customerId }, select: { id: true, endpointId: true } });
  // An incident that is not one of this business's alerts is not stored: the receipt records the event, nothing else.
  if (!alert) return 'uncorrelated';
  const prev = await tx.connectTicketLink.findUnique({ where: { connectionId_customerId_incidentId: { connectionId: ctx.connectionId, customerId: ctx.customerId, incidentId: d.incident_id } } });
  const fields = { ticketId: d.ticket_id, state: d.state, observedAt: new Date(d.observed_at * 1000), revision: BigInt(change.revision), alertId: alert.id, endpointId: alert.endpointId, updatedAt: new Date() };
  if (prev) await tx.connectTicketLink.update({ where: { id: prev.id }, data: fields });
  else await tx.connectTicketLink.create({ data: { id: randomUUID(), tenantId: ctx.tenantId, customerId: ctx.customerId, connectionId: ctx.connectionId, incidentId: d.incident_id, ...fields } });
  await tx.monitorAlertEvent.create({ data: { alertId: alert.id, type: 'ticket_status', detail: {
    source: 'agit8or_connect', connectionId: ctx.connectionId, ticketId: d.ticket_id, state: d.state, ...(prev && prev.ticketId !== d.ticket_id ? { previousTicketId: prev.ticketId } : {}),
  } } });
  return 'linked';
}

/** The authoritative snapshot of one business: pinned alerts (most recent first) and the device health of its computers. */
async function snapshot(db: Db, scope: SyncScope, types: string[]): Promise<SyncItem[]> {
  const out: SyncItem[] = [];
  if (types.some((t) => (ALERT_TYPES as readonly string[]).includes(t))) {
    const sources = await db.connectSyncSource.findMany({
      where: { tenantId: scope.tenantId, customerId: scope.customerId, profile: PROFILE_ID, schema: ALERT_SCHEMA }, orderBy: { updatedAt: 'desc' }, take: SNAPSHOT_CAP, select: { objectId: true, lastType: true },
    });
    const alerts = sources.length ? await db.monitorAlert.findMany({
      where: { id: { in: sources.map((s) => s.objectId) }, customerId: scope.customerId },
      select: { id: true, kind: true, severity: true, state: true, endpointId: true, firstSeenAt: true, resolvedAt: true },
    }) : [];
    const last = new Map(sources.map((s) => [s.objectId, s.lastType]));
    for (const a of alerts) {
      const type: AlertEventType = a.state === 'RESOLVED' ? ALERT_RESOLVED : last.get(a.id) === ALERT_UPDATED ? ALERT_UPDATED : ALERT_RAISED;
      if (!types.includes(type)) continue;
      const it = alertItem(a, type);
      if (it) out.push(it);
    }
  }
  if (types.includes(HEALTH_TYPE)) out.push(...(await healthSnapshot(db, scope)));
  return out;
}

/**
 * Every active computer of the business, online / offline / unknown as the
 * stale sweep measured it, with the time that state was first observed here
 * (so an unchanged state is the same data and is not re-sent). The observation
 * rows are rem0te's own bookkeeping; nothing the hub sends can change them.
 */
async function healthSnapshot(db: Db, scope: SyncScope): Promise<SyncItem[]> {
  const eps = await db.endpoint.findMany({
    where: { customerId: scope.customerId, status: 'ACTIVE', customer: { tenantId: scope.tenantId } },
    select: { id: true, isOnline: true, lastSeenAt: true }, orderBy: { id: 'asc' }, take: SNAPSHOT_CAP,
  });
  if (!eps.length) return [];
  const seen = new Map((await db.connectHealthObservation.findMany({ where: { endpointId: { in: eps.map((e) => e.id) } }, select: { endpointId: true, state: true, since: true, customerId: true } }))
    .map((o) => [o.endpointId, o]));
  const now = new Date();
  const changed: { id: string; state: HealthState }[] = [];
  const items: SyncItem[] = [];
  for (const e of eps) {
    const state = healthState(e);
    const o = seen.get(e.id);
    const keep = o && o.state === state && o.customerId === scope.customerId;
    if (!keep) changed.push({ id: e.id, state });
    const it = healthItem(e.id, state, keep ? o!.since : now);
    if (it) items.push(it);
  }
  if (changed.length) {
    await runSql(db, `INSERT INTO "ConnectHealthObservation" ("endpointId", "tenantId", "customerId", "state", "since")
      SELECT x, $2, $3, s, $4 FROM unnest($1::text[], $5::text[]) AS u(x, s)
      ON CONFLICT ("endpointId") DO UPDATE SET "state" = EXCLUDED."state", "since" = EXCLUDED."since", "customerId" = EXCLUDED."customerId", "tenantId" = EXCLUDED."tenantId"`,
    [changed.map((c) => c.id), scope.tenantId, scope.customerId, now, changed.map((c) => c.state)]);
  }
  return items;
}

export const clientst0rProfile: SyncProfile = {
  id: PROFILE_ID,
  outbound: {
    [ALERT_RAISED]: { cadence: 'realtime' },
    [ALERT_UPDATED]: { cadence: 'realtime' },
    [ALERT_RESOLVED]: { cadence: 'realtime' },
    [HEALTH_TYPE]: { cadence: 'health' },
  },
  inbound: {
    [TICKET_TYPE]: async (tx, change, ctx) => { await applyTicketStatus(tx, change, ctx); },
  },
  snapshot,
};

/** Called by the module at start, with Connect on: the catalog's profile, a kit candidate (registerSyncProfile refuses otherwise). */
export function registerClientst0rProfile(): void {
  registerSyncProfile(clientst0rProfile);
}
