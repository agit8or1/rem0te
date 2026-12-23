import type { Prisma, PrismaClient } from '@prisma/client';
import { schemaErrors, stripUnknown, type Catalog as ApplicationCatalog } from './vendor/agit8or-connect/src/catalog.ts';
import { syncRoutes, type SyncChange } from './vendor/agit8or-connect/src/sync.ts';
import { trustedCatalog } from './connect-catalog';

/**
 * The registration seam for sync profiles (0.272, §275, K2).
 *
 * K2 ships the engine and NO domain profile: customer-directory/1 is K3 and
 * rem0te-clientst0r/1 (alerts, device health, ticket status) is K4. A
 * profile says which catalog events it sends and how often, how to apply an
 * event it receives (inside the engine's transaction, on the same database
 * connection), and how to read the authoritative snapshot reconciliation
 * compares with. The engine does everything else: grants, revisions, the
 * transactional outbox, receipts, cursors, conflicts, retries, dead
 * letters, backpressure, rate limits and the live checks before a send.
 *
 * A route is usable only where all of these agree (HOST_SYNC.md, admin
 * step 3): the signed catalog's profile, the extension negotiated on this
 * connection, the kit's candidate routes for the peer (host.json), and a
 * handler registered here. A profile marked `testOnly` is refused unless
 * NODE_ENV=test and CONNECT_SYNC_TEST_PROFILE=on, so it is never offered on
 * a real connection; the trusted catalog is never changed, only overlaid in
 * that test process.
 *
 * Directive §10: an inbound handler applies data. It never authorizes
 * remote control, a shell, a script, a patch, a deployment, a reboot or a
 * policy change; §275 checks that nothing under src/connect imports a
 * module that could.
 */
export type Cadence = 'realtime' | 'health' | 'inventory';

export interface SyncScope { tenantId: string; customerId: string }
export interface SyncItem { type: string; objectId: string; data: Record<string, unknown> }

export interface InboundContext extends SyncScope {
  connectionId: string; grantId: string; eventId: string;
  /** Publish a local change this event caused: never sent back to the connection it came from (loop prevention). */
  publish(item: SyncItem): Promise<PublishResult>;
}

export interface PublishResult { status: 'queued' | 'unchanged' | 'no_destination' | 'refused' | 'unavailable'; revision?: number; queued?: number; skipped?: number; reason?: string }

export interface SyncProfile {
  /** The catalog's integration-profile id, e.g. `rem0te-clientst0r/1`. */
  id: string;
  testOnly?: boolean;
  /** Event type → how it is published. `realtime` is published by the domain in its own transaction; the others are also read from snapshots. */
  outbound: Record<string, { cadence: Cadence }>;
  /** Event type → the domain write, inside the engine's transaction (HOST_SYNC.md: runs only on a newer revision). */
  inbound: Record<string, (tx: Prisma.TransactionClient, change: SyncChange, ctx: InboundContext) => Promise<void>>;
  /** The authoritative current state of one customer's objects for these event types; absence is never deletion. */
  snapshot?(db: Prisma.TransactionClient | PrismaClient, scope: SyncScope, types: string[]): Promise<SyncItem[]>;
}

export function testProfileEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.NODE_ENV === 'test' && env.CONNECT_SYNC_TEST_PROFILE === 'on';
}

const profiles = new Map<string, SyncProfile>();
const overlays = new Map<string, { doc: Record<string, unknown>; schemas: Record<string, Record<string, unknown>> }>();

/**
 * Register a profile. A real profile must be in the trusted catalog with an
 * extension the kit lists as a candidate; a test-only one needs the test
 * gate and brings its own profile document and schemas (an overlay, in this
 * process only).
 */
export function registerSyncProfile(p: SyncProfile, testOverlay?: { doc: Record<string, unknown>; schemas: Record<string, Record<string, unknown>> }): void {
  if (p.testOnly) {
    if (!testProfileEnabled()) throw new Error(`sync profile ${p.id} is test-only`);
    if (!testOverlay || testOverlay.doc.id !== p.id) throw new Error('a test-only profile brings its own document');
    overlays.set(p.id, testOverlay);
  } else {
    const t = trustedCatalog();
    if ('error' in t) throw new Error('catalog unavailable');
    const doc = t.catalog.profiles[p.id];
    if (!doc) throw new Error(`sync profile ${p.id} is not in the trusted catalog`);
    const cand = t.host.candidate_extensions[doc.extension.name] ?? [];
    if (!cand.includes(doc.extension.version)) throw new Error(`sync profile ${p.id} is not a kit candidate`);
  }
  profiles.set(p.id, p);
}

/** Test hook: forget every registration (unit tests only). */
export function resetSyncProfiles(): void { profiles.clear(); overlays.clear(); }

export function syncProfiles(): SyncProfile[] {
  return [...profiles.values()].filter((p) => !p.testOnly || testProfileEnabled());
}

export function syncProfile(id: string): SyncProfile | null {
  const p = profiles.get(id);
  return p && (!p.testOnly || testProfileEnabled()) ? p : null;
}

/** The trusted catalog, overlaid with registered test-only profiles only inside a test process. */
export function syncCatalog(): ApplicationCatalog | null {
  const t = trustedCatalog();
  if ('error' in t) return null;
  const base = t.catalog;
  const extra = testProfileEnabled() ? [...overlays.entries()] : [];
  if (!extra.length) return base;
  const schemas = { ...base.schemas };
  const prof = { ...base.profiles };
  for (const [id, o] of extra) { prof[id] = o.doc; Object.assign(schemas, o.schemas); }
  const own = new Set(extra.map(([id]) => id));
  const dataSchema = (pid: string, type: string) => {
    const ev = (prof[pid]?.events ?? []).find((e: { type: string }) => e.type === type);
    return ev ? { $ref: ev.data_schema } : null;
  };
  return {
    ...base, profiles: prof, schemas,
    validateEventData(pid, type, data) {
      if (!own.has(pid)) return base.validateEventData(pid, type, data);
      const s = dataSchema(pid, type);
      return s ? schemaErrors(s, data, schemas) : [`${type} is not an event type of ${pid}`];
    },
    receiveEventData(pid, type, data) {
      if (!own.has(pid)) return base.receiveEventData(pid, type, data);
      const s = dataSchema(pid, type);
      if (!s) return { data: null, errors: [`${type} is not an event type of ${pid}`] };
      const clean = stripUnknown(s, data, schemas);
      return { data: clean, errors: schemaErrors(s, clean, schemas) };
    },
  };
}

export interface Route { profile: string; direction: 'in' | 'out'; type: string }

/**
 * The usable routes of one connection: catalog ∩ negotiated ∩ kit candidates
 * (test-only profiles: the test gate instead) ∩ registered handlers.
 */
export function usableRoutes(peerApp: string | null, negotiated: unknown): Route[] {
  const cat = syncCatalog();
  const t = trustedCatalog();
  if (!cat || 'error' in t || !peerApp) return [];
  const neg = (negotiated && typeof negotiated === 'object' ? negotiated : {}) as Record<string, number>;
  const candidates = (t.host as unknown as { candidate_routes?: Record<string, Route[]> }).candidate_routes?.[peerApp] ?? [];
  return syncRoutes(cat, 'rem0te', peerApp, neg).filter((r) => {
    const p = syncProfile(r.profile);
    if (!p) return false;
    const handled = r.direction === 'in' ? typeof p.inbound[r.type] === 'function' : !!p.outbound[r.type];
    if (!handled) return false;
    if (p.testOnly) return true;
    return candidates.some((c) => c.profile === r.profile && c.direction === r.direction && c.type === r.type);
  });
}
