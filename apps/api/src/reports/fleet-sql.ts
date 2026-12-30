// 0.150 (ux.large-fleet-aggregates, §142; docs/server-sizing.md): the
// dashboard overview and the device reports counted in the database.
//
// Until 0.150 the overview and the patch compliance, endpoint health and agent
// coverage reports read every visible computer, with its patch inventory (two
// JSON columns of up to 100 updates and 50 history entries each), into the API
// and counted there; the cost grew with every row read. Here the
// classification and the counting are SQL, and only figures, groups and the
// rows a list shows leave the database (the 5,000-device benchmark is in the
// 0.150 changelog entry and docs/server-sizing.md).
//
// Visibility is not here and never changes. The caller's own scoped `where`
// (endpointVisibilityWhere AND ACTIVE, the dashboard's; devicesWhere, the
// reports') selects the ids, through Prisma, exactly as before; every query in
// this file reads only those ids, passed as ONE bound text[] parameter
// (`unnest(...::text[])`), and every other value is bound too. No identifier, no fragment of
// a caller's input and no string is ever spliced into the SQL. It writes
// nothing.
//
// The expressions are the shared rules, written once more in SQL and proved
// equal field by field (e2e-fleet-aggregates.mjs against the in-memory
// reference, for several actors):
//   connectivity   common/connectivity.ts connectivityOf: online only with a
//                  heartbeat inside HEARTBEAT_STALE_MS (§49), never isOnline
//                  alone; agent silent is reachable without one;
//   patch          patching/compliance.ts deviceCompliance, through
//                  summary.ts buildPatchSummary: the signed posture when one is
//                  stored (its scan time patchScannedAt), else the basic scan;
//                  fresh under STALE_AFTER_MS; up to date only fresh with
//                  nothing pending;
//   warranty       warranty/vendors.ts warrantyState, and for "why is there no
//                  date" the inputs warrantyGap reads, grouped, with
//                  cleanSerial's rule as a pattern;
//   health         reports/endpoint-health.ts endpointHealth's reasons and
//                  state, for the counts; the listed rows are judged again by
//                  endpointHealth itself;
//   agent          the reports' agentType, device secret and silent rules.
//
// One documented limit: the posture is recognised by its shape (the schema
// literal, an updates array, reboot.pending a boolean, scannedAt a string),
// not by the full zod parse. Its one writer, recordPatchPosture, stores only
// Posture.parse's output and always with patchScannedAt (§142 checks both).
import { Prisma } from '@prisma/client';
import type { PrismaService } from '../prisma/prisma.service';
import { STALE_AFTER_MS } from '../patching/summary';
import { HEARTBEAT_STALE_MS } from '../common/connectivity';
import { SIGNED_STICKY_MS } from '../common/agent-identity';
import { CRITICAL_DISK_PERCENT, LOW_DISK_PERCENT } from './endpoint-health';

const DAY_MS = 86_400_000;

/** String.prototype.trim's whitespace, as one PostgreSQL bracket expression (cleanSerial trims first). */
export const SERIAL_TRIM_CLASS = '[\\t\\n\\v\\f\\r \\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff]';
/** vendors.ts SERIAL_RE's body, captured between trimmed whitespace. */
export const SERIAL_CAPTURE = `^${SERIAL_TRIM_CLASS}*([A-Za-z0-9-]{4,40})${SERIAL_TRIM_CLASS}*$`;
/** vendors.ts PLACEHOLDER's source, matched case-insensitively (~*), as its /i. */
export const SERIAL_PLACEHOLDER = '^(to be filled|default|system serial|serial ?number|none$|n\\/?a$|not applicable|not specified|1234567(89)?$|chassis serial|invalid|oem)';
/** vendors.ts cleanSerial's "all one character". */
export const SERIAL_ONE_CHAR = '^(.)\\1+$';
/** The posture's schema literal (patching/posture.ts). */
export const POSTURE_SCHEMA = 'rem0te-patch-posture/1';

export type Freshness = 'fresh' | 'stale' | 'none';
export type PatchStateSql = 'up_to_date' | 'needs_updates' | 'stale_scan' | 'no_scan';
export type ConnectivitySql = 'online' | 'agent_silent' | 'offline';
export type WarrantyStateSql = 'expired' | 'expiring_30' | 'expiring_60' | 'expiring_90' | 'active' | 'unknown';

/**
 * Every visible computer, classified: one row each, inside the database. The
 * only input rows are the ids (`$ids`, one bound array); `$now` is epoch
 * milliseconds. Nothing here leaves the database by itself: each query below
 * selects figures, groups or the few columns a list shows.
 */
/** The one place the ids enter: one bound text[], as the CTE `v`. */
function idSet(ids: string[]): Prisma.Sql {
  return Prisma.sql`v AS (SELECT DISTINCT unnest(${ids}::text[]) AS id)`;
}

function classified(ids: string[], nowMs: number): Prisma.Sql {
  return Prisma.sql`
    WITH ${idSet(ids)},
    r AS (
      SELECT e.id, e.name, e.hostname, e.platform, e."isOnline", e."lastSeenAt", e."customerId", e."siteId", e."createdAt",
        e."warrantyEndsAt", e."warrantyLookupResult", e."warrantyLookupAt", e."serialNumber" AS ep_serial,
        e."agentVersion", e."updateChannel", e."agentSha256", e."signedSeenAt",
        (i."endpointId" IS NOT NULL) AS has_inv, i.manufacturer, i.model, i."serialNumber" AS inv_serial,
        i."systemDiskFreeMb" AS disk_free, i."systemDiskTotalMb" AS disk_total, i."collectedAt",
        (n."agentSecretHash" IS NOT NULL AND n."agentSecretHash" <> '') AS secret_bound, (n."endpointId" IS NOT NULL) AS has_node,
        (jsonb_typeof(i."patchPosture") = 'object' AND i."patchPosture"->>'schema' = ${POSTURE_SCHEMA}
          AND jsonb_typeof(i."patchPosture"->'updates') = 'array' AND jsonb_typeof(i."patchPosture"->'reboot'->'pending') = 'boolean'
          AND jsonb_typeof(i."patchPosture"->'scannedAt') = 'string') IS TRUE AS p_ok,
        i."patchPosture" AS pp, i."patchScannedAt", i."updatesCheckedAt", i."pendingUpdates", i."rebootRequired" AS basic_reboot
      FROM v JOIN "Endpoint" e ON e.id = v.id
      LEFT JOIN "EndpointInventory" i ON i."endpointId" = e.id
      LEFT JOIN "RustdeskNode" n ON n."endpointId" = e.id
    ),
    -- 0.179 (perf.reports-large): every derived value once per computer. The
    -- stages below were inlined into each figure, so a value read by several
    -- figures (the patch state, the heartbeat age) was recomputed, with its
    -- JSON reads, once per reference: 2.4 s of the health report at 25,000
    -- computers. Materialised, and only scalars: never the inventory JSON.
    a AS MATERIALIZED (
      SELECT r.id, r.name, r.hostname, r.platform, r."isOnline", r."lastSeenAt", r."customerId", r."siteId", r."createdAt",
        r."warrantyLookupResult", r."warrantyLookupAt", r."agentVersion", r."updateChannel", r."agentSha256", r."signedSeenAt",
        r.has_inv, r.manufacturer, r.model, r.disk_free, r.disk_total, r."collectedAt", r.secret_bound, r.has_node,
        CASE WHEN r.p_ok THEN floor(1000 * COALESCE(extract(epoch FROM r."patchScannedAt"), extract(epoch FROM rem0te_try_timestamptz(r.pp->>'scannedAt'))))::float8
             WHEN r.has_inv THEN floor(1000 * extract(epoch FROM r."updatesCheckedAt"))::float8
             ELSE NULL END AS at_ms,
        CASE WHEN r.p_ok THEN 'signed_agent_scan' WHEN r.has_inv AND r."updatesCheckedAt" IS NOT NULL THEN 'standard_agent_scan' ELSE 'none' END AS src,
        CASE WHEN r.p_ok THEN jsonb_array_length(r.pp->'updates')
             WHEN jsonb_typeof(r."pendingUpdates") = 'array' THEN jsonb_array_length(r."pendingUpdates")
             ELSE 0 END AS pending,
        CASE WHEN r.p_ok THEN (r.pp->'reboot'->>'pending')::boolean WHEN r.has_inv THEN r.basic_reboot ELSE NULL END AS reboot,
        CASE WHEN r."lastSeenAt" IS NULL THEN NULL ELSE (1000 * extract(epoch FROM r."lastSeenAt"))::float8 END AS seen_ms,
        CASE WHEN r."warrantyEndsAt" IS NULL THEN NULL ELSE (1000 * extract(epoch FROM r."warrantyEndsAt"))::float8 END AS ends_ms,
        COALESCE(r.platform ~* 'windows', false) AS windows,
        CASE WHEN r."updateChannel" = 'signed' THEN 'signed' WHEN r."agentVersion" IS NOT NULL AND r."agentVersion" <> '' THEN 'standard' ELSE 'none' END AS agent,
        CASE WHEN r.disk_total IS NOT NULL AND r.disk_total <> 0 AND r.disk_free IS NOT NULL
             THEN floor(1000::float8 * r.disk_free / r.disk_total + 0.5) / 10 ELSE NULL END AS disk_pct,
        substring(COALESCE(r.inv_serial, r.ep_serial) FROM ${SERIAL_CAPTURE}) AS serial_core
      FROM r
    ),
    c AS (
      SELECT a.*,
        CASE WHEN a.at_ms IS NULL THEN 'none' WHEN ${nowMs}::float8 - a.at_ms > ${STALE_AFTER_MS}::float8 THEN 'stale' ELSE 'fresh' END AS fresh,
        CASE WHEN NOT a."isOnline" THEN 'offline'
             WHEN a.seen_ms IS NOT NULL AND ${nowMs}::float8 - a.seen_ms <= ${HEARTBEAT_STALE_MS}::float8 THEN 'online'
             ELSE 'agent_silent' END AS conn,
        CASE WHEN a.ends_ms IS NULL THEN 'unknown'
             WHEN a.ends_ms - ${nowMs}::float8 < 0 THEN 'expired'
             WHEN a.ends_ms - ${nowMs}::float8 < ${30 * DAY_MS}::float8 THEN 'expiring_30'
             WHEN a.ends_ms - ${nowMs}::float8 < ${60 * DAY_MS}::float8 THEN 'expiring_60'
             WHEN a.ends_ms - ${nowMs}::float8 < ${90 * DAY_MS}::float8 THEN 'expiring_90'
             ELSE 'active' END AS warranty,
        (a.serial_core IS NOT NULL AND a.serial_core !~* ${SERIAL_PLACEHOLDER} AND a.serial_core !~ ${SERIAL_ONE_CHAR}) AS serial_ok,
        CASE WHEN a.seen_ms IS NULL THEN NULL ELSE GREATEST(0, ${nowMs}::float8 - a.seen_ms) END AS since_ms,
        (CASE WHEN a."signedSeenAt" IS NULL THEN NULL
              WHEN ${nowMs}::float8 - 1000 * extract(epoch FROM a."signedSeenAt")::float8 < ${SIGNED_STICKY_MS}::float8 THEN 'recent' ELSE 'old' END) AS signed_seen
      FROM a
    ),
    k AS (
      SELECT c.*,
        CASE WHEN c.fresh = 'none' THEN 'no_scan' WHEN c.fresh = 'stale' THEN 'stale_scan' WHEN c.pending = 0 THEN 'up_to_date' ELSE 'needs_updates' END AS state
      FROM c
    )`;
}

const num = (v: unknown): number => (typeof v === 'bigint' ? Number(v) : typeof v === 'number' ? v : v === null || v === undefined ? 0 : Number(v));
const ms = (v: unknown): Date | null => (v === null || v === undefined ? null : new Date(num(v)));

// ── The dashboard overview ───────────────────────────────────────────────────

export interface OverviewCounts {
  total: number; online: number; agentSilent: number;
  patch: { total: number; fresh: number; upToDate: number; needsUpdates: number; stale: number; noScan: number; newestScanAt: Date | null; oldestFreshScanAt: Date | null };
  warranty: { expired: number; within30: number; within90: number; unknown: number };
}

export interface FlaggedRow {
  id: string; name: string; hostname: string | null; platform: string | null; isOnline: boolean; lastSeenAt: Date | null;
  customerId: string | null; siteId: string | null; conn: ConnectivitySql; scanAt: Date | null; freshness: Freshness; rebootRequired: boolean | null;
}

export interface WarrantyGapGroup {
  hasInventory: boolean; manufacturer: string | null; model: string | null; serialUsable: boolean;
  lookupResult: string | null; looked: boolean; count: number;
}

export interface OverviewFigures extends OverviewCounts {
  /** Only the computers a dashboard list names: offline, agent silent, or a restart pending. */
  flagged: FlaggedRow[];
  /** Offline computers per customer (a computer with no customer is not counted, as before). */
  offlineByCustomer: Map<string, number>;
  /**
   * The computers with no warranty date, grouped by exactly what warrantyGap
   * reads: whether there is an inventory, the maker and model, whether the
   * serial is usable (cleanSerial's rule), and the last lookup's result.
   */
  warrantyGaps: WarrantyGapGroup[];
}

/**
 * Everything the overview counts over the visible computers, in one statement:
 * connectivity, patch compliance and warranty, the flagged computers, offline
 * per customer and the warranty gaps. 0.179 (perf.dashboard-large): until
 * then four statements, each classifying every computer again; the
 * classification is materialised once (`a`, in `classified`).
 *
 * 0.199 (perf.dashboard-large): one pass. 0.179 materialised the classified
 * rows a second time (`f`) and read them four times: the figures, the flagged
 * list, offline per customer and the warranty gaps. The figures and the
 * flagged list are now one aggregate over one scan (the list is that scan's
 * rows matching its own predicate, aggregated in the same order); offline per
 * customer is counted from the flagged list, which holds every offline
 * computer with its customer (conn <> 'online' is the flag), so it is the
 * same count; and the gaps read `f` again unmaterialised, so only the
 * warranty and serial columns they group by are computed a second time over
 * `a`. The flagged rows are arrays, not objects, and come back as one text
 * value. 965 -> 731 ms for this statement at 25,000 computers, 5,910 of them
 * flagged; the predicates and every figure are unchanged.
 */
export async function overviewCounts(prisma: PrismaService, ids: string[], now: Date): Promise<OverviewFigures> {
  const [r] = await prisma.$queryRaw<Record<string, unknown>[]>(Prisma.sql`${classified(ids, now.getTime())},
    f AS NOT MATERIALIZED (SELECT * FROM k)
    SELECT count(*) AS total,
      count(*) FILTER (WHERE conn = 'online') AS online,
      count(*) FILTER (WHERE conn = 'agent_silent') AS silent,
      count(*) FILTER (WHERE fresh = 'fresh') AS fresh,
      count(*) FILTER (WHERE state = 'up_to_date') AS up,
      count(*) FILTER (WHERE state = 'needs_updates') AS needs,
      count(*) FILTER (WHERE fresh = 'stale') AS stale,
      count(*) FILTER (WHERE fresh = 'none') AS noscan,
      max(at_ms) AS newest, min(at_ms) FILTER (WHERE fresh = 'fresh') AS oldest_fresh,
      count(*) FILTER (WHERE warranty = 'expired') AS w_expired,
      count(*) FILTER (WHERE warranty = 'expiring_30') AS w_30,
      count(*) FILTER (WHERE warranty IN ('expiring_30', 'expiring_60', 'expiring_90')) AS w_90,
      count(*) FILTER (WHERE warranty = 'unknown') AS w_unknown,
      (json_agg(json_build_array(id, name, hostname, platform, "isOnline", seen_ms, "customerId", "siteId", conn, at_ms, fresh, reboot) ORDER BY "createdAt", id)
        FILTER (WHERE conn <> 'online' OR reboot IS TRUE))::text AS flagged,
      (SELECT json_agg(json_build_array(has_inv, manufacturer, model, serial_ok, result, looked, n))::text FROM (
        SELECT has_inv, manufacturer, model, serial_ok, "warrantyLookupResult" AS result, ("warrantyLookupAt" IS NOT NULL) AS looked, count(*) AS n
        FROM f WHERE warranty = 'unknown' GROUP BY 1, 2, 3, 4, 5, 6) w) AS gaps
    FROM f`);
  type Flag = [string, string, string | null, string | null, boolean, number | null, string | null, string | null, ConnectivitySql, number | null, Freshness, boolean | null];
  const flagged = (typeof r.flagged === 'string' ? JSON.parse(r.flagged) : []) as Flag[];
  const gaps = (typeof r.gaps === 'string' ? JSON.parse(r.gaps) : []) as [boolean, string | null, string | null, boolean | null, string | null, boolean, number][];
  const offlineByCustomer = new Map<string, number>();
  for (const x of flagged) if (x[8] === 'offline' && x[6] !== null) offlineByCustomer.set(x[6], (offlineByCustomer.get(x[6]) ?? 0) + 1);
  return {
    total: num(r.total), online: num(r.online), agentSilent: num(r.silent),
    patch: {
      total: num(r.total), fresh: num(r.fresh), upToDate: num(r.up), needsUpdates: num(r.needs), stale: num(r.stale), noScan: num(r.noscan),
      newestScanAt: ms(r.newest), oldestFreshScanAt: ms(r.oldest_fresh),
    },
    warranty: { expired: num(r.w_expired), within30: num(r.w_30), within90: num(r.w_90), unknown: num(r.w_unknown) },
    flagged: flagged.map(([id, name, hostname, platform, isOnline, seen, customerId, siteId, conn, at, fresh, reboot]) => ({
      id, name, hostname: hostname ?? null, platform: platform ?? null, isOnline, lastSeenAt: ms(seen), customerId: customerId ?? null, siteId: siteId ?? null,
      conn, scanAt: ms(at), freshness: fresh, rebootRequired: reboot ?? null,
    })),
    offlineByCustomer,
    warrantyGaps: gaps.map(([hasInventory, manufacturer, model, serialOk, lookupResult, looked, n]) => ({
      hasInventory, manufacturer: manufacturer ?? null, model: model ?? null,
      serialUsable: serialOk === true, lookupResult: lookupResult ?? null, looked: looked === true, count: num(n),
    })),
  };
}

// ── Patch compliance ─────────────────────────────────────────────────────────

export interface PatchGroup {
  customerId: string | null; siteId: string | null;
  total: number; fresh: number; upToDate: number; needsUpdates: number; stale: number; noScan: number;
  noScanNotWindows: number; restartPending: number; pendingUpdates: number; oldestScanMs: number | null; newestScanMs: number | null;
}

/** The patch compliance figures per customer and site; the report adds them up by customer and in total. */
export async function patchGroups(prisma: PrismaService, ids: string[], now: Date): Promise<PatchGroup[]> {
  const rows = await prisma.$queryRaw<Record<string, unknown>[]>(Prisma.sql`${classified(ids, now.getTime())}
    SELECT "customerId", "siteId", count(*) AS total,
      count(*) FILTER (WHERE fresh = 'fresh') AS fresh,
      count(*) FILTER (WHERE state = 'up_to_date') AS up,
      count(*) FILTER (WHERE state = 'needs_updates') AS needs,
      count(*) FILTER (WHERE state = 'stale_scan') AS stale,
      count(*) FILTER (WHERE state = 'no_scan') AS noscan,
      count(*) FILTER (WHERE state = 'no_scan' AND NOT windows) AS noscan_notwin,
      count(*) FILTER (WHERE fresh = 'fresh' AND reboot IS TRUE) AS restart,
      COALESCE(sum(pending) FILTER (WHERE fresh = 'fresh'), 0) AS pending,
      min(at_ms) AS oldest, max(at_ms) AS newest
    FROM k GROUP BY "customerId", "siteId"`);
  return rows.map((x) => ({
    customerId: (x.customerId as string | null) ?? null, siteId: (x.siteId as string | null) ?? null,
    total: num(x.total), fresh: num(x.fresh), upToDate: num(x.up), needsUpdates: num(x.needs), stale: num(x.stale), noScan: num(x.noscan),
    noScanNotWindows: num(x.noscan_notwin), restartPending: num(x.restart), pendingUpdates: num(x.pending),
    oldestScanMs: x.oldest === null ? null : num(x.oldest), newestScanMs: x.newest === null ? null : num(x.newest),
  }));
}

export interface PatchDeviceRow {
  id: string; name: string; hostname: string | null; platform: string | null; isOnline: boolean; lastSeenAt: Date | null;
  customerId: string | null; siteId: string | null; createdAt: Date;
  state: PatchStateSql; source: 'signed_agent_scan' | 'standard_agent_scan' | 'none'; freshness: Freshness; scanAt: Date | null; pendingCount: number; rebootRequired: boolean | null;
}

/**
 * The patch classification of computers, a few columns each and none of the
 * JSON: those not up to date for the report's list, or every one for the
 * export (`all`).
 */
export async function patchDevices(prisma: PrismaService, ids: string[], now: Date, which: 'not_up_to_date' | 'all'): Promise<PatchDeviceRow[]> {
  const rows = await prisma.$queryRaw<Record<string, unknown>[]>(Prisma.sql`${classified(ids, now.getTime())}
    SELECT id, name, hostname, platform, "isOnline", "lastSeenAt", "customerId", "siteId", "createdAt", state, src, fresh, at_ms, pending, reboot
    FROM k WHERE ${which === 'all'}::boolean OR state <> 'up_to_date' ORDER BY "createdAt", id`);
  return rows.map((x) => ({
    id: x.id as string, name: x.name as string, hostname: (x.hostname as string | null) ?? null, platform: (x.platform as string | null) ?? null,
    isOnline: x.isOnline as boolean, lastSeenAt: (x.lastSeenAt as Date | null) ?? null, customerId: (x.customerId as string | null) ?? null, siteId: (x.siteId as string | null) ?? null,
    createdAt: x.createdAt as Date,
    state: x.state as PatchStateSql, source: x.src as PatchDeviceRow['source'], freshness: x.fresh as Freshness, scanAt: ms(x.at_ms), pendingCount: num(x.pending), rebootRequired: (x.reboot as boolean | null) ?? null,
  }));
}

// ── Endpoint health ──────────────────────────────────────────────────────────

/** endpointHealth's reason codes, in the order it adds them; also the order equal counts are listed in. */
export const HEALTH_REASON_ORDER = [
  'never_reported', 'silent', 'not_reporting', 'no_agent', 'no_scan', 'scan_stale', 'updates_missing', 'restart_pending',
  'disk_unknown', 'disk_critical', 'disk_low', 'alerts_hidden', 'critical_alert', 'warning_alert',
] as const;
export type HealthReasonCode = (typeof HEALTH_REASON_ORDER)[number];
/** Each reason's level, as endpointHealth adds it. */
export const HEALTH_REASON_LEVEL: Record<HealthReasonCode, 'unhealthy' | 'attention' | 'unknown'> = {
  never_reported: 'unknown', silent: 'unhealthy', not_reporting: 'attention', no_agent: 'attention',
  no_scan: 'unknown', scan_stale: 'attention', updates_missing: 'attention', restart_pending: 'attention',
  disk_unknown: 'unknown', disk_critical: 'unhealthy', disk_low: 'attention',
  alerts_hidden: 'unknown', critical_alert: 'unhealthy', warning_alert: 'attention',
};

/**
 * 0.152 (ux.health-report-alert-counts, §144): the open alerts the health
 * report counts, read in the database under the alert reports' own rule.
 *
 * The reports' alertsWhere is MonitoringAdminService.alertWhere AND "no
 * computer, or a computer endpointVisibilityWhere(actor, businessId) lets this
 * person see" AND the site. Here the alerts are only those on `v`, the ids of
 * devicesWhere, which is that same endpointVisibilityWhere(actor, businessId)
 * AND ACTIVE AND the site; so the visibility half holds for every row by
 * construction, and what is left is alertWhere's rule on the alert's own
 * columns (`alertScope`, from which alertWhere itself is built) and the
 * report's site, each a bound value. A Business User's `endpointVisible` is
 * the same rule with the same scope (resolveScope is idempotent), so it adds
 * nothing over `v`. Counted per computer and severity as 0.149 did: CRITICAL,
 * WARNING, and anything else as info.
 */
export interface OpenAlertScope {
  /** alertScope's business: the alert's own customerId, or null for no limit. */
  customerId: string | null;
  /** alertScope's technician grants: only alerts on these computers; null for no limit. */
  endpointIds: string[] | null;
  /** The report's site: the alert's own siteId, or null for no limit. */
  siteId: string | null;
}

function openAlerts(sc: OpenAlertScope): Prisma.Sql {
  return Prisma.sql`al AS (
      SELECT x."endpointId" AS id,
        count(*) FILTER (WHERE x.severity = 'CRITICAL')::int AS critical,
        count(*) FILTER (WHERE x.severity = 'WARNING')::int AS warning,
        count(*) FILTER (WHERE x.severity NOT IN ('CRITICAL', 'WARNING'))::int AS info
      FROM v JOIN "MonitorAlert" x ON x."endpointId" = v.id
      WHERE x.state IN ('OPEN', 'ACKNOWLEDGED')
        AND (${sc.customerId}::text IS NULL OR x."customerId" = ${sc.customerId}::text)
        AND (NOT ${sc.endpointIds !== null}::boolean OR x."endpointId" = ANY(${sc.endpointIds ?? []}::text[]))
        AND (${sc.siteId}::text IS NULL OR x."siteId" = ${sc.siteId}::text)
      GROUP BY x."endpointId")`;
}

/** The open alert counts of the given computers (a list's rows, or every one for the export), under the same rule. */
export async function openAlertCounts(prisma: PrismaService, ids: string[], sc: OpenAlertScope): Promise<Map<string, { critical: number; warning: number; info: number }>> {
  const rows = await prisma.$queryRaw<Record<string, unknown>[]>(Prisma.sql`WITH ${idSet(ids)}, ${openAlerts(sc)}
    SELECT id, critical, warning, info FROM al`);
  return new Map(rows.map((x) => [x.id as string, { critical: num(x.critical), warning: num(x.warning), info: num(x.info) }]));
}

/**
 * The health classification CTE: every endpointHealth reason as a boolean,
 * then the state. `alerts` null is "alerts hidden" (no monitoring:alerts);
 * otherwise the open alerts are counted here, under `openAlerts`' rule.
 */
function health(ids: string[], nowMs: number, silentDays: number, alerts: OpenAlertScope | null): Prisma.Sql {
  const seeAlerts = alerts !== null;
  return Prisma.sql`${classified(ids, nowMs)},
    ${openAlerts(alerts ?? { customerId: null, endpointIds: [], siteId: null })},
    h0 AS (
      SELECT k.id, k.name, k.hostname, k."customerId", k."siteId", k."createdAt", -- only what the figures read: never the inventory JSON, which a materialised h would read whole
        (k.since_ms IS NULL) AS never_reported,
        (k.since_ms IS NOT NULL AND k.since_ms > ${silentDays * DAY_MS}::float8) AS silent,
        (k.since_ms IS NOT NULL AND NOT (k.since_ms > ${silentDays * DAY_MS}::float8) AND k.since_ms > ${HEARTBEAT_STALE_MS}::float8) AS not_reporting,
        (k.agent = 'none') AS no_agent,
        (k.windows AND k.state = 'no_scan') AS no_scan,
        (k.windows AND k.state = 'stale_scan') AS scan_stale,
        (k.windows AND k.state = 'needs_updates') AS updates_missing,
        (k.windows AND k.reboot IS TRUE AND k.state <> 'no_scan') AS restart_pending,
        (k.disk_pct IS NULL) AS disk_unknown,
        (k.disk_pct IS NOT NULL AND k.disk_pct < ${CRITICAL_DISK_PERCENT}::float8) AS disk_critical,
        (k.disk_pct IS NOT NULL AND NOT (k.disk_pct < ${CRITICAL_DISK_PERCENT}::float8) AND k.disk_pct < ${LOW_DISK_PERCENT}::float8) AS disk_low,
        (NOT ${seeAlerts}::boolean) AS alerts_hidden,
        (${seeAlerts}::boolean AND COALESCE(al.critical, 0) > 0) AS critical_alert,
        (${seeAlerts}::boolean AND COALESCE(al.warning, 0) > 0) AS warning_alert
      FROM k LEFT JOIN al ON al.id = k.id
    ),
    h AS (
      SELECT h0.*,
        CASE WHEN h0.silent OR h0.disk_critical OR h0.critical_alert THEN 'unhealthy'
             WHEN h0.not_reporting OR h0.no_agent OR h0.scan_stale OR h0.updates_missing OR h0.restart_pending OR h0.disk_low OR h0.warning_alert THEN 'attention'
             WHEN h0.never_reported OR h0.no_scan OR h0.disk_unknown OR h0.alerts_hidden THEN 'unknown'
             ELSE 'healthy' END AS hstate,
        (h0.never_reported::int + h0.silent::int + h0.not_reporting::int + h0.no_agent::int + h0.no_scan::int + h0.scan_stale::int
          + h0.updates_missing::int + h0.restart_pending::int + h0.disk_unknown::int + h0.disk_critical::int + h0.disk_low::int
          + h0.alerts_hidden::int + h0.critical_alert::int + h0.warning_alert::int) AS nreasons
      FROM h0
    )`;
}

export interface HealthGroup { customerId: string | null; siteId: string | null; total: number; unhealthy: number; attention: number; unknown: number; healthy: number }

export interface HealthCandidate { id: string; name: string; hostname: string | null; rank: number; reasons: number }

export interface HealthCounts { groups: HealthGroup[]; reasons: Record<HealthReasonCode, number>; candidates: HealthCandidate[] }

/**
 * The endpoint health figures: per customer and site by state, how many
 * computers carry each reason, and the computers that are not healthy with
 * what the list sorts by (the state's rank and how many reasons). 0.152: two
 * queries side by side, each classifying once with the open alerts counted
 * inside it (0.150 ran three, after reading the alerts into the API); 0.179,
 * one.
 */
export async function healthCounts(prisma: PrismaService, ids: string[], now: Date, silentDays: number, alerts: OpenAlertScope | null): Promise<HealthCounts> {
  // 0.179 (perf.reports-large): one statement, the classification materialised
  // once (`f`); until then two, each classifying every computer.
  const [row] = await prisma.$queryRaw<{ groups: Record<string, unknown>[] | null; reasons: Record<string, unknown> | null; candidates: Record<string, unknown>[] | null }[]>(Prisma.sql`${health(ids, now.getTime(), silentDays, alerts)},
    f AS MATERIALIZED (SELECT * FROM h)
    SELECT
      (SELECT json_agg(g) FROM (
        SELECT "customerId", "siteId", count(*) AS total,
          count(*) FILTER (WHERE hstate = 'unhealthy') AS unhealthy, count(*) FILTER (WHERE hstate = 'attention') AS attention,
          count(*) FILTER (WHERE hstate = 'unknown') AS unknown, count(*) FILTER (WHERE hstate = 'healthy') AS healthy
        FROM f GROUP BY "customerId", "siteId") g) AS groups,
      (SELECT row_to_json(rs) FROM (
        SELECT count(*) FILTER (WHERE never_reported) AS never_reported, count(*) FILTER (WHERE silent) AS silent,
          count(*) FILTER (WHERE not_reporting) AS not_reporting, count(*) FILTER (WHERE no_agent) AS no_agent,
          count(*) FILTER (WHERE no_scan) AS no_scan, count(*) FILTER (WHERE scan_stale) AS scan_stale,
          count(*) FILTER (WHERE updates_missing) AS updates_missing, count(*) FILTER (WHERE restart_pending) AS restart_pending,
          count(*) FILTER (WHERE disk_unknown) AS disk_unknown, count(*) FILTER (WHERE disk_critical) AS disk_critical,
          count(*) FILTER (WHERE disk_low) AS disk_low, count(*) FILTER (WHERE alerts_hidden) AS alerts_hidden,
          count(*) FILTER (WHERE critical_alert) AS critical_alert, count(*) FILTER (WHERE warning_alert) AS warning_alert
        FROM f) rs) AS reasons,
      (SELECT json_agg(json_build_object('id', id, 'name', name, 'hostname', hostname, 'rank', CASE hstate WHEN 'unhealthy' THEN 0 WHEN 'attention' THEN 1 ELSE 2 END, 'nreasons', nreasons)
          ORDER BY "createdAt", id)
        FROM f WHERE hstate <> 'healthy') AS candidates`);
  const cands = row?.candidates ?? [];
  const rs = row?.reasons ?? null;
  return {
    groups: (row?.groups ?? []).map((x) => ({
      customerId: (x.customerId as string | null) ?? null, siteId: (x.siteId as string | null) ?? null,
      total: num(x.total), unhealthy: num(x.unhealthy), attention: num(x.attention), unknown: num(x.unknown), healthy: num(x.healthy),
    })),
    reasons: Object.fromEntries(HEALTH_REASON_ORDER.map((c) => [c, num(rs?.[c])])) as Record<HealthReasonCode, number>,
    candidates: cands.map((x) => ({ id: x.id as string, name: x.name as string, hostname: (x.hostname as string | null) ?? null, rank: num(x.rank), reasons: num(x.nreasons) })),
  };
}

export interface HealthFactRow extends PatchDeviceRow {
  agentVersion: string | null; updateChannel: string | null; diskFreeMb: number | null; diskTotalMb: number | null;
}

/** What endpointHealth reads, for the given computers (a list's rows, or every one for the export), none of the JSON. */
export async function healthFacts(prisma: PrismaService, ids: string[], now: Date): Promise<HealthFactRow[]> {
  const rows = await prisma.$queryRaw<Record<string, unknown>[]>(Prisma.sql`${classified(ids, now.getTime())}
    SELECT id, name, hostname, platform, "isOnline", "lastSeenAt", "customerId", "siteId", "createdAt", state, src, fresh, at_ms, pending, reboot,
      "agentVersion", "updateChannel", disk_free, disk_total
    FROM k ORDER BY "createdAt", id`);
  return rows.map((x) => ({
    id: x.id as string, name: x.name as string, hostname: (x.hostname as string | null) ?? null, platform: (x.platform as string | null) ?? null,
    isOnline: x.isOnline as boolean, lastSeenAt: (x.lastSeenAt as Date | null) ?? null, customerId: (x.customerId as string | null) ?? null, siteId: (x.siteId as string | null) ?? null,
    createdAt: x.createdAt as Date,
    state: x.state as PatchStateSql, source: x.src as PatchDeviceRow['source'], freshness: x.fresh as Freshness, scanAt: ms(x.at_ms), pendingCount: num(x.pending), rebootRequired: (x.reboot as boolean | null) ?? null,
    agentVersion: (x.agentVersion as string | null) ?? null, updateChannel: (x.updateChannel as string | null) ?? null,
    diskFreeMb: x.disk_free === null ? null : num(x.disk_free), diskTotalMb: x.disk_total === null ? null : num(x.disk_total),
  }));
}

// ── Agent coverage ───────────────────────────────────────────────────────────

export interface AgentGroup {
  customerId: string | null; siteId: string | null;
  total: number; signed: number; standard: number; none: number; noDeviceSecret: number; silent: number; nonWindowsNoInventory: number;
}

export interface AgentVersionGroup {
  type: 'signed' | 'standard' | 'none'; agentVersion: string | null; updateChannel: string | null; agentSha256: string | null;
  /** The sticky signed rule's input, reduced to what it decides: null, inside SIGNED_STICKY_MS, or older. */
  signedSeen: 'recent' | 'old' | null; count: number;
}

export type AgentListKind = 'no_device_secret' | 'silent' | 'non_windows_no_inventory';

/** A computer on one of the coverage lists, with what the lists are ordered by. */
export interface AgentListKey { id: string; name: string; hostname: string | null; lastSeenAt: Date | null }

export interface AgentCoverageFigures {
  /** The agent coverage figures per customer and site. */
  groups: AgentGroup[];
  /** The computers grouped by what agentVersionView reads, so each group is judged once. */
  versions: AgentVersionGroup[];
  /** The computers on each coverage list, in the order the lists were read (created, then id). */
  lists: Record<AgentListKind, AgentListKey[]>;
}

/**
 * The agent coverage report's figures in one statement (`silentBeforeMs`: no
 * heartbeat since then, or never). 0.179 (perf.reports-large): until then five
 * statements, each classifying every computer again; the classification is now
 * materialised once (`f`). Each figure keeps its own predicate and order.
 */
export async function agentCoverageFigures(prisma: PrismaService, ids: string[], now: Date, silentBeforeMs: number): Promise<AgentCoverageFigures> {
  const [r] = await prisma.$queryRaw<Record<string, unknown>[]>(Prisma.sql`${classified(ids, now.getTime())},
    f AS MATERIALIZED (SELECT *, (seen_ms IS NULL OR seen_ms < ${silentBeforeMs}::float8) AS is_silent, (NOT windows AND "collectedAt" IS NULL) AS nonwin_noinv FROM k)
    SELECT
      (SELECT json_agg(g) FROM (
        SELECT "customerId", "siteId", count(*) AS total,
          count(*) FILTER (WHERE agent = 'signed') AS signed, count(*) FILTER (WHERE agent = 'standard') AS standard, count(*) FILTER (WHERE agent = 'none') AS none,
          count(*) FILTER (WHERE NOT secret_bound) AS nosecret,
          count(*) FILTER (WHERE is_silent) AS silent,
          count(*) FILTER (WHERE nonwin_noinv) AS nonwin
        FROM f GROUP BY "customerId", "siteId") g) AS groups,
      (SELECT json_agg(v ORDER BY v.first, v.agent, v."agentVersion", v."updateChannel", v."agentSha256", v.signed_seen) FROM (
        SELECT agent, "agentVersion", "updateChannel", "agentSha256", signed_seen, count(*) AS n, min("createdAt") AS first
        FROM f GROUP BY 1, 2, 3, 4, 5) v) AS versions,
      (SELECT json_agg(json_build_object('id', id, 'name', name, 'hostname', hostname, 'seen', seen_ms) ORDER BY "createdAt", id) FROM f WHERE NOT secret_bound) AS no_device_secret,
      (SELECT json_agg(json_build_object('id', id, 'name', name, 'hostname', hostname, 'seen', seen_ms) ORDER BY "createdAt", id) FROM f WHERE is_silent) AS silent,
      (SELECT json_agg(json_build_object('id', id, 'name', name, 'hostname', hostname, 'seen', seen_ms) ORDER BY "createdAt", id) FROM f WHERE nonwin_noinv) AS non_windows_no_inventory`);
  const list = (v: unknown): AgentListKey[] => ((v as Record<string, unknown>[] | null) ?? []).map((x) => ({
    id: x.id as string, name: x.name as string, hostname: (x.hostname as string | null) ?? null, lastSeenAt: ms(x.seen),
  }));
  return {
    groups: ((r.groups as Record<string, unknown>[] | null) ?? []).map((x) => ({
      customerId: (x.customerId as string | null) ?? null, siteId: (x.siteId as string | null) ?? null,
      total: num(x.total), signed: num(x.signed), standard: num(x.standard), none: num(x.none),
      noDeviceSecret: num(x.nosecret), silent: num(x.silent), nonWindowsNoInventory: num(x.nonwin),
    })),
    versions: ((r.versions as Record<string, unknown>[] | null) ?? []).map((x) => ({
      type: x.agent as AgentVersionGroup['type'], agentVersion: (x.agentVersion as string | null) ?? null, updateChannel: (x.updateChannel as string | null) ?? null,
      agentSha256: (x.agentSha256 as string | null) ?? null, signedSeen: (x.signed_seen as 'recent' | 'old' | null) ?? null, count: num(x.n),
    })),
    lists: { no_device_secret: list(r.no_device_secret), silent: list(r.silent), non_windows_no_inventory: list(r.non_windows_no_inventory) },
  };
}

/**
 * 0.174 (rep.drilldowns, §164): the ids among `ids` in one report figure's
 * class, by the same classification the figures are counted with. The drill
 * is one bound text value compared inside a fixed CASE: it chooses a branch,
 * it never becomes SQL. Each branch is the exact predicate its figure counts:
 *   patch.*            patchGroups' state / fresh AND reboot;
 *   agent.signed …     agentGroups' type;
 *   agent.no_device_secret, .silent, .non_windows_no_inventory   agentListIds';
 *   warranty.*         the warranty report's states (within_60 and within_90
 *                      are cumulative, as its figures are).
 * An unknown drill matches nothing (the ELSE), never everything.
 */
export async function drillIds(prisma: PrismaService, ids: string[], now: Date, drill: string, silentBeforeMs: number): Promise<string[]> {
  if (!ids.length) return [];
  const rows = await prisma.$queryRaw<{ id: string }[]>(Prisma.sql`${classified(ids, now.getTime())}
    SELECT id FROM k WHERE (CASE ${drill}::text
      WHEN 'patch.up_to_date' THEN state = 'up_to_date'
      WHEN 'patch.needs_updates' THEN state = 'needs_updates'
      WHEN 'patch.coverage_gap' THEN state IN ('stale_scan', 'no_scan')
      WHEN 'patch.stale_scan' THEN state = 'stale_scan'
      WHEN 'patch.no_scan' THEN state = 'no_scan'
      WHEN 'patch.restart_pending' THEN fresh = 'fresh' AND reboot IS TRUE
      WHEN 'agent.signed' THEN agent = 'signed'
      WHEN 'agent.standard' THEN agent = 'standard'
      WHEN 'agent.none' THEN agent = 'none'
      WHEN 'agent.no_device_secret' THEN NOT secret_bound
      WHEN 'agent.silent' THEN seen_ms IS NULL OR seen_ms < ${silentBeforeMs}::float8
      WHEN 'agent.non_windows_no_inventory' THEN NOT windows AND "collectedAt" IS NULL
      WHEN 'warranty.expired' THEN warranty = 'expired'
      WHEN 'warranty.within_30' THEN warranty = 'expiring_30'
      WHEN 'warranty.within_60' THEN warranty IN ('expiring_30', 'expiring_60')
      WHEN 'warranty.within_90' THEN warranty IN ('expiring_30', 'expiring_60', 'expiring_90')
      WHEN 'warranty.active' THEN warranty = 'active'
      WHEN 'warranty.unknown' THEN warranty = 'unknown'
      WHEN 'patch.fresh' THEN fresh = 'fresh'
      WHEN 'agent.all' THEN true
      ELSE false END) IS TRUE`);
  return rows.map((x) => x.id);
}

/**
 * 0.182 (rep.drilldowns-health, §172): the ids among `ids` in one endpoint
 * health figure: a state, or one of endpointHealth's reasons. The same
 * `health` CTE healthCounts counts with, the open alerts counted under the
 * same OpenAlertScope (the reader's own alert grants; null is alerts hidden),
 * so a figure and its list agree for whoever reads both. The drill is one
 * bound text value inside a fixed CASE; an unknown one matches nothing.
 */
export async function healthDrillIds(prisma: PrismaService, ids: string[], now: Date, silentDays: number, alerts: OpenAlertScope | null, drill: string): Promise<string[]> {
  if (!ids.length) return [];
  const rows = await prisma.$queryRaw<{ id: string }[]>(Prisma.sql`${health(ids, now.getTime(), silentDays, alerts)}
    SELECT id FROM h WHERE (CASE ${drill}::text
      WHEN 'health.unhealthy' THEN hstate = 'unhealthy'
      WHEN 'health.attention' THEN hstate = 'attention'
      WHEN 'health.unknown' THEN hstate = 'unknown'
      WHEN 'health.healthy' THEN hstate = 'healthy'
      WHEN 'health.never_reported' THEN never_reported
      WHEN 'health.silent' THEN silent
      WHEN 'health.not_reporting' THEN not_reporting
      WHEN 'health.no_agent' THEN no_agent
      WHEN 'health.no_scan' THEN no_scan
      WHEN 'health.scan_stale' THEN scan_stale
      WHEN 'health.updates_missing' THEN updates_missing
      WHEN 'health.restart_pending' THEN restart_pending
      WHEN 'health.disk_unknown' THEN disk_unknown
      WHEN 'health.disk_critical' THEN disk_critical
      WHEN 'health.disk_low' THEN disk_low
      WHEN 'health.alerts_hidden' THEN alerts_hidden
      WHEN 'health.critical_alert' THEN critical_alert
      WHEN 'health.warning_alert' THEN warning_alert
      ELSE false END) IS TRUE`);
  return rows.map((x) => x.id);
}

// ── Offline time ─────────────────────────────────────────────────────────────

/** One OFFLINE alert, reduced to what the offline time report reads of it. */
export interface OfflineAlertFacts {
  /** state is RESOLVED and resolvedAt is set: the episode ended then. */
  resolvedMs: number | null;
  /** state is not RESOLVED. */
  open: boolean;
  /** resolvedById is set (not null, not empty): a person resolved it. */
  byPerson: boolean;
  /** resolveNote starts with "Cleared" (the monitor's own clear: the computer reconnected). */
  cleared: boolean;
  firstSeenMs: number;
  /** detail.lastSeenAt when it is a JSON string, else null: the only part of `detail` the report reads. */
  lastSeenAt: string | null;
}

/** A computer's OFFLINE alerts, in the order the report reads them, with the customer and site of the first. */
export interface OfflineDeviceAlerts {
  endpointId: string; name: string; hostname: string | null;
  customerId: string | null; siteId: string | null;
  alerts: OfflineAlertFacts[];
}

/**
 * 0.199 (perf.reports-large): the offline time report's OFFLINE alerts, per
 * computer. The caller chooses the alerts through Prisma, ids only, under the
 * report's own where (alertsWhere AND OFFLINE AND the period, counted and
 * capped first); this only reads those. The computers come in the order of
 * their first alert (first seen, then id), each with its alerts in that order
 * and the customer and site of that first alert: exactly the order and the
 * values the report's loop met them in when it read every alert in that order.
 *
 * Each alert is reduced here to what the report reads: whether it is open,
 * when it ended (RESOLVED with a resolvedAt), whether a person resolved it
 * (a non-empty resolvedById), whether its note starts with "Cleared" (LIKE
 * 'Cleared%' is /^Cleared/: a plain prefix, case-sensitive), when it was first
 * seen, and detail.lastSeenAt only when it is a JSON string (the report
 * parses that itself). Until 0.199 the report read every column of every
 * alert through Prisma, `detail` whole, then the computers, customers and
 * sites by id: about 1.4 s at 16,000 alerts, nearly all of it Prisma building
 * objects. One text value comes back.
 */
export async function offlineAlertsByDevice(prisma: PrismaService, ids: string[]): Promise<OfflineDeviceAlerts[]> {
  const [r] = await prisma.$queryRaw<{ rows: string | null }[]>(Prisma.sql`WITH ${idSet(ids)},
    x AS (
      SELECT a."endpointId", a."customerId", a."siteId", row_number() OVER (ORDER BY a."firstSeenAt", a.id) AS rn,
        json_build_array(
          CASE WHEN a.state = 'RESOLVED' AND a."resolvedAt" IS NOT NULL THEN (extract(epoch FROM a."resolvedAt") * 1000)::float8 ELSE NULL END,
          a.state <> 'RESOLVED',
          COALESCE(a."resolvedById" <> '', false),
          COALESCE(a."resolveNote" LIKE 'Cleared%', false),
          (extract(epoch FROM a."firstSeenAt") * 1000)::float8,
          CASE WHEN jsonb_typeof(a.detail -> 'lastSeenAt') = 'string' THEN a.detail ->> 'lastSeenAt' ELSE NULL END) AS facts
      FROM v JOIN "MonitorAlert" a ON a.id = v.id
    ),
    d AS (
      SELECT x."endpointId" AS e, min(x.rn) AS first,
        (array_agg(x."customerId" ORDER BY x.rn))[1] AS c, (array_agg(x."siteId" ORDER BY x.rn))[1] AS s,
        json_agg(x.facts ORDER BY x.rn) AS alerts
      FROM x GROUP BY x."endpointId"
    )
    SELECT json_agg(json_build_array(d.e, n.name, n.hostname, d.c, d.s, d.alerts) ORDER BY d.first)::text AS rows
    FROM d JOIN "Endpoint" n ON n.id = d.e`);
  const rows = (r?.rows ? JSON.parse(r.rows) : []) as [string, string, string | null, string | null, string | null, [number | null, boolean, boolean, boolean, number, string | null][]][];
  return rows.map(([endpointId, name, hostname, customerId, siteId, alerts]) => ({
    endpointId, name, hostname, customerId, siteId,
    alerts: alerts.map(([resolvedMs, open, byPerson, cleared, firstSeenMs, lastSeenAt]) => ({ resolvedMs, open, byPerson, cleared, firstSeenMs, lastSeenAt })),
  }));
}

// ── Alert frequency ──────────────────────────────────────────────────────────

/**
 * One group's figures, as the alert frequency report's `summarise` counts
 * them, before its arithmetic. The time-to-resolve figures stay in TypeScript
 * (reports.service.ts alertFigures): this returns their exact integer inputs,
 * milliseconds, never a rounded or averaged value.
 */
export interface AlertFigures {
  raised: number; critical: number; warning: number; info: number; inMaintenance: number; open: number;
  resolved: number; resolvedByPerson: number; resolvedByMonitor: number;
  /** Sum of the resolved alerts' times to resolve, ms, as exact decimal text; null with none resolved. */
  ttrSum: string | null;
  /** Sum of their absolute values, exact text: the caller's proof that no JavaScript partial sum could round. */
  ttrAbsSum: string | null;
  ttrMax: number | null;
  /** The sorted times' two middle values (0-based (n-1)>>1 and n>>1); equal when n is odd. */
  ttrLo: number | null;
  ttrHi: number | null;
}

/** A group's first alert's customer, site, computer and kind (the report's make(l[0])), with its figures. */
export interface AlertGroup extends AlertFigures {
  customer: { id: string; name: string } | null;
  site: { id: string; name: string } | null;
  device: { id: string; name: string; hostname: string | null } | null;
  kind: string;
}

export interface AlertFrequencyFigures {
  totals: AlertFigures;
  /** Each grouping in the order its first alert was raised (first seen, then id): the report's Map order, before its sort. */
  byBusiness: AlertGroup[];
  bySite: AlertGroup[];
  /** Only the first `computersTop` by the report's own order (most raised, then first alert), in first-alert order. */
  byComputer: AlertGroup[];
  /** How many computer groups there are in all. */
  byComputerTotal: number;
  byMonitor: AlertGroup[];
  /** The alerts' own endpointId (not empty), distinct, for alertSets' five sets (one grouped pass per computer). */
  drills: { raised: string[]; critical: string[]; warning: string[]; info: string[]; open: string[] };
}

/** summarise's counts and sums over the rows of `x` in scope (one group, or all). */
const ALERT_COUNTS = Prisma.sql`count(*)::int AS raised,
        count(*) FILTER (WHERE x.sev = 'CRITICAL')::int AS critical,
        count(*) FILTER (WHERE x.sev = 'WARNING')::int AS warning,
        count(*) FILTER (WHERE x.sev = 'INFO')::int AS info,
        count(*) FILTER (WHERE x.suppressed)::int AS in_maintenance,
        count(*) FILTER (WHERE x.st <> 'RESOLVED')::int AS open,
        count(*) FILTER (WHERE x.done)::int AS resolved,
        count(*) FILTER (WHERE x.done AND x.by_person)::int AS by_person,
        count(*) FILTER (WHERE x.done AND NOT x.by_person)::int AS by_monitor,
        sum(x.ttr)::text AS ttr_sum, sum(abs(x.ttr))::text AS ttr_abs, max(x.ttr) AS ttr_max`;

/**
 * The groupings, each by the report's own key strings (the ones its Map
 * used, reports.service.ts alertFrequencyInMemory, computed once per alert in
 * `x`). Only hashable aggregates: the order comes from `first` (the group's
 * first alert), never from a key, and only the keys' equality is used.
 *
 *   gs   customer, site and monitor kind, and the totals, in one pass
 *        (GROUPING SETS; gid is GROUPING(kb, ks, km): 3 customer, 5 site,
 *        6 monitor, 7 totals), each with its resolved alerts' times
 *        (unordered; the middle two are picked in TypeScript);
 *   gc   the computer groups, counts only, cut to the report's page (most
 *        raised, then first-alert order, which is where its stable sort by
 *        raised puts them), with how many there are in all;
 *   gct  the times of only those groups' alerts: an array per computer
 *        group made every group a separate allocation and spilled the hash
 *        table to disk at 10,000 computers.
 */
function alertGroups(computersTop: number): Prisma.Sql {
  return Prisma.sql`gs AS MATERIALIZED (
      SELECT GROUPING(x.kb, x.ks, x.km) AS gid, x.kb, x.ks, x.km, min(x.rn) AS first, ${ALERT_COUNTS},
        array_agg(x.ttr) FILTER (WHERE x.done) AS ttrs
      FROM x GROUP BY GROUPING SETS ((x.kb), (x.ks), (x.km), ())
    ),
    gc AS MATERIALIZED (
      SELECT g0.*, count(*) OVER () AS total
      FROM (SELECT x.kc, min(x.rn) AS first, ${ALERT_COUNTS} FROM x GROUP BY x.kc) g0
      ORDER BY g0.raised DESC, g0.first LIMIT ${computersTop}::int
    ),
    gct AS (
      SELECT x.kc, array_agg(x.ttr) FILTER (WHERE x.done) AS ttrs FROM x JOIN gc ON gc.kc = x.kc GROUP BY x.kc
    )`;
}
const GID_TOTALS = 7;
const GID_BUSINESS = 3;
const GID_SITE = 5;
const GID_MONITOR = 6;
const ALERT_FIGURES_OUT = Prisma.sql`g.raised, g.critical, g.warning, g.info, g.in_maintenance, g.open, g.resolved, g.by_person, g.by_monitor,
        g.ttr_sum, g.ttr_abs, g.ttr_max, g.ttrs`;

/**
 * A grouping's groups (`g`: first, the figures and ttrs, and total), each with
 * its first alert (the row numbered `first`) joined back for its customer,
 * site, computer and kind and their names by id, in first-alert order.
 */
function namedGroups(groups: Prisma.Sql): Prisma.Sql {
  // OFFSET 0 keeps the names joined to the groups' first rows only, never to every alert.
  return Prisma.sql`(SELECT json_build_array(COALESCE(max(g.total), 0),
        COALESCE(json_agg(json_build_array(c.id, c.name, s.id, s.name, e.id, e.name, e.hostname, g.kind, ${ALERT_FIGURES_OUT}) ORDER BY g.first), '[]'::json))
      FROM (SELECT g0.*, f.cid, f.sid, f.did, f.kind FROM (${groups}) g0 JOIN x f ON f.rn = g0.first OFFSET 0) g
        LEFT JOIN "Customer" c ON c.id = g.cid
        LEFT JOIN "Site" s ON s.id = g.sid
        LEFT JOIN "Endpoint" e ON e.id = g.did)`;
}
const setOf = (gid: number) => Prisma.sql`SELECT gs.*, count(*) OVER () AS total FROM gs WHERE gs.gid = ${gid}::int`;

type FiguresTuple = [number, number, number, number, number, number, number, number, number, string | null, string | null, number | null, number[] | null];
/**
 * The two middle values are picked here, from the group's times sorted as the
 * report's median() sorts them, (a, b) => a - b: sorting in the database
 * (an ordered aggregate) made every grouping a sort of every alert, about
 * five times the statement's time; unordered, each grouping is one hash pass.
 */
function figuresOf(t: FiguresTuple): AlertFigures {
  const [raised, critical, warning, info, inMaintenance, open, resolved, resolvedByPerson, resolvedByMonitor, ttrSum, ttrAbsSum, ttrMax, ttrs] = t;
  const sorted = (ttrs ?? []).sort((a, b) => a - b);
  const n = sorted.length;
  return {
    raised, critical, warning, info, inMaintenance, open, resolved, resolvedByPerson, resolvedByMonitor, ttrSum, ttrAbsSum, ttrMax,
    ttrLo: n ? sorted[(n - 1) >> 1] : null, ttrHi: n ? sorted[n >> 1] : null,
  };
}

/**
 * 0.299 (perf.alert-frequency-sql): the alert frequency report's counting.
 * The caller chooses the alerts through Prisma, ids only, under the report's
 * own where (alertsWhere AND the period, counted and capped first); this reads
 * only those, takes each one's customer, site and computer id (an empty id
 * names nothing, as common/related.ts's lookups; the three foreign keys, ON
 * DELETE CASCADE or SET NULL, mean any other id names a row that exists, so
 * the keys are the ids related.ts would have found), numbers them in the report's
 * order (first seen, then id) and groups them by the report's own key
 * strings (alertGroups). Each group carries its first alert's names, which is what the
 * report's make(l[0]) read. Times to resolve are whole milliseconds from the
 * timestamp(3) columns (extract is exact numeric in PostgreSQL 14 and later).
 * Until 0.299 every alert came back through Prisma with its customer, site and
 * computer, and the report counted in JavaScript: 1.6 s of API CPU a call at
 * 10,000 devices (R16, simulated). One text value comes back.
 */
export async function alertFrequencyFigures(prisma: PrismaService, ids: string[], computersTop: number): Promise<AlertFrequencyFigures> {
  const [r] = await prisma.$queryRaw<{ figures: string }[]>(Prisma.sql`WITH ${idSet(ids)},
    x0 AS (
      SELECT a.kind, a.severity::text AS sev, a.state::text AS st, a.suppressed,
        NULLIF(a."customerId", '') AS cid, NULLIF(a."siteId", '') AS sid, NULLIF(a."endpointId", '') AS did,
        row_number() OVER (ORDER BY a."firstSeenAt", a.id) AS rn,
        (a.state = 'RESOLVED' AND a."resolvedAt" IS NOT NULL) AS done,
        COALESCE(a."resolvedById" <> '', false) AS by_person,
        CASE WHEN a.state = 'RESOLVED' AND a."resolvedAt" IS NOT NULL
          THEN ((extract(epoch FROM a."resolvedAt") - extract(epoch FROM a."firstSeenAt")) * 1000)::bigint ELSE NULL END AS ttr
      FROM v JOIN "MonitorAlert" a ON a.id = v.id
    ),
    x AS MATERIALIZED (
      SELECT x0.*,
        COALESCE(x0.cid, '') AS kb,
        COALESCE(x0.cid, '') || '|' || COALESCE(x0.sid, '') AS ks,
        COALESCE(x0.did, 'site:' || COALESCE(x0.sid, '')) AS kc,
        x0.kind AS km
      FROM x0
    ),
    ${alertGroups(computersTop)}
    SELECT json_build_array(
      (SELECT json_build_array(${ALERT_FIGURES_OUT}) FROM gs g WHERE g.gid = ${GID_TOTALS}::int),
      ${namedGroups(setOf(GID_BUSINESS))},
      ${namedGroups(setOf(GID_SITE))},
      ${namedGroups(Prisma.sql`SELECT gc.*, gct.ttrs FROM gc LEFT JOIN gct ON gct.kc = gc.kc`)},
      ${namedGroups(setOf(GID_MONITOR))},
      (SELECT COALESCE(json_agg(json_build_array(d.did, d.critical, d.warning, d.info, d.open)), '[]'::json)
        FROM (SELECT x.did, bool_or(x.sev = 'CRITICAL') AS critical, bool_or(x.sev = 'WARNING') AS warning, bool_or(x.sev = 'INFO') AS info,
            bool_or(x.st <> 'RESOLVED') AS open
          FROM x WHERE x.did IS NOT NULL GROUP BY x.did) d)
    )::text AS figures`);
  type GroupTuple = [string | null, string | null, string | null, string | null, string | null, string | null, string | null, string, ...FiguresTuple];
  type Grouping = [number, GroupTuple[]];
  const [totals, [, byBusiness], [, bySite], [byComputerTotal, byComputer], [, byMonitor], perDevice] = JSON.parse(r.figures) as [FiguresTuple, Grouping, Grouping, Grouping, Grouping, [string, boolean, boolean, boolean, boolean][]];
  const group = (g: GroupTuple): AlertGroup => {
    const [cid, cname, sid, sname, did, dname, dhost, kind, ...fig] = g;
    return {
      customer: cid === null ? null : { id: cid, name: cname as string },
      site: sid === null ? null : { id: sid, name: sname as string },
      device: did === null ? null : { id: did, name: dname as string, hostname: dhost },
      kind, ...figuresOf(fig as FiguresTuple),
    };
  };
  const drills: AlertFrequencyFigures['drills'] = { raised: [], critical: [], warning: [], info: [], open: [] };
  for (const [eid, critical, warning, info, open] of perDevice) {
    drills.raised.push(eid);
    if (critical) drills.critical.push(eid);
    if (warning) drills.warning.push(eid);
    if (info) drills.info.push(eid);
    if (open) drills.open.push(eid);
  }
  return {
    totals: figuresOf(totals),
    byBusiness: byBusiness.map(group), bySite: bySite.map(group), byComputer: byComputer.map(group), byComputerTotal, byMonitor: byMonitor.map(group),
    drills,
  };
}

/** A computer the work queue's coverage cause reads, with its critical findings. */
export interface CriticalFindingsOf {
  endpointId: string; name: string; hostname: string | null; customerId: string | null; siteId: string | null; platform: string | null;
  findings: { controlId: string; status: string; checkedAt: Date }[];
}

/**
 * 0.197.4 (perf.dashboard-large): the work queue's stale-coverage cause
 * (dashboard/queue-causes.service.ts coverage). The critical findings of the
 * given computers (the Security Center's scope, chosen by the caller through
 * Prisma), at most `max` findings, with the device columns that cause reads.
 * The rule (which control is critical for which platform, and when a result is
 * unknown) stays in TypeScript; this only reads.
 *
 * 0.199 (perf.dashboard-large): grouped per computer and returned as one text
 * value. 0.197.4 returned one row per finding (16,668 at 25,000 computers,
 * each repeating its computer's columns), and Prisma turning those rows into
 * objects was about 0.3 s of the cause's 0.45 s read. The same findings are
 * read, under the same limit applied to findings as before; only their shape
 * changes.
 */
export async function criticalFindings(prisma: PrismaService, ids: string[], controlIds: string[], max: number): Promise<CriticalFindingsOf[]> {
  const [r] = await prisma.$queryRaw<{ rows: string | null }[]>(Prisma.sql`WITH ${idSet(ids)},
    fd AS (
      SELECT f."endpointId", f."controlId", f."status", f."checkedAt"
        FROM "EndpointSecurityFinding" f
        JOIN v ON v.id = f."endpointId"
        JOIN "Endpoint" e ON e.id = f."endpointId"
       WHERE f."controlId" = ANY(${controlIds}::text[])
       LIMIT ${max}
    )
    SELECT json_agg(json_build_array(e.id, e."name", e."hostname", e."customerId", e."siteId", e."platform", d.fs))::text AS rows
      FROM (SELECT fd."endpointId", json_agg(json_build_array(fd."controlId", fd."status", (extract(epoch FROM fd."checkedAt") * 1000)::float8)) AS fs
              FROM fd GROUP BY fd."endpointId") d
      JOIN "Endpoint" e ON e.id = d."endpointId"`);
  const rows = (r?.rows ? JSON.parse(r.rows) : []) as [string, string, string | null, string | null, string | null, string | null, [string, string, number][]][];
  return rows.map(([endpointId, name, hostname, customerId, siteId, platform, fs]) => ({
    endpointId, name, hostname, customerId, siteId, platform,
    findings: fs.map(([controlId, status, checkedMs]) => ({ controlId, status, checkedAt: new Date(checkedMs) })),
  }));
}

/**
 * 0.279 (dm.inventory-state, §286): common/inventory-state.ts inventoryStateOf
 * in SQL, over a row aliased `e` of "Endpoint". The same five states, in the
 * same order of precedence (retired, pending, stale, offline, active); the
 * stale cutoff is `nowMs - staleMs` (inventoryStaleMs of the setting), a
 * computer never seen counted from its creation, and a heartbeat exactly at
 * the cutoff is current. Offline is connectivityOf's: not isOnline. Both
 * values are bound; nothing is spliced. Proved equal to inventoryStateOf, row
 * by row, by e2e-fleet-aggregates.mjs. The device list's inventory filter is
 * this expression; its rows show inventoryStateOf.
 */
export function inventoryStateSql(nowMs: number, staleMs: number): Prisma.Sql {
  return Prisma.sql`(CASE WHEN e."status" = 'ARCHIVED' THEN 'retired'
      WHEN e."status" = 'PENDING_ENROLLMENT' THEN 'pending'
      WHEN (1000 * extract(epoch FROM coalesce(e."lastSeenAt", e."createdAt")))::float8 < ${nowMs - staleMs}::float8 THEN 'stale'
      WHEN NOT e."isOnline" THEN 'offline'
      ELSE 'active' END)`;
}

/** Each of `ids` with its inventory state, classified in the database (inventoryStateSql). */
export async function inventoryStates(prisma: PrismaService, ids: string[], now: Date, staleMs: number): Promise<Map<string, string>> {
  if (!ids.length) return new Map();
  const rows = await prisma.$queryRaw<{ id: string; state: string }[]>(Prisma.sql`WITH ${idSet(ids)}
    SELECT e.id, ${inventoryStateSql(now.getTime(), staleMs)} AS state
      FROM v JOIN "Endpoint" e ON e.id = v.id`);
  return new Map(rows.map((r) => [r.id, r.state]));
}

// ── Services roll-up (0.286, §293, rep.services-rollup) ────────────────────────

/**
 * What each customer's computers are covered by, counted in the database: the
 * supported-service inventory ClientSt0r's quoting (feature 6) reads, as
 * counts and facts only — never a price, an eligibility verdict or a figure
 * for an invoice. Per customer, for the visible ids only (the same `v`):
 *
 *   per computer, counted   agent type (the reports' agent rule, `classified`);
 *                           signed actions (the signed agent or the Linux
 *                           worker advertises at least one catalog action);
 *                           patch policy (named live by a patch policy;
 *                           excluded by its own setting); a backup asset linked
 *                           to it; a current (confirmed) LAPS escrow;
 *   per customer, as set    monitoring rules (enabled, the customer's own, and
 *                           the global ones that reach it); MDM connectors
 *                           (enabled) and mobile devices; session recording
 *                           (the customer's own mode, null when it inherits the
 *                           MSP default, which the caller resolves); LAPS
 *                           policy; automatic remediation (switch and active
 *                           rules).
 *
 * A computer with no customer is grouped under null. A setting with no row is
 * `null` (not configured), which the report says in words; nothing is
 * guessed. It writes nothing.
 */
export interface ServicesRow {
  customerId: string | null;
  computers: number;
  agent: { signed: number; standard: number; none: number };
  signedActions: number;
  patch: { covered: number; excluded: number };
  backupsLinked: number;
  lapsEscrowed: number;
  monitorRules: { customer: number; global: number };
  mdm: { connectors: number; mobileDevices: number };
  sessionRecordingMode: string | null;
  lapsPolicy: boolean | null;
  remediation: { enabled: boolean | null; activeRules: number };
}

export async function servicesRollup(prisma: PrismaService, ids: string[], now: Date): Promise<ServicesRow[]> {
  if (!ids.length) return [];
  const rows = await prisma.$queryRaw<Record<string, unknown>[]>(Prisma.sql`${classified(ids, now.getTime())},
    d AS MATERIALIZED (
      SELECT k.id, k."customerId", k.agent,
        (cardinality(e."agentActions") > 0 OR cardinality(e."linuxWorkerActions") > 0) AS signed_actions,
        EXISTS (SELECT 1 FROM "PatchPolicyComputer" pc WHERE pc."endpointId" = k.id AND pc.live) AS patch_covered,
        (e."patchPolicyMode" = 'exclude') AS patch_excluded,
        EXISTS (SELECT 1 FROM "BackupProtectedAsset" b WHERE b."endpointId" = k.id) AS backup_linked,
        EXISTS (SELECT 1 FROM "LocalAdminEscrow" l WHERE l."endpointId" = k.id AND l.state = 'current') AS laps_escrowed
      FROM k JOIN "Endpoint" e ON e.id = k.id
    ),
    g AS (
      SELECT "customerId", count(*) AS computers,
        count(*) FILTER (WHERE agent = 'signed') AS signed, count(*) FILTER (WHERE agent = 'standard') AS standard, count(*) FILTER (WHERE agent = 'none') AS none,
        count(*) FILTER (WHERE signed_actions) AS signed_actions,
        count(*) FILTER (WHERE patch_covered) AS patch_covered, count(*) FILTER (WHERE patch_excluded) AS patch_excluded,
        count(*) FILTER (WHERE backup_linked) AS backup_linked, count(*) FILTER (WHERE laps_escrowed) AS laps_escrowed
      FROM d GROUP BY "customerId"
    )
    SELECT g.*,
      (SELECT count(*) FROM "MonitorRule" m WHERE m.enabled AND m."customerId" = g."customerId") AS rules_customer,
      (SELECT count(*) FROM "MonitorRule" m WHERE m.enabled AND m."scopeKey" = 'global') AS rules_global,
      (SELECT count(*) FROM "MdmConnector" c WHERE c.enabled AND c."customerId" = g."customerId") AS mdm_connectors,
      (SELECT count(*) FROM "MobileDevice" md WHERE md."customerId" = g."customerId") AS mobile_devices,
      (SELECT s.mode FROM "SessionRecordingSetting" s WHERE s."customerId" = g."customerId") AS rec_mode,
      (SELECT p.enabled FROM "LocalAdminPolicy" p WHERE p."customerId" = g."customerId") AS laps_policy,
      (SELECT a.enabled FROM "AutoRemediationSetting" a WHERE a."customerId" = g."customerId") AS remediation_enabled,
      (SELECT count(*) FROM "AutoRemediationRule" ar WHERE ar."customerId" = g."customerId" AND ar.status = 'ACTIVE') AS remediation_rules
    FROM g ORDER BY g."customerId" NULLS LAST`);
  return rows.map((x) => ({
    customerId: (x.customerId as string | null) ?? null,
    computers: num(x.computers),
    agent: { signed: num(x.signed), standard: num(x.standard), none: num(x.none) },
    signedActions: num(x.signed_actions),
    patch: { covered: num(x.patch_covered), excluded: num(x.patch_excluded) },
    backupsLinked: num(x.backup_linked),
    lapsEscrowed: num(x.laps_escrowed),
    monitorRules: { customer: num(x.rules_customer), global: num(x.rules_global) },
    mdm: { connectors: num(x.mdm_connectors), mobileDevices: num(x.mobile_devices) },
    sessionRecordingMode: (x.rec_mode as string | null) ?? null,
    lapsPolicy: (x.laps_policy as boolean | null) ?? null,
    remediation: { enabled: (x.remediation_enabled as boolean | null) ?? null, activeRules: num(x.remediation_rules) },
  }));
}
