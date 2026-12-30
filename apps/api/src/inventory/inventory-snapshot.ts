import { createHash } from 'node:crypto';
import { connectivityOf, type Connectivity } from '../common/connectivity';
import { inventoryStateOf, retiredReasonOf, isBillingExclusion, INVENTORY_STATES, type InventoryState } from '../common/inventory-state';
import { isLinuxPlatform, isMacPlatform, isWindowsPlatform } from '../common/platform';

/**
 * 0.285 (dm.inventory-snapshots, §292): an inventory snapshot's members, its
 * counts, its digest and its changes, worked out in this one place. Pure: no
 * database, no clock (the caller passes `now`). InventorySnapshotsService
 * reads the computers and writes the rows; the unit test
 * (unit-inventory-snapshot.mjs) and the e2e replay read this file.
 *
 * A member is one computer of the customer as it was at `takenAt`, every
 * computer the customer has, retired ones included (they stay listed with
 * their reason). Its fields and their names are P24's member
 * (INTEGRATION_COORDINATION.md §12F, proposed, not agreed), so a signed form
 * later (R10) is the same object:
 *
 *   rem0te_endpoint_id  Endpoint.id (never reused)
 *   site_id             Endpoint.siteId
 *   platform            windows | linux | macos | other | unknown (platformFamilyOf)
 *   os                  {caption, build} from the agent's inventory, or nulls
 *   device_class        Endpoint.deviceClass, lower case — the classification the
 *                       device already has (workstation, server, domain_controller,
 *                       hypervisor, backup_server, rmm_host, unknown); nothing new
 *                       is derived here
 *   agent               {type: signed | standard | none (the reports' rule), version}
 *   enrolment           EndpointEnrollment.status in lower case, or none
 *   connectivity        connectivityOf at takenAt (online | agent_silent | offline)
 *   inventory_state     inventoryStateOf at takenAt (active | offline | stale |
 *                       retired | pending), the device list's own rule
 *   last_check_in_at    Endpoint.lastSeenAt
 *   retired_at, retired_reason   R1's facts (retiredReasonOf)
 *   replaced_by         Endpoint.replacedById, only when that computer is a member
 *                       of the same snapshot; otherwise null (never an id from
 *                       another customer)
 *   replaces            the members of the same snapshot that name this one as
 *                       replaced_by, sorted
 *   exclusion           the billing exclusion's closed value; never its note
 *   serial_present      whether a serial is known; never the serial
 *
 * No hostname, address, user, RustDesk id, secret or free text is a member
 * field. A re-enrolled computer keeps its id, so it is one member; a re-imaged
 * one enrolled again is a new computer and, once a person confirmed the
 * duplicate (R2), the older is retired as replaced and links to it: one
 * active member, one retired member that says so. Counting is ClientSt0r's:
 * Rem0te states facts and decides no billing eligibility, price or invoice.
 *
 * The canonical member list is the members sorted by rem0te_endpoint_id in
 * UTF-16 code-unit order (byte order for the ASCII ids Rem0te makes), each
 * member's keys in the order above, times as ISO 8601 UTC with milliseconds,
 * absent values null. `digest` is the lower-case hex sha256 of the UTF-8 JSON
 * of that array with no whitespace (JSON.stringify). The public API serves
 * members exactly in this shape and order, so a reader re-computes the digest
 * from the pages it read.
 */

/** The counting rules this file implements. A change to any rule above moves it. */
export const SNAPSHOT_RULE_VERSION = 1;
export const SNAPSHOT_TRIGGERS = ['daily', 'on_demand'] as const;
export type SnapshotTrigger = (typeof SNAPSHOT_TRIGGERS)[number];
export const PLATFORM_FAMILIES = ['windows', 'linux', 'macos', 'other', 'unknown'] as const;
export type PlatformFamily = (typeof PLATFORM_FAMILIES)[number];
export const DEVICE_CLASSES = ['unknown', 'workstation', 'server', 'domain_controller', 'hypervisor', 'backup_server', 'rmm_host'] as const;
export const ENROLMENTS = ['pending', 'claimed', 'active', 'revoked', 'none'] as const;
/** At most this many ids per list of `changes` are stored; the counts are always exact. */
export const CHANGE_LIST_MAX = 1000;

/** The facts a member is read from: one computer row, as InventorySnapshotsService selects it. */
export interface MemberSource {
  id: string;
  siteId: string | null;
  platform: string | null;
  status: string;
  isOnline: boolean;
  lastSeenAt: Date | null;
  createdAt: Date;
  deviceClass: string;
  updateChannel: string | null;
  agentVersion: string | null;
  retiredAt: Date | null;
  retiredReason: string | null;
  replacedById: string | null;
  billingExclusion: string;
  serialNumber: string | null;
  inventory: { osCaption: string | null; osBuild: string | null; serialNumber: string | null } | null;
  enrollment: { status: string } | null;
}

/** One member, in P24's names and the canonical key order. */
export interface SnapshotMember {
  rem0te_endpoint_id: string;
  site_id: string | null;
  platform: PlatformFamily;
  os: { caption: string | null; build: string | null };
  device_class: string;
  agent: { type: 'signed' | 'standard' | 'none'; version: string | null };
  enrolment: string;
  connectivity: Connectivity;
  inventory_state: InventoryState;
  last_check_in_at: string | null;
  retired_at: string | null;
  retired_reason: string | null;
  replaced_by: string | null;
  replaces: string[];
  exclusion: string;
  serial_present: boolean;
}

export interface CountCell { inventory_state: InventoryState; device_class: string; platform: PlatformFamily; excluded: boolean; count: number }
export type Totals = Record<InventoryState, number>;
export interface Changes {
  previous_snapshot_id: string | null;
  added: number; removed: number; retired: number; moved: number;
  added_ids: string[]; removed_ids: string[]; retired_ids: string[];
  moves: { rem0te_endpoint_id: string; from: InventoryState; to: InventoryState }[];
  truncated: boolean;
}

/** Code-unit order, never locale order: the same in every runtime and database collation-independent. */
export const byId = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const iso = (d: Date | string | null | undefined) => (d ? new Date(d).toISOString() : null);
const str = (s: string | null | undefined) => (typeof s === 'string' && s.length ? s : null);

/** The platform family a computer reported (common/platform.ts's names); null or empty is unknown. */
export function platformFamilyOf(platform: string | null | undefined): PlatformFamily {
  if (!platform || !platform.trim()) return 'unknown';
  if (isWindowsPlatform(platform)) return 'windows';
  if (isLinuxPlatform(platform)) return 'linux';
  if (isMacPlatform(platform)) return 'macos';
  return 'other';
}

/** The reports' agent type (reports.service.ts agentType). */
export const agentTypeOf = (e: { updateChannel: string | null; agentVersion: string | null }) =>
  (e.updateChannel === 'signed' ? 'signed' : e.agentVersion ? 'standard' : 'none') as SnapshotMember['agent']['type'];

const deviceClassOf = (c: string) => {
  const v = (c ?? '').toLowerCase();
  return (DEVICE_CLASSES as readonly string[]).includes(v) ? v : 'unknown';
};
const enrolmentOf = (e: { status: string } | null) => {
  const v = (e?.status ?? '').toLowerCase();
  return (ENROLMENTS as readonly string[]).includes(v) && v !== 'none' ? v : 'none';
};

/**
 * Every member of one customer's snapshot at `now`, in canonical order.
 * `staleMs` is inventoryStaleMs(the setting), as the device list uses it.
 */
export function membersOf(rows: readonly MemberSource[], staleMs: number, now: number): SnapshotMember[] {
  const sorted = [...rows].sort((a, b) => byId(a.id, b.id));
  const ids = new Set(sorted.map((r) => r.id));
  const replaces = new Map<string, string[]>();
  for (const r of sorted) {
    if (r.replacedById && r.replacedById !== r.id && ids.has(r.replacedById)) {
      const l = replaces.get(r.replacedById) ?? [];
      l.push(r.id);
      replaces.set(r.replacedById, l);
    }
  }
  return sorted.map((r) => {
    const state = inventoryStateOf(r, staleMs, now);
    const retired = state === 'retired';
    return {
      rem0te_endpoint_id: r.id,
      site_id: str(r.siteId),
      platform: platformFamilyOf(r.platform),
      os: { caption: str(r.inventory?.osCaption), build: str(r.inventory?.osBuild) },
      device_class: deviceClassOf(r.deviceClass),
      agent: { type: agentTypeOf(r), version: str(r.agentVersion) },
      enrolment: enrolmentOf(r.enrollment),
      connectivity: connectivityOf(r.isOnline, r.lastSeenAt, now),
      inventory_state: state,
      last_check_in_at: iso(r.lastSeenAt),
      retired_at: retired ? iso(r.retiredAt) : null,
      retired_reason: retired ? retiredReasonOf(r) : null,
      replaced_by: retired && r.replacedById && r.replacedById !== r.id && ids.has(r.replacedById) ? r.replacedById : null,
      replaces: (replaces.get(r.id) ?? []).sort(byId),
      exclusion: isBillingExclusion(r.billingExclusion) ? r.billingExclusion : 'none',
      serial_present: !!(str(r.inventory?.serialNumber) ?? str(r.serialNumber)),
    };
  });
}

/**
 * A member as the canonical object: exactly the keys above, in their order,
 * whatever object it was built from (a stored row's view, a parsed API page).
 */
export function canonicalMember(m: SnapshotMember): SnapshotMember {
  return {
    rem0te_endpoint_id: m.rem0te_endpoint_id,
    site_id: m.site_id ?? null,
    platform: m.platform,
    os: { caption: m.os?.caption ?? null, build: m.os?.build ?? null },
    device_class: m.device_class,
    agent: { type: m.agent.type, version: m.agent?.version ?? null },
    enrolment: m.enrolment,
    connectivity: m.connectivity,
    inventory_state: m.inventory_state,
    last_check_in_at: m.last_check_in_at ?? null,
    retired_at: m.retired_at ?? null,
    retired_reason: m.retired_reason ?? null,
    replaced_by: m.replaced_by ?? null,
    replaces: [...(m.replaces ?? [])].sort(byId),
    exclusion: m.exclusion,
    serial_present: !!m.serial_present,
  };
}

/** sha256 (lower-case hex) of the canonical member list. Order-independent input: it is sorted here. */
export function digestOf(members: readonly SnapshotMember[]): string {
  const list = [...members].map(canonicalMember).sort((a, b) => byId(a.rem0te_endpoint_id, b.rem0te_endpoint_id));
  return createHash('sha256').update(JSON.stringify(list), 'utf8').digest('hex');
}

/** Counts by inventory state × device class × platform × excluded, sorted by those four. */
export function countsOf(members: readonly SnapshotMember[]): CountCell[] {
  const cells = new Map<string, CountCell>();
  for (const m of members) {
    const excluded = m.exclusion !== 'none';
    const k = `${m.inventory_state}\u0000${m.device_class}\u0000${m.platform}\u0000${excluded ? 1 : 0}`;
    const c = cells.get(k);
    if (c) c.count++;
    else cells.set(k, { inventory_state: m.inventory_state, device_class: m.device_class, platform: m.platform, excluded, count: 1 });
  }
  return [...cells.entries()].sort(([a], [b]) => byId(a, b)).map(([, c]) => c);
}

/** Members by inventory state; every state present, zero when none. */
export function totalsOf(members: readonly SnapshotMember[]): Totals {
  const t = Object.fromEntries(INVENTORY_STATES.map((s) => [s, 0])) as Totals;
  for (const m of members) t[m.inventory_state]++;
  return t;
}

/**
 * What changed since the customer's previous snapshot: computers added (not a
 * member then), removed (a member then, not now: moved to another customer or
 * removed from the unassigned pool), retired (any other state then, retired
 * now) and every state move (retirements included). The counts are exact; each
 * id list keeps its first CHANGE_LIST_MAX in canonical order. With no previous
 * snapshot every member is added.
 */
export function changesOf(previous: { id: string; members: readonly { rem0te_endpoint_id: string; inventory_state: InventoryState }[] } | null,
  members: readonly SnapshotMember[]): Changes {
  const before = new Map((previous?.members ?? []).map((m) => [m.rem0te_endpoint_id, m.inventory_state]));
  const now = new Map(members.map((m) => [m.rem0te_endpoint_id, m.inventory_state]));
  const added = [...now.keys()].filter((id) => !before.has(id)).sort(byId);
  const removed = [...before.keys()].filter((id) => !now.has(id)).sort(byId);
  const moves = [...now.entries()]
    .filter(([id, s]) => before.has(id) && before.get(id) !== s)
    .map(([id, to]) => ({ rem0te_endpoint_id: id, from: before.get(id)!, to }))
    .sort((a, b) => byId(a.rem0te_endpoint_id, b.rem0te_endpoint_id));
  const retired = moves.filter((m) => m.to === 'retired').map((m) => m.rem0te_endpoint_id);
  const cap = <T>(l: T[]) => l.slice(0, CHANGE_LIST_MAX);
  return {
    previous_snapshot_id: previous?.id ?? null,
    added: added.length, removed: removed.length, retired: retired.length, moved: moves.length,
    added_ids: cap(added), removed_ids: cap(removed), retired_ids: cap(retired), moves: cap(moves),
    truncated: [added, removed, retired, moves].some((l) => l.length > CHANGE_LIST_MAX),
  };
}

/** The UTC day (YYYY-MM-DD) of a time: a daily snapshot's `day`. */
export const utcDay = (now: number) => new Date(now).toISOString().slice(0, 10);

// ── Stored rows ↔ members ────────────────────────────────────────────────────

/** The member columns (InventorySnapshotMember) for one member at its place. */
export function memberRow(snapshotId: string, ord: number, m: SnapshotMember) {
  return {
    snapshotId, ord, endpointId: m.rem0te_endpoint_id, siteId: m.site_id, platform: m.platform,
    osCaption: m.os.caption, osBuild: m.os.build, deviceClass: m.device_class, agentType: m.agent.type, agentVersion: m.agent.version,
    enrolment: m.enrolment, connectivity: m.connectivity, inventoryState: m.inventory_state,
    lastCheckInAt: m.last_check_in_at ? new Date(m.last_check_in_at) : null,
    retiredAt: m.retired_at ? new Date(m.retired_at) : null, retiredReason: m.retired_reason,
    replacedById: m.replaced_by, replaces: m.replaces, exclusion: m.exclusion, serialPresent: m.serial_present,
  };
}

export interface MemberRowLike {
  endpointId: string; siteId: string | null; platform: string; osCaption: string | null; osBuild: string | null;
  deviceClass: string; agentType: string; agentVersion: string | null; enrolment: string; connectivity: string; inventoryState: string;
  lastCheckInAt: Date | string | null; retiredAt: Date | string | null; retiredReason: string | null;
  replacedById: string | null; replaces: string[]; exclusion: string; serialPresent: boolean;
}

/** A stored member row as the canonical member: what the API serves and the replay hashes. */
export function memberFromRow(r: MemberRowLike): SnapshotMember {
  return canonicalMember({
    rem0te_endpoint_id: r.endpointId, site_id: r.siteId, platform: r.platform as PlatformFamily,
    os: { caption: r.osCaption, build: r.osBuild }, device_class: r.deviceClass,
    agent: { type: r.agentType as SnapshotMember['agent']['type'], version: r.agentVersion },
    enrolment: r.enrolment, connectivity: r.connectivity as Connectivity, inventory_state: r.inventoryState as InventoryState,
    last_check_in_at: iso(r.lastCheckInAt), retired_at: iso(r.retiredAt), retired_reason: r.retiredReason,
    replaced_by: r.replacedById, replaces: r.replaces ?? [], exclusion: r.exclusion, serial_present: r.serialPresent,
  });
}

/**
 * Replay: the digest, counts and totals re-worked from stored members, and
 * whether they equal what the snapshot recorded. Re-reading a snapshot never
 * changes it; this is how that is shown.
 */
/**
 * Stored counts and totals as canonical objects (fixed key order). JSONB keeps
 * its own key order, so what is read back is put in this order before it is
 * served or compared.
 */
export function canonicalCounts(cells: unknown): CountCell[] {
  return (Array.isArray(cells) ? cells : []).map((c: CountCell) => ({
    inventory_state: c.inventory_state, device_class: c.device_class, platform: c.platform, excluded: !!c.excluded, count: Number(c.count),
  }));
}
export function canonicalTotals(t: unknown): Totals {
  const o = (t && typeof t === 'object' ? t : {}) as Record<string, unknown>;
  return Object.fromEntries(INVENTORY_STATES.map((s) => [s, Number(o[s] ?? 0)])) as Totals;
}

export function replay(snapshot: { digest: string; counts: unknown; totals: unknown; memberCount: number }, members: readonly SnapshotMember[]) {
  const digest = digestOf(members);
  const counts = countsOf(members);
  const totals = totalsOf(members);
  return {
    digest, digestMatches: digest === snapshot.digest,
    countsMatch: JSON.stringify(counts) === JSON.stringify(canonicalCounts(snapshot.counts)),
    totalsMatch: JSON.stringify(totals) === JSON.stringify(canonicalTotals(snapshot.totals)),
    memberCountMatches: members.length === snapshot.memberCount,
  };
}
