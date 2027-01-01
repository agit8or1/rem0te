import type { AgentVersionView } from '@/lib/agent-version';

/**
 * The device list's wire types — GET /endpoints/list (0.31). Mirrors
 * apps/api/src/endpoints/endpoint-list.service.ts.
 */

export type SortKey =
  | 'online' | 'name' | 'business' | 'site' | 'os' | 'lastSeen' | 'agent' | 'user'
  | 'cpu' | 'memory' | 'disk' | 'patches' | 'alerts' | 'health' | 'warranty';

export interface DeviceFilters {
  search: string;
  businessId: string;
  siteId: string;
  /** 0.35: online = agent checking in; silent = reachable (RustDesk), agent silent; offline. */
  online: '' | 'online' | 'silent' | 'offline';
  alerts: '' | 'any' | 'critical';
  restartPending: boolean;
  agent: '' | 'signed' | 'standard' | 'none' | 'outdated';
  status: 'current' | 'archived' | 'all';
  /** A device group (0.33). */
  groupId: string;
  // 0.34 — also what a rule group's rule is made of.
  platform: '' | 'windows' | 'linux' | 'macos' | 'other';
  /** A substring of the OS name or version. */
  os: string;
  /** A tag, exactly. */
  tag: string;
  /** 0.89: critical = a security or critical update pending (signed agent scans only). */
  patches: '' | 'pending' | 'current' | 'unknown' | 'stale' | 'critical';
  /** RustDesk client version range, inclusive (dotted numbers). */
  rustdeskMin: string;
  rustdeskMax: string;
  /** Whole days, as typed. */
  notSeenDays: string;
  seenWithinDays: string;
  /** 0.56: by hardware warranty end date. d30/d60/d90 = ends within that many days. */
  warranty: '' | 'expired' | 'd30' | 'd60' | 'd90' | 'active' | 'unknown';
  /** 0.89: a Windows server or workstation, from the reported OS name (neither when it says neither). */
  windowsRole: '' | 'server' | 'workstation';
  /** 0.301 (au.policy-device-type-scope): the device type (Endpoint.deviceClass). A rule may use it. */
  deviceClass: '' | 'workstation' | 'server' | 'domain_controller' | 'hypervisor' | 'backup_server' | 'rmm_host' | 'unknown';
  /** 0.89: the viewer's own favourite or recently opened devices. Never part of a rule. */
  mine: '' | 'favorite' | 'recent';
  /** 0.279 (§286): by inventory state (the server derives it). Never part of a rule. */
  inventory: '' | 'active' | 'offline' | 'stale' | 'retired' | 'pending';
  /** 0.279 (§286): by billing exclusion; any = anything but none. Never part of a rule. */
  exclusion: '' | 'any' | 'none' | 'lab' | 'spare' | 'customer_owned_unmanaged' | 'other';
  /** 0.326 (§352): Windows support ended, or ending within 90 days (the server decides). Never part of a rule. */
  osSupport: '' | 'ended' | 'ending';
  /**
   * 0.174 (rep.drilldowns): a report figure's computers, from the figure's
   * link (lib/report-drilldowns.ts). Never stored in a view or a rule; the
   * server classifies with the report's own SQL.
   */
  drill: string;
  /** The report's window, with a drill that has one (drillDaysFor): "silent for" days or the period. */
  drillDays: string;
  /** 0.182: with a software drill only, one catalog entry's id. */
  drillEntry: string;
}

export const EMPTY_FILTERS: DeviceFilters = {
  search: '', businessId: '', siteId: '', online: '', alerts: '', restartPending: false, agent: '', status: 'current', groupId: '',
  platform: '', os: '', tag: '', patches: '', rustdeskMin: '', rustdeskMax: '', notSeenDays: '', seenWithinDays: '', warranty: '',
  windowsRole: '', deviceClass: '', mine: '', inventory: '', exclusion: '', osSupport: '', drill: '', drillDays: '', drillEntry: '',
};

/** The filters a rule group may use (0.34) — the server refuses any other in a rule. */
export const RULE_KEYS = [
  'siteId', 'online', 'alerts', 'restartPending', 'agent',
  'platform', 'os', 'tag', 'patches', 'rustdeskMin', 'rustdeskMax', 'notSeenDays', 'seenWithinDays', 'warranty',
  'windowsRole', 'deviceClass',
] as const satisfies readonly (keyof DeviceFilters)[];
export type DeviceRule = Partial<Record<(typeof RULE_KEYS)[number], string | boolean>>;

export interface DeviceRow {
  id: string;
  name: string;
  hostname: string | null;
  platform: string | null;
  os: string | null;
  status: string;
  isOnline: boolean;
  /** 0.35, from the server: isOnline alone is "reachable" (lib/connectivity.ts). */
  connectivity?: 'online' | 'agent_silent' | 'offline';
  lastSeenAt: string | null;
  /** 0.256 (§258), from the server: 'none' for a computer enrolled headless (no RustDesk). */
  remoteControl?: 'rustdesk' | 'none';
  /**
   * 0.171 (§161), from the server: the agent's check-in and hbbs's
   * registration, each with its own time (remote-health/facts.ts listFacts).
   */
  remote?: {
    checkIn: { state: string; at: string | null };
    transport: { state: string; at: string | null; lastRegisteredAt: string | null };
  };
  /**
   * 0.89, from the server: another device the viewer can see has this name
   * (case-insensitively), so the row says its customer and site beside it.
   */
  nameShared?: boolean;
  deviceClass: string;
  accessMode: string;
  business: { id: string; name: string | null } | null;
  site: { id: string; name: string | null } | null;
  /** Every group the computer is in (0.34: any number of its business's groups), by name. A rule group's membership is computed now. */
  groups: { id: string; name: string; kind?: 'static' | 'rule' }[];
  /** `version` is the recorded label; `versionView` (0.70.1) is what to show. */
  agent: {
    type: 'signed' | 'standard' | 'none'; version: string | null; versionView?: AgentVersionView; lastHeartbeatAt: string | null;
    /** 0.244 (§240): removed by an administrator at the computer, and not enrolled again since. */
    removedAt?: string | null;
  };
  loggedOnUser: string | null;
  resources: {
    sampledAt: string; stale: boolean;
    cpuPercent: number | null; memoryUsedPercent: number | null; memoryTotalMb: number | null;
    diskUsedPercent: number | null; diskFreeMb: number | null; diskTotalMb: number | null;
  } | null;
  patches: {
    source: 'signed_agent_scan' | 'standard_agent_scan' | 'none';
    checkedAt: string | null; stale: boolean | null;
    pendingCount: number | null; rebootPending: boolean | null;
  };
  /** null = this viewer may not see alerts for this device (monitoring:alerts). */
  alerts: { open: number; worst: 'CRITICAL' | 'WARNING' | 'INFO' | null } | null;
  /** 0.56: what the Hardware card shows, for the Warranty column's vendor link. */
  hardware?: { manufacturer: string | null; model: string | null; serialNumber: string | null };
  warranty?: { endsAt: string | null; state: 'expired' | 'expiring_30' | 'expiring_60' | 'expiring_90' | 'active' | 'unknown' };
  /** 0.326 (§352), from the server (patching/os-support-fleet.ts): Windows support. Unknown and not assessed draw nothing. */
  osSupport?: { state: 'ended' | 'ending' | 'supported' | 'unknown' | 'not_assessed'; endsOn: string | null; detail: string };
  /** 0.279 (§286), from the server: the inventory state (common/inventory-state.ts), why it was retired, and the billing exclusion. */
  inventory?: { state: 'active' | 'offline' | 'stale' | 'retired' | 'pending'; retiredReason: string | null; retiredAt: string | null; billingExclusion: string };
}

export interface DeviceListResponse {
  rows: DeviceRow[];
  total: number;
  page: number;
  pageSize: number;
  pages: number;
  sort: SortKey;
  dir: 'asc' | 'desc';
  alertsVisible: boolean;
  facets: {
    businesses: { id: string; name: string; count: number }[];
    sites: { id: string; name: string; businessId: string; count: number }[];
    groups: { id: string; name: string; businessId: string | null; count: number; kind?: 'static' | 'rule' }[];
  };
  generatedAt: string;
  thresholds: { liveStaleMs: number; patchStaleMs: number; heartbeatStaleMs?: number; inventoryStaleMs?: number };
}

export type Density = 'comfortable' | 'compact';

/** A saved view (0.33) — GET /device-views. Only list parameters; opening one runs the list as the viewer. */
export interface SavedView {
  id: string;
  name: string;
  shared: boolean;
  business: { id: string; name: string | null } | null;
  filters: Partial<Record<keyof DeviceFilters, string | boolean>>;
  columns: string[];
  sort: SortKey;
  dir: 'asc' | 'desc';
  density: Density;
  mine: boolean;
  may: { edit: boolean };
}

export interface DeviceGroup {
  id: string;
  name: string;
  description: string | null;
  business: { id: string; name: string | null } | null;
  legacy: boolean;
  /** 0.34: a rule group's members are computed from `rule` on every read. */
  kind: 'static' | 'rule';
  rule?: DeviceRule;
  /** false when the stored rule no longer parses (it then matches nothing). */
  ruleReadable?: boolean;
  /** Members this viewer can see; null for a rule on alerts the viewer may not see. */
  members: number | null;
  may: { manage: boolean };
}

export type BulkAction = 'group.add' | 'group.remove' | 'inventory.refresh' | 'client.update' | 'agent.update' | 'agent.migrate' | 'restart.schedule';
export interface BulkResponse {
  action: BulkAction;
  requested: number;
  succeeded: number;
  refused: number;
  group?: { id: string; name: string };
  /** 0.34: the group acted on, and how many computers it resolved to when the request ran. */
  target?: { id: string; name: string; kind: 'static' | 'rule'; resolved: number };
  results: { endpointId: string; name?: string; ok: boolean; code?: string; reason?: string; unchanged?: boolean; jobId?: string }[];
}
