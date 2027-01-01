/**
 * Monitoring (v0.29): the pure half. Everything here is a function of its
 * arguments — no database, no clock unless passed — so unit-monitoring.mjs
 * can test every decision the evaluator makes.
 *
 * Nothing a computer reports is trusted as-is. Service and event reports go
 * through the sanitisers below before they reach a column, exactly like the
 * inventory (EndpointInventoryService).
 */
import { z } from 'zod';
import { comparePrecedence, PRIORITY_MAX, PRIORITY_MIN, type PolicyScope } from '../group-policy/precedence';
import { HEARTBEAT_STALE_MS } from '../common/connectivity';
import { PROGRAM_KEY_RE, REMOVAL_KINDS } from '../actions/catalog';
import { Posture } from '../patching/posture';
import { STALE_AFTER_MS } from '../patching/summary';
import { drillVerdict, failedVerdict, lastSuccessAt, newestRestorableAt, rpoVerdict, staleVerdict, targetsOf, type AssetFacts, type BackupVerdict } from '../backups/state';
import { DRIFT_GROUP, DRIFT_GROUP_MINUTES, DRIFT_HOURS, driftAlertVerdict, driftGrouping, type DriftAlertVerdict } from './drift-alerts';
import { ROTATION_ALERT_HOURS, rotationAlertVerdict, type RotationAlertInput, type RotationAlertVerdict } from './rotation-alerts';
import { FORECAST_ALERT_DAYS, forecastAlertVerdict, type ForecastAlertVerdict } from './forecast-alerts';
import { fleetOsSupport, qualityUpdateLag, QUALITY_LAG_BOUNDS, QUALITY_LAG_DAYS, SUPPORT_FIX, type QualityFix, type QualityInput } from '../patching/os-support-fleet';
import { FORECAST, forecastDisk, type ForecastPoint } from '../metrics/disk-forecast';
import { covers, isReadOnlyVolume, MOUNT_INPUT, mountParam, mountSuffix, volumeOf } from './volume-keys';
import { evidence, type AlertEvidence } from './evidence';
import { redactSecurityEvent } from '../event-log-collection/redact';

export const MONITOR_KINDS = [
  'OFFLINE', 'DISK_FREE', 'CPU_HIGH', 'MEMORY_HIGH', 'SERVICE_STOPPED', 'EVENT_MATCH', 'REBOOT_PENDING', 'AGENT_SILENT',
  // 0.55: read from what the server already stores — no agent change.
  'DRIVE_FREE', 'UPTIME_LONG', 'UPDATES_MISSING', 'UPDATE_FAILED',
  // 0.56: opt-in, never recommended.
  'WARRANTY_EXPIRING',
  // 0.81: backup provider facts (backups/), opt-in, never recommended. See BACKUP_KINDS.
  'BACKUP_STALE', 'BACKUP_FAILED', 'DRILL_FAILED', 'RPO_EXCEEDED',
  // 0.133: security policy drift (security-center/, drift-alerts.ts), opt-in, never recommended. See SECURITY_KINDS.
  'SECURITY_POLICY_DRIFT',
  // 0.211: a credential rotation overdue or given up (rotation-alerts.ts), opt-in, never recommended. See ROTATION_KINDS.
  'CREDENTIAL_ROTATION',
  // 0.239: a fixed drive forecast to fill within N days, from its stored volume history (metrics/disk-forecast.ts), opt-in, never recommended. See FORECAST_KINDS.
  'DISK_FORECAST',
  // 0.326: Windows out of support, ending soon, or missing a monthly update (patching/os-support-fleet.ts), opt-in, never recommended. See SUPPORT_KINDS.
  'WINDOWS_SUPPORT',
] as const;
export type MonitorKind = (typeof MONITOR_KINDS)[number];
export const SEVERITIES = ['INFO', 'WARNING', 'CRITICAL'] as const;
export type Severity = (typeof SEVERITIES)[number];
export const SEVERITY_RANK: Record<Severity, number> = { INFO: 0, WARNING: 1, CRITICAL: 2 };

/** The logs an event monitor may watch — the same list a technician may read. */
export const MONITOR_EVENT_LOGS = ['Application', 'System', 'Security', 'Setup', 'Windows PowerShell'] as const;

/** Windows service names: what `Get-Service -Name` accepts, without wildcards. */
export const SERVICE_NAME = /^[A-Za-z0-9_.-]{1,64}$/;

export const LIMITS = {
  /** Effective rules handed to one computer. */
  services: 32,
  events: 8,
  /** Rules at one scope. */
  rulesPerScope: 64,
  /** Software entries kept from one inventory pass. */
  software: 500,
  /** Change rows written by one inventory pass. */
  changesPerPass: 200,
  /** Characters of an event message kept as the alert's sample. */
  sampleChars: 300,
} as const;

// ── Rule parameters, one schema per kind ────────────────────────────────────

const ints = (min: number, max: number) => z.number().int().min(min).max(max);

/**
 * The agent-silent monitor's threshold, in minutes (0.36). Default 60; never
 * below the console's agent-silent window, never above a week.
 */
export const AGENT_SILENT_BOUNDS = { min: HEARTBEAT_STALE_MS / 60_000, max: 7 * 24 * 60, def: 60 } as const;

/** 0.55: a drive letter as typed in a monitor ("d", "D", "D:"). */
export const DRIVE_INPUT = /^[A-Za-z]:?$/;
/** A drive as the inventory names it, after upper-casing: exactly a letter and a colon. A Linux or macOS mount point is a mount (volume-keys.ts, 0.246), never a drive. */
export const DRIVE_LETTER = /^[A-Z]:$/;
export const driveOf = (v: string) => `${v.slice(0, 1).toUpperCase()}:`;
/**
 * 0.246 (§243): Linux and macOS mount points in DRIVE_FREE and DISK_FORECAST.
 * `mounts` names the only ones covered (with `drives`: a rule naming any
 * volume covers only the named ones); `exceptMounts` leaves some out. A mount
 * as typed (`/home`, `/home/`, `/Volumes/Backup`), normalised as the inventory
 * keeps it (volume-keys.ts mountOf).
 */
const mountList = () => z.array(z.string().regex(MOUNT_INPUT, 'a mount point, e.g. / or /home').transform(mountParam)).max(32);

/** 0.55: the update classes UPDATES_MISSING watches, by the patch scan's classification GUIDs (patching/posture.ts). */
export const UPDATE_CLASS_NAMES = ['security', 'critical'] as const;
export const UPDATE_CLASS_GUID: Record<(typeof UPDATE_CLASS_NAMES)[number], string> = {
  security: '0fa1201d-4330-4fa8-8ae9-b877473b6441',
  critical: 'e6cf1350-c01b-414d-a61f-263d14d133b4',
};

export const PARAMS: Record<MonitorKind, z.ZodTypeAny> = {
  OFFLINE: z.object({ minutes: ints(5, 1440).default(15) }).strict(),
  DISK_FREE: z.object({ minFreePercent: ints(1, 90).default(10), minFreeMb: ints(100, 10_000_000).optional() }).strict(),
  CPU_HIGH: z.object({ percent: ints(50, 100).default(95), samples: ints(1, 20).default(5) }).strict(),
  MEMORY_HIGH: z.object({ percent: ints(50, 100).default(95), samples: ints(1, 20).default(5) }).strict(),
  SERVICE_STOPPED: z.object({
    service: z.string().regex(SERVICE_NAME, 'a Windows service name (letters, digits, _ . -)'),
    alertIfMissing: z.boolean().default(false),
    ignoreDisabled: z.boolean().default(true),
  }).strict(),
  EVENT_MATCH: z.object({
    log: z.enum(MONITOR_EVENT_LOGS),
    ids: z.array(ints(0, 65535)).max(16).default([]),
    levels: z.array(ints(0, 5)).max(6).default([]),
    provider: z.string().regex(/^[A-Za-z0-9 _.\-/]{1,128}$/).optional(),
    threshold: ints(1, 100).default(1),
    clearAfterMinutes: ints(15, 10080).default(60),
  }).strict().refine((p) => p.ids.length > 0 || p.levels.length > 0 || !!p.provider, { message: 'name at least one of ids, levels or provider — a monitor on every event in a log is a flood, not a monitor' }),
  REBOOT_PENDING: z.object({ hours: ints(1, 720).default(72) }).strict(),
  // 0.36. The floor is the console's own "agent silent" window
  // (HEARTBEAT_STALE_MS, 30 min): below it the computer still shows Online,
  // and an alert would contradict the page it links to. The ceiling is a week.
  AGENT_SILENT: z.object({ minutes: ints(AGENT_SILENT_BOUNDS.min, AGENT_SILENT_BOUNDS.max).default(AGENT_SILENT_BOUNDS.def) }).strict(),
  // 0.55. Every fixed drive the inventory pass reports (Win32_LogicalDisk
  // DriveType 3), one alert per drive. `drives` narrows it to these letters,
  // `exceptDrives` leaves some out; both are letters only (DRIVE_INPUT).
  // 0.246 (§243): and every Linux or macOS mount point, one alert per mount
  // (mounts, exceptMounts). `exceptMounts` defaults to `/`: the root volume is
  // the system disk on Linux and macOS, which DISK_FREE reads on every
  // heartbeat, as the recommended monitor leaves C: to it.
  DRIVE_FREE: z.object({
    minFreePercent: ints(1, 90).default(10),
    minFreeMb: ints(100, 10_000_000).optional(),
    drives: z.array(z.string().regex(DRIVE_INPUT, 'a drive letter, e.g. D or D:').transform(driveOf)).max(26).default([]),
    exceptDrives: z.array(z.string().regex(DRIVE_INPUT, 'a drive letter, e.g. C or C:').transform(driveOf)).max(26).default([]),
    mounts: mountList().default([]),
    exceptMounts: mountList().default(['/']),
  }).strict(),
  UPTIME_LONG: z.object({ days: ints(1, 365).default(30) }).strict(),
  UPDATES_MISSING: z.object({
    days: ints(1, 180).default(30),
    classes: z.array(z.enum(UPDATE_CLASS_NAMES)).min(1).max(2).default(['security', 'critical']),
  }).strict(),
  UPDATE_FAILED: z.object({ days: ints(1, 90).default(7) }).strict(),
  // 0.56: opt-in, never in RECOMMENDED. See evaluateWarranty.
  WARRANTY_EXPIRING: z.object({ daysBefore: ints(1, 365).default(30) }).strict(),
  // 0.81: opt-in, never in RECOMMENDED. See evaluateBackup.
  BACKUP_STALE: z.object({ hours: ints(1, 720).default(26) }).strict(),
  BACKUP_FAILED: z.object({ consecutive: ints(1, 10).default(1) }).strict(),
  DRILL_FAILED: z.object({ days: ints(1, 365).default(30) }).strict(),
  // The asset's RPO target, else the business's; fallbackHours only where neither is set.
  RPO_EXCEEDED: z.object({ fallbackHours: ints(1, 8760).optional() }).strict(),
  // 0.133: opt-in, never in RECOMMENDED. See evaluatePolicyDrift. `hours` is
  // how long a computer stays out of compliance before it alerts (0 = at
  // once); `conflicts` whether a conflict between assignments alerts too.
  // 0.142 (sec.policy-drift-grouping, §134): group (0 or 2–1000, absent is off) and groupMinutes are optional, with no default, so a 0.133 monitor's params are unchanged.
  SECURITY_POLICY_DRIFT: z.object({
    hours: ints(DRIFT_HOURS.min, DRIFT_HOURS.max).default(DRIFT_HOURS.def), conflicts: z.boolean().default(true),
    group: ints(0, DRIFT_GROUP.max).refine((g) => g === 0 || g >= DRIFT_GROUP.min, `group is 0 (off) or ${DRIFT_GROUP.min}-${DRIFT_GROUP.max}`).optional(),
    groupMinutes: ints(DRIFT_GROUP_MINUTES.min, DRIFT_GROUP_MINUTES.max).optional(),
  }).strict(),
  // 0.211 (sec.rotation-overdue-notify, §206): opt-in, never in RECOMMENDED.
  // See evaluateRotation. `hours` is how long a staged rotation may wait for
  // the device's acknowledgement (never under the console's 24-hour overdue
  // window); `failed` whether a rotation after use given up raises too.
  // 0.218 (sec.rotation-notify-refusals, §213): `refused` whether a
  // confirmation the server refused raises at once, `notStaged` whether a
  // rotation after access was revoked that could not be staged raises. Both
  // default on, as `failed` does: someone who added this monitor asked to be
  // told a handed-out password still works.
  CREDENTIAL_ROTATION: z.object({
    hours: ints(ROTATION_ALERT_HOURS.min, ROTATION_ALERT_HOURS.max).default(ROTATION_ALERT_HOURS.def), failed: z.boolean().default(true),
    refused: z.boolean().default(true), notStaged: z.boolean().default(true),
  }).strict(),
  // 0.239 (mon.disk-forecast, §235): opt-in, never in RECOMMENDED. See
  // evaluateForecast. `days`: alert when a drive is forecast to be full within
  // this many days; `windowDays`: how much history the trend is drawn from
  // (7, 14 or 30). `drives` and `exceptDrives` as DRIVE_FREE: letters only.
  // 0.246 (§243): `mounts` and `exceptMounts` as DRIVE_FREE, but nothing is
  // left out by default: no other monitor forecasts `/`.
  DISK_FORECAST: z.object({
    days: ints(FORECAST_ALERT_DAYS.min, FORECAST_ALERT_DAYS.max).default(FORECAST_ALERT_DAYS.def),
    windowDays: z.union([z.literal(7), z.literal(14), z.literal(30)]).default(FORECAST.defaultWindowDays as 14),
    drives: z.array(z.string().regex(DRIVE_INPUT, 'a drive letter, e.g. D or D:').transform(driveOf)).max(26).default([]),
    exceptDrives: z.array(z.string().regex(DRIVE_INPUT, 'a drive letter, e.g. C or C:').transform(driveOf)).max(26).default([]),
    mounts: mountList().default([]),
    exceptMounts: mountList().default([]),
  }).strict(),
  // 0.326 (§352, pm.os-support-fleet-warning): opt-in, never in RECOMMENDED. See evaluateWindowsSupport.
  // `daysBefore`: also alert this many days before support ends (0 = only
  // once it has ended). `behindDays`: alert when the Security Update Guide's
  // stored months list a fix released more than this many days ago that the
  // computer's revision lacks (0 = off; otherwise 30–180).
  WINDOWS_SUPPORT: z.object({
    daysBefore: ints(0, 365).default(90),
    behindDays: ints(0, QUALITY_LAG_BOUNDS.max).refine((d) => d === 0 || d >= QUALITY_LAG_BOUNDS.min, `behindDays is 0 (off) or ${QUALITY_LAG_BOUNDS.min}-${QUALITY_LAG_BOUNDS.max}`).default(QUALITY_LAG_DAYS),
  }).strict(),
};

export const RULE_KEY = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export const RuleInput = z.object({
  /** 0.35: 'group' — a device group of the business, with a priority (1 first). */
  scope: z.enum(['global', 'business', 'site', 'group', 'endpoint']),
  businessId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/).optional(),
  siteId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/).optional(),
  groupId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/).optional(),
  priority: z.number().int().min(PRIORITY_MIN).max(PRIORITY_MAX).optional(),
  endpointId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/).optional(),
  key: z.string().regex(RULE_KEY, 'lowercase letters, digits, . _ - (64 max)'),
  kind: z.enum(MONITOR_KINDS),
  name: z.string().trim().min(1).max(120),
  enabled: z.boolean().default(true),
  severity: z.enum(SEVERITIES).default('WARNING'),
  params: z.record(z.string(), z.unknown()).default({}),
}).strict();
export const RulePatch = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  enabled: z.boolean().optional(),
  severity: z.enum(SEVERITIES).optional(),
  params: z.record(z.string(), z.unknown()).optional(),
  /** Group monitors only. */
  priority: z.number().int().min(PRIORITY_MIN).max(PRIORITY_MAX).optional(),
}).strict();

export function parseParams(kind: MonitorKind, raw: unknown): { ok: true; params: Record<string, unknown> } | { ok: false; error: string } {
  const r = PARAMS[kind].safeParse(raw ?? {});
  if (!r.success) return { ok: false, error: r.error.issues.map((i) => `${i.path.join('.') || 'params'}: ${i.message}`).join('; ') };
  return { ok: true, params: r.data as Record<string, unknown> };
}

/**
 * Starter set offered on the Monitoring page — never created without a click.
 * "Add recommended" creates each one that is missing at the scope, through
 * createRule, as an ordinary audited rule; nothing installs them at startup,
 * in a migration or a seed. The agent-silent monitor joined the set in 0.36.1
 * (the owner's decision); a scope that already pressed "Add recommended"
 * gets it only when someone presses it again.
 */
/** The recommended disk-errors monitor before 0.66, exactly as stored (zod defaults included). */
export const DISK_ERRORS_PRE066_PARAMS = { log: 'System', ids: [7, 11, 51, 153], levels: [], threshold: 1, clearAfterMinutes: 1440 } as const;
/** And from 0.66. */
export const DISK_ERRORS_PARAMS = { log: 'System', ids: [7, 11, 51, 52, 55, 153], levels: [1, 2, 3], threshold: 1, clearAfterMinutes: 1440 };

export const RECOMMENDED: { key: string; kind: MonitorKind; name: string; severity: Severity; params: Record<string, unknown> }[] = [
  { key: 'offline', kind: 'OFFLINE', name: 'Computer offline', severity: 'WARNING', params: { minutes: 15 } },
  { key: 'disk-free', kind: 'DISK_FREE', name: 'System disk nearly full', severity: 'WARNING', params: { minFreePercent: 10 } },
  { key: 'cpu-high', kind: 'CPU_HIGH', name: 'Processor pinned', severity: 'INFO', params: { percent: 95, samples: 5 } },
  { key: 'memory-high', kind: 'MEMORY_HIGH', name: 'Memory exhausted', severity: 'WARNING', params: { percent: 95, samples: 5 } },
  { key: 'reboot-pending', kind: 'REBOOT_PENDING', name: 'Restart pending for 3 days', severity: 'INFO', params: { hours: 72 } },
  // 0.66: levels 1–3 (Critical, Error, Warning). Before 0.66 it named no
  // level and no provider, so any provider's event 7, 11, 51 or 153 at any
  // level was a critical disk alert — including Kernel-General's informational
  // event 11 for a registry hive inside a read-only shadow copy (DS-HOME1).
  // The genuine events with these ids are Error or Warning. No provider is
  // named, deliberately: event 11 "controller error" is logged by each storage
  // controller driver under its own name (atapi, iaStor…, storahci, LSI…), and
  // one provider would have dropped them. 52 (the disk's SMART prediction) and
  // 55 (NTFS corruption) were added in the same release. classify.ts then
  // judges each event by provider. AlertQualityService corrects a stored rule
  // that still has DISK_ERRORS_PRE066_PARAMS exactly.
  { key: 'disk-errors', kind: 'EVENT_MATCH', name: 'Disk errors in the System log', severity: 'CRITICAL', params: DISK_ERRORS_PARAMS },
  { key: 'agent-silent', kind: 'AGENT_SILENT', name: 'Agent silent, RustDesk still reachable', severity: 'WARNING', params: { minutes: AGENT_SILENT_BOUNDS.def } },
  // 0.55. C: is left to disk-free above (the live system-disk sample), so the
  // system drive is not alerted twice.
  { key: 'drive-free', kind: 'DRIVE_FREE', name: 'Other fixed drives nearly full', severity: 'WARNING', params: { minFreePercent: 10, exceptDrives: ['C:'] } },
  { key: 'updates-missing', kind: 'UPDATES_MISSING', name: 'Security updates outstanding for 30 days', severity: 'WARNING', params: { days: 30, classes: ['security', 'critical'] } },
  { key: 'update-failed', kind: 'UPDATE_FAILED', name: 'An update failed to install', severity: 'WARNING', params: { days: 7 } },
];

/** Just the keys, for guided setup's count (0.96): reading them creates nothing. */
export const RECOMMENDED_KEYS: readonly string[] = RECOMMENDED.map((r) => r.key);


// ── Scope and inheritance ───────────────────────────────────────────────────

export type ScopeKey = string; // "global" | "b:<id>" | "s:<id>" | "g:<id>" | "e:<id>"
export const scopeKeyOf = (s: { scope: 'global' | 'business' | 'site' | 'group' | 'endpoint'; id?: string | null }): ScopeKey =>
  s.scope === 'global' ? 'global' : `${({ business: 'b', site: 's', group: 'g', endpoint: 'e' } as const)[s.scope]}:${s.id}`;

const SCOPE_OF_PREFIX: Record<string, PolicyScope> = { b: 'business', s: 'site', g: 'group', e: 'endpoint' };
/** The scope a key names ('global', 'business', 'site', 'group', 'endpoint'), or null for a key this build does not know. */
export const scopeOfKey = (k: ScopeKey): PolicyScope | null => (k === 'global' ? 'global' : SCOPE_OF_PREFIX[k.slice(0, 1)] ?? null);

/**
 * The scope keys that apply to one computer, broadest first: global, its
 * business, its site, each device group it is in (0.35; only the groups that
 * carry a monitor are ever looked up), then the computer itself.
 */
export function scopesFor(ep: { id: string; customerId: string | null; siteId: string | null }, groupIds: Iterable<string> = []): ScopeKey[] {
  const groups = [...new Set(groupIds)].sort().map((g) => `g:${g}`);
  return ['global', ...(ep.customerId ? [`b:${ep.customerId}`] : []), ...(ep.siteId ? [`s:${ep.siteId}`] : []), ...(ep.customerId ? groups : []), `e:${ep.id}`];
}

export interface RuleLike { id: string; scopeKey: string; key: string; kind: MonitorKind; enabled: boolean; severity: Severity; params: unknown; name: string; priority?: number | null }

/** What a winning rule beat, and why: a broader scope, or (between groups) a later priority. */
export type Outranked = { scopeKey: ScopeKey; priority: number | null; reason: 'more_specific' | 'priority' | 'tie_id' };

/**
 * Inheritance: for each key, the rule at the most specific scope wins —
 * computer, then device group, then site, then business, then global
 * (group-policy/precedence.ts) — including a disabled one, which switches the
 * inherited monitor off. Between two device groups the computer is in, the
 * lower priority wins (1 first); priorities are unique per business and key,
 * and the rule id settles anything else, so the order never depends on how
 * the rows came back. A rule whose kind differs from the inherited one with
 * the same key still replaces it; keys are names, not types. Returns enabled
 * rules only, with where each came from and what it beat.
 */
export function effectiveRules<R extends RuleLike>(rules: R[], scopes: ScopeKey[]): (R & { inheritedFrom: ScopeKey; overrides: ScopeKey[]; outranked: Outranked[] })[] {
  const allowed = new Set(scopes);
  const byKey = new Map<string, R[]>();
  for (const r of rules) {
    if (!allowed.has(r.scopeKey) || !scopeOfKey(r.scopeKey)) continue;
    const l = byKey.get(r.key) ?? [];
    l.push(r); byKey.set(r.key, l);
  }
  const asScoped = (r: R) => ({ id: r.id, scope: scopeOfKey(r.scopeKey)!, priority: r.priority ?? null });
  const out: (R & { inheritedFrom: ScopeKey; overrides: ScopeKey[]; outranked: Outranked[] })[] = [];
  for (const [, l] of byKey) {
    l.sort((a, b) => comparePrecedence(asScoped(a), asScoped(b)));
    const win = l[0];
    if (!win.enabled) continue;
    const ws = scopeOfKey(win.scopeKey);
    const outranked = l.slice(1).map((r): Outranked => ({
      scopeKey: r.scopeKey, priority: r.priority ?? null,
      reason: scopeOfKey(r.scopeKey) !== ws ? 'more_specific' : (r.priority ?? null) !== (win.priority ?? null) ? 'priority' : 'tie_id',
    }));
    out.push({ ...win, inheritedFrom: win.scopeKey, overrides: l.slice(1).map((r) => r.scopeKey), outranked });
  }
  return out.sort((a, b) => a.key.localeCompare(b.key));
}

/**
 * 0.199 (perf.reports-large): `effectiveRules(rules, scopesFor(ep, groups))
 * .some((r) => r.kind === kind)` for many computers, deciding each distinct
 * case once. The offline time report asked it of every visible computer, each
 * time over every rule: at 25,000 computers that was most of its coverage.
 *
 * The answer is the same, for two reasons that follow from effectiveRules:
 *   - it decides each key on its own, so a key no rule of this kind carries
 *     can never give a winner of this kind; only the keys some rule of the
 *     kind carries are kept (with every rule of those keys, whatever its kind,
 *     since a rule of another kind with the same key still replaces it);
 *   - it reads `scopes` only as a set the rules' scope keys are looked up in.
 *     The computer's own scope (`e:<id>`) is the only part unique to it, so a
 *     computer no kept rule names by its own scope is decided exactly as any
 *     other with the same customer, site and groups, and the answer is reused.
 * A computer a kept rule names by its own scope is decided on its own.
 */
export function kindApplies(rules: RuleLike[], kind: MonitorKind): (ep: { id: string; customerId: string | null; siteId: string | null }, groupIds?: Iterable<string>) => boolean {
  const keys = new Set(rules.filter((r) => r.kind === kind).map((r) => r.key));
  const kept = rules.filter((r) => keys.has(r.key));
  const own = new Set(kept.map((r) => r.scopeKey).filter((k) => k.startsWith('e:')));
  const seen = new Map<string, boolean>();
  return (ep, groupIds = []) => {
    const scopes = scopesFor(ep, groupIds);
    const self = `e:${ep.id}`;
    const decide = () => effectiveRules(kept, scopes).some((r) => r.kind === kind);
    if (own.has(self)) return decide();
    const k = JSON.stringify(scopes.filter((s) => s !== self));
    let v = seen.get(k);
    if (v === undefined) { v = decide(); seen.set(k, v); }
    return v;
  };
}

/** What the heartbeat hands the agent: the services to read and the event queries to run. */
export function agentMonitorConfig(rules: RuleLike[], since: Record<string, string | null | undefined>) {
  const services = new Set<string>();
  const events: { key: string; log: string; ids: number[]; levels: number[]; provider: string | null; since: string | null }[] = [];
  for (const r of rules) {
    const p = parseParams(r.kind, r.params);
    if (!p.ok) continue;
    if (r.kind === 'SERVICE_STOPPED' && services.size < LIMITS.services) services.add(String(p.params.service));
    if (r.kind === 'EVENT_MATCH' && events.length < LIMITS.events) {
      events.push({
        key: r.key, log: String(p.params.log), ids: p.params.ids as number[], levels: p.params.levels as number[],
        provider: (p.params.provider as string | undefined) ?? null, since: since[r.key] ?? null,
      });
    }
  }
  if (services.size === 0 && events.length === 0) return null;
  return { v: 1, services: [...services].sort(), events };
}

// ── Sanitising what the computer reports ────────────────────────────────────

// eslint-disable-next-line no-control-regex
const CONTROL = /[\x00-\x1f\x7f]/g;
const cleanStr = (v: unknown, max: number): string | null => {
  if (typeof v !== 'string') return null;
  const s = v.replace(CONTROL, ' ').trim();
  return s ? s.slice(0, max) : null;
};
const isoOrNull = (v: unknown): string | null => {
  if (typeof v !== 'string' || v.length > 40) return null;
  const d = new Date(v);
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() < 1990 || d.getUTCFullYear() > 2100) return null;
  return d.toISOString();
};
const SERVICE_STATUS = ['Running', 'Stopped', 'StartPending', 'StopPending', 'Paused', 'PausePending', 'ContinuePending', 'Missing'] as const;
const START_TYPES = ['Automatic', 'AutomaticDelayedStart', 'Manual', 'Disabled', 'Boot', 'System', 'Unknown'] as const;

export interface ServiceReport { name: string; status: (typeof SERVICE_STATUS)[number]; startType: string | null }
export interface EventSampleReport { eventId: number | null; level: number | null; provider: string | null; message: string | null; at?: string | null }
/**
 * `sample` is the newest matching event (every agent since 0.29); `samples`
 * (0.66 agents) is up to SAMPLES_MAX newest, so each can be classified. For an
 * older agent `samples` is `[sample]`.
 */
export interface EventReport { key: string; checkedAt: string; count: number; newestAt: string | null; sample: EventSampleReport | null; samples: EventSampleReport[] }
export const SAMPLES_MAX = 5;

/**
 * A monitor report. Only services and event keys the server asked for are
 * kept: a compromised computer cannot invent monitors, or fill the database
 * with reports for keys nobody configured.
 */
export function sanitizeReport(raw: unknown, asked: { services: string[]; eventKeys: string[]; securityKeys?: string[] }): { services: ServiceReport[]; events: EventReport[] } {
  const o = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const wantSvc = new Map(asked.services.map((s) => [s.toLowerCase(), s]));
  const wantEv = new Set(asked.eventKeys);
  const services: ServiceReport[] = [];
  const seen = new Set<string>();
  for (const s of Array.isArray(o.services) ? o.services.slice(0, LIMITS.services * 2) : []) {
    const e = (s ?? {}) as Record<string, unknown>;
    const name = cleanStr(e.name, 64);
    const canon = name ? wantSvc.get(name.toLowerCase()) : undefined;
    if (!canon || seen.has(canon)) continue;
    seen.add(canon);
    const status = (SERVICE_STATUS as readonly string[]).includes(String(e.status)) ? (e.status as ServiceReport['status']) : 'Missing';
    const startType = (START_TYPES as readonly string[]).includes(String(e.startType)) ? String(e.startType) : null;
    services.push({ name: canon, status, startType });
  }
  const events: EventReport[] = [];
  const seenEv = new Set<string>();
  for (const s of Array.isArray(o.events) ? o.events.slice(0, LIMITS.events * 2) : []) {
    const e = (s ?? {}) as Record<string, unknown>;
    const key = typeof e.key === 'string' ? e.key : '';
    if (!wantEv.has(key) || seenEv.has(key)) continue;
    const checkedAt = isoOrNull(e.checkedAt);
    if (!checkedAt) continue;
    seenEv.add(key);
    const count = typeof e.count === 'number' && Number.isFinite(e.count) ? Math.max(0, Math.min(100_000, Math.round(e.count))) : 0;
    const sm = (e.sample && typeof e.sample === 'object' ? e.sample : null) as Record<string, unknown> | null;
    const int = (v: unknown, max: number) => (typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= max ? v : null);
    // 0.321 (mon.event-log-redaction-monitor-fetch, §337; the owner's decision of 2026-12-29): a monitor on the
    // Security log has its samples redacted with 0.316's table before the clamp, whatever the device did.
    const security = !!asked.securityKeys?.includes(key);
    const msg = (v: unknown) => cleanStr(security && typeof v === 'string' ? redactSecurityEvent(v) : v, LIMITS.sampleChars);
    const one = (x: Record<string, unknown>): EventSampleReport => ({ eventId: int(x.eventId, 4_294_967_295), level: int(x.level, 5), provider: cleanStr(x.provider, 128), message: msg(x.message) });
    const sample = count > 0 && sm ? one(sm) : null;
    const many = count > 0 && Array.isArray(e.samples)
      ? e.samples.slice(0, Math.min(SAMPLES_MAX, count)).filter((x): x is Record<string, unknown> => !!x && typeof x === 'object').map((x) => ({ ...one(x), at: isoOrNull(x.at) }))
      : [];
    events.push({ key, checkedAt, count, newestAt: isoOrNull(e.newestAt), sample, samples: many.length ? many : sample ? [sample] : [] });
  }
  return { services, events };
}

// ── Evaluation ──────────────────────────────────────────────────────────────

export interface MonitorStateLike { breachCount: number; okCount: number; breachSince: Date | null; lastMatchAt: Date | null }
export const EMPTY_STATE: MonitorStateLike = { breachCount: 0, okCount: 0, breachSince: null, lastMatchAt: null };

/** What a rule concluded from one observation. `skip` = no fresh evidence, change nothing. */
export type Verdict =
  | { verdict: 'skip'; reason: string }
  | { verdict: 'breach'; title: string; detail: Record<string, unknown>; state: MonitorStateLike }
  | { verdict: 'pending'; state: MonitorStateLike } // breaching, but not for long enough yet
  /** 0.281 (§288): `evidence`, when there was a reading, is what the recovery records. */
  | { verdict: 'ok'; state: MonitorStateLike; clear: boolean; evidence?: AlertEvidence };

/** Live samples older than this are not evidence of anything current (the OFFLINE monitor covers silence). */
export const LIVE_FRESH_MS = 15 * 60_000;
/** Consecutive good samples before a resource alert clears, so a value hovering at the line does not flap. */
export const CLEAR_AFTER_OK = 2;

export interface Live {
  name: string; isOnline: boolean; lastSeenAt: Date | null;
  cpuLoadPercent: number | null; memoryTotalMb: number | null; memoryFreeMb: number | null;
  systemDiskTotalMb: number | null; systemDiskFreeMb: number | null; liveSampledAt: Date | null;
  rebootRequired: boolean | null; updatesCheckedAt: Date | null;
}

function counted(st: MonitorStateLike, breaching: boolean, now: Date, need: number, title: string, detail: Record<string, unknown>, ev?: AlertEvidence): Verdict {
  if (breaching) {
    const s = { ...st, breachCount: st.breachCount + 1, okCount: 0, breachSince: st.breachSince ?? now };
    return s.breachCount >= need ? { verdict: 'breach', title, detail: { ...detail, samples: s.breachCount, ...(ev ? { evidence: ev } : {}) }, state: s } : { verdict: 'pending', state: s };
  }
  const s = { ...st, breachCount: 0, okCount: st.okCount + 1, breachSince: null };
  return { verdict: 'ok', state: s, clear: s.okCount >= CLEAR_AFTER_OK, ...(ev ? { evidence: ev } : {}) };
}

/**
 * Resource and offline rules, from the computer's live state. Called on each
 * heartbeat (resource) and by the sweep (offline, reboot). `sampleIsNew`
 * says whether this call is a new live sample — counting the same sample
 * twice would make "5 samples" mean "one sample, seen five times".
 */
export function evaluateLive(rule: RuleLike, live: Live, st: MonitorStateLike, now: Date, sampleIsNew: boolean): Verdict {
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const P = p.params as Record<string, number & boolean & string>;
  const fresh = !!live.liveSampledAt && now.getTime() - live.liveSampledAt.getTime() < LIVE_FRESH_MS;
  switch (rule.kind) {
    case 'OFFLINE': {
      const seen = live.lastSeenAt?.getTime() ?? 0;
      const silentMin = (now.getTime() - seen) / 60_000;
      const breaching = !live.isOnline && silentMin >= P.minutes;
      // 0.281 (§288): the silence the sweep sees now; a computer never heard from is silent for an unknown time.
      const ev = evidence({ metric: 'offline.minutes', value: live.lastSeenAt ? Math.floor(silentMin) : null, threshold: P.minutes, unit: 'minutes', observedAt: now, source: 'server_sweep', now });
      if (breaching) {
        return { verdict: 'breach', title: `${live.name} is offline`, detail: { lastSeenAt: live.lastSeenAt?.toISOString() ?? null, minutes: Math.floor(silentMin), evidence: ev }, state: { ...st, breachCount: 1, okCount: 0, breachSince: st.breachSince ?? now } };
      }
      // Back online clears at once: the heartbeat that says so is the evidence.
      return { verdict: 'ok', state: { ...st, breachCount: 0, okCount: st.okCount + 1, breachSince: null }, clear: live.isOnline, evidence: ev };
    }
    case 'DISK_FREE': {
      if (!fresh || !sampleIsNew) return { verdict: 'skip', reason: 'no new live sample' };
      if (!live.systemDiskTotalMb || live.systemDiskFreeMb === null) return { verdict: 'skip', reason: 'disk not reported' };
      const pct = (100 * live.systemDiskFreeMb) / live.systemDiskTotalMb;
      const breaching = pct < P.minFreePercent || (typeof P.minFreeMb === 'number' && live.systemDiskFreeMb < P.minFreeMb);
      return counted(st, breaching, now, 1, `${live.name}: system disk ${pct.toFixed(1)}% free`, { freeMb: live.systemDiskFreeMb, totalMb: live.systemDiskTotalMb, freePercent: Math.round(pct * 10) / 10, minFreePercent: P.minFreePercent, minFreeMb: P.minFreeMb ?? null },
        evidence({ metric: 'disk.free_percent', value: pct, threshold: P.minFreePercent, unit: 'percent', subject: 'system disk', observedAt: live.liveSampledAt, source: 'heartbeat', now }));
    }
    case 'CPU_HIGH': {
      if (!fresh || !sampleIsNew) return { verdict: 'skip', reason: 'no new live sample' };
      if (live.cpuLoadPercent === null) return { verdict: 'skip', reason: 'processor load not reported' };
      return counted(st, live.cpuLoadPercent >= P.percent, now, P.samples, `${live.name}: processor at ${live.cpuLoadPercent}%`, { percent: live.cpuLoadPercent, threshold: P.percent },
        evidence({ metric: 'cpu.load_percent', value: live.cpuLoadPercent, threshold: P.percent, unit: 'percent', observedAt: live.liveSampledAt, source: 'heartbeat', now }));
    }
    case 'MEMORY_HIGH': {
      if (!fresh || !sampleIsNew) return { verdict: 'skip', reason: 'no new live sample' };
      if (!live.memoryTotalMb || live.memoryFreeMb === null) return { verdict: 'skip', reason: 'memory not reported' };
      const used = Math.round((100 * (live.memoryTotalMb - live.memoryFreeMb)) / live.memoryTotalMb);
      return counted(st, used >= P.percent, now, P.samples, `${live.name}: memory ${used}% used`, { usedPercent: used, threshold: P.percent, freeMb: live.memoryFreeMb },
        evidence({ metric: 'memory.used_percent', value: used, threshold: P.percent, unit: 'percent', observedAt: live.liveSampledAt, source: 'heartbeat', now }));
    }
    case 'AGENT_SILENT': {
      // 0.36: reachable (isOnline — RustDesk keeps it true, connectivity.ts)
      // but the agent has not checked in for P.minutes. Silence only grows
      // until the agent checks in, so "not breaching" means it has: that
      // clears at once, whatever the reachability.
      // A computer whose agent has never checked in (RustDesk only, or an
      // install that never completed) has no agent that went silent; the
      // device page already says "never reported". Not this monitor's case.
      if (!live.lastSeenAt) return { verdict: 'skip', reason: 'the agent has never checked in' };
      const silentMin = (now.getTime() - live.lastSeenAt.getTime()) / 60_000;
      const ev = evidence({ metric: 'agent.silent_minutes', value: Math.floor(silentMin), threshold: P.minutes, unit: 'minutes', observedAt: now, source: 'server_sweep', now });
      if (silentMin < P.minutes) return { verdict: 'ok', state: { ...st, breachCount: 0, okCount: st.okCount + 1, breachSince: null }, clear: true, evidence: ev };
      // Silent, and no longer reachable either: that is the Offline
      // monitor's problem. An open agent-silent alert stays open (a hbbs
      // restart must not resolve and re-raise it) and none is raised.
      if (!live.isOnline) return { verdict: 'pending', state: st };
      return { verdict: 'breach', title: agentSilentTitle(live.name, silentMin), detail: { ...agentSilentDetail(live.lastSeenAt, silentMin, P.minutes), evidence: ev }, state: { ...st, breachCount: 1, okCount: 0, breachSince: st.breachSince ?? now } };
    }
    case 'REBOOT_PENDING': {
      if (live.rebootRequired === null || !live.updatesCheckedAt) return { verdict: 'skip', reason: 'restart state not reported' };
      const restartEv = (hours: number) => evidence({ metric: 'restart.pending_hours', value: hours, threshold: P.hours, unit: 'hours', observedAt: live.updatesCheckedAt, source: 'inventory', now });
      if (!live.rebootRequired) return { verdict: 'ok', state: { ...st, breachCount: 0, okCount: st.okCount + 1, breachSince: null }, clear: true, evidence: restartEv(0) };
      // "Since" is when rem0te first saw it pending, not when Windows started
      // wanting it; the alert says so.
      const since = st.breachSince ?? now;
      const s = { ...st, breachCount: 1, okCount: 0, breachSince: since };
      return now.getTime() - since.getTime() >= P.hours * 3_600_000
        ? { verdict: 'breach', title: `${live.name} has needed a restart for ${Math.floor((now.getTime() - since.getTime()) / 3_600_000)} h`, detail: { pendingSince: since.toISOString(), hours: P.hours, note: 'since rem0te first saw the restart pending', evidence: restartEv(Math.floor((now.getTime() - since.getTime()) / 3_600_000)) }, state: s }
        : { verdict: 'pending', state: s };
    }
    default:
      return { verdict: 'skip', reason: 'not a live rule' };
  }
}

/**
 * WARRANTY_EXPIRING (0.56): the computer's hardware warranty ends within
 * `daysBefore` days, or has ended. Swept, stateless: the stored end date
 * (Endpoint.warrantyEndsAt, manual or from a vendor lookup) is the evidence.
 * No date clears (unknown is not "expiring"), and so does a date moved beyond
 * the window; the sweep also resolves and re-raises when an open alert's
 * date is not the stored one, so one alert always names the current date.
 */
export function evaluateWarranty(rule: RuleLike, endsAt: Date | null, name: string, st: MonitorStateLike, now: Date): Verdict {
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const daysBefore = (p.params as { daysBefore: number }).daysBefore;
  const ok: Verdict = { verdict: 'ok', state: { ...st, breachCount: 0, okCount: st.okCount + 1, breachSince: null }, clear: true };
  if (!endsAt || !Number.isFinite(endsAt.getTime())) return ok;
  const daysLeft = Math.floor((endsAt.getTime() - now.getTime()) / 86_400_000);
  const ev = evidence({ metric: 'warranty.days_left', value: daysLeft, threshold: daysBefore, unit: 'days', observedAt: now, source: 'warranty_record', now });
  if (daysLeft >= daysBefore) return { ...ok, evidence: ev };
  const day = endsAt.toISOString().slice(0, 10);
  const ended = endsAt.getTime() <= now.getTime();
  return {
    verdict: 'breach',
    title: ended ? `${name}: hardware warranty ended ${day}` : `${name}: hardware warranty ends ${day}`,
    detail: { endsAt: endsAt.toISOString(), daysLeft, daysBefore, ended, evidence: ev },
    state: { ...st, breachCount: 1, okCount: 0, breachSince: st.breachSince ?? now },
  };
}

/**
 * 0.81: the backup kinds. Read from what a backup provider reported and
 * Rem0te stored (backups/), by the monitoring sweep, on the inventory
 * cadence (MONITOR_INVENTORY_SECONDS). Nothing is asked of the agent, and
 * nothing is evaluated from anything but stored rows. Opt-in: none is in
 * RECOMMENDED.
 *
 * A backup alert is raised on the computer the asset is linked to, one per
 * asset (assetKeyOf), so the alert list's visibility rule (alertWhere) and
 * notification, maintenance windows and PSA tickets all apply unchanged. An
 * asset linked to no computer shows on the Backups page and raises no alert.
 */
export const BACKUP_KINDS: ReadonlySet<MonitorKind> = new Set(['BACKUP_STALE', 'BACKUP_FAILED', 'DRILL_FAILED', 'RPO_EXCEEDED']);
/** An asset id as it reaches a dedup key (a cuid). */
export const ASSET_ID = /^[A-Za-z0-9_-]{8,64}$/;
/** One alert per asset: the rule, the computer and the asset id. Rule keys have no ':', so drivePrefixOf is the prefix. */
export const assetKeyOf = (ruleKey: string, endpointId: string, assetId: string) => `${ruleKey}:${endpointId}:${assetId}`;

/** 0.281 (§288): a backup verdict, with its evidence on a breach's detail and on a clear. */
export type BackupVerdictWithEvidence = Exclude<BackupVerdict, { verdict: 'ok' }> | { verdict: 'ok'; evidence?: AlertEvidence };

export function evaluateBackup(rule: RuleLike, name: string, facts: AssetFacts, now: Date): BackupVerdictWithEvidence {
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const P = p.params as { hours?: number; consecutive?: number; days?: number; fallbackHours?: number };
  switch (rule.kind) {
    case 'BACKUP_STALE': return withEvidence(staleVerdict(name, facts, P.hours!, now), backupEvidence('BACKUP_STALE', facts, P, now));
    case 'BACKUP_FAILED': return withEvidence(failedVerdict(name, facts, P.consecutive!), backupEvidence('BACKUP_FAILED', facts, P, now));
    case 'DRILL_FAILED': return withEvidence(drillVerdict(name, facts, P.days!, now), backupEvidence('DRILL_FAILED', facts, P, now));
    case 'RPO_EXCEEDED': return withEvidence(rpoVerdict(name, facts, P.fallbackHours, now), backupEvidence('RPO_EXCEEDED', facts, P, now));
    default: return { verdict: 'skip', reason: 'not a backup rule' };
  }
}

/**
 * 0.281 (§288): put a monitor's evidence on what its pure verdict decided,
 * without changing the decision: on a breach's detail, on a hold's open
 * detail (what an open alert is rewritten to), and beside a clear (what the
 * recovery records). Skip and pending carry none.
 */
function withEvidence<V extends { verdict: string }>(v: V, ev: AlertEvidence | null): V & { evidence?: AlertEvidence } {
  if (!ev) return v;
  const o = v as V & { detail?: Record<string, unknown>; openDetail?: Record<string, unknown> };
  if (v.verdict === 'breach' && o.detail) return { ...v, detail: { ...o.detail, evidence: ev } };
  if (v.verdict === 'hold' && o.openDetail) return { ...v, openDetail: { ...o.openDetail, evidence: ev } };
  if (v.verdict === 'ok') return { ...v, evidence: ev };
  return v;
}

/**
 * The backup kinds' evidence, from the same stored rows the verdict read
 * (backups/state.ts stays pure and unchanged). Observed when the provider
 * last reported anything about the asset: an asset it stopped reporting has
 * stale evidence, and says so.
 */
function backupEvidence(kind: string, f: AssetFacts, P: { hours?: number; consecutive?: number; days?: number; fallbackHours?: number }, now: Date): AlertEvidence | null {
  const t = (d: Date | null | undefined) => (d ? d.getTime() : 0);
  const reportedAt = Math.max(t(f.firstSeenAt), ...f.jobs.map((j) => t(j.finishedAt ?? j.startedAt)), ...f.points.map((x) => t(x.pointAt)), ...f.drills.map((d) => t(d.finishedAt ?? d.startedAt)));
  const base = { source: 'backup_provider' as const, observedAt: reportedAt, now };
  switch (kind) {
    case 'BACKUP_STALE': {
      const ok = lastSuccessAt(f.jobs);
      return evidence({ ...base, metric: 'backup.hours_since_success', value: ok ? Math.floor((now.getTime() - ok.getTime()) / 3_600_000) : null, threshold: P.hours ?? null, unit: 'hours' });
    }
    case 'BACKUP_FAILED': {
      const fin = [...f.jobs].filter((j) => j.finishedAt && j.completion !== 'running' && j.completion !== 'unknown').sort((a, b) => t(b.finishedAt) - t(a.finishedAt));
      const run = fin.findIndex((j) => j.completion !== 'failed');
      return evidence({ ...base, metric: 'backup.failed_in_a_row', value: run < 0 ? fin.length : run, threshold: P.consecutive ?? null, unit: 'count' });
    }
    case 'DRILL_FAILED': {
      const d = f.drills.filter((x) => !x.simulated && x.finishedAt && ['passed', 'failed', 'partial'].includes(x.result)).sort((a, b) => t(b.finishedAt) - t(a.finishedAt))[0];
      if (!d) return null;
      return evidence({ ...base, metric: 'restore_drill.passed', value: d.result === 'passed' ? 1 : 0, threshold: 1, unit: 'state', subject: d.scope, observedAt: d.finishedAt });
    }
    case 'RPO_EXCEEDED': {
      const at = newestRestorableAt(f);
      const target = targetsOf(f).rpoMinutes ?? (P.fallbackHours ? P.fallbackHours * 60 : null);
      return evidence({ ...base, metric: 'backup.recovery_point_age_minutes', value: at ? Math.floor((now.getTime() - at.getTime()) / 60_000) : null, threshold: target, unit: 'minutes' });
    }
    default: return null;
  }
}

/**
 * 0.133 (sec.policy-drift-alerts, §125): the security kind. Read from the
 * drift history the score sweep stores (SecurityPolicyDrift, 0.128 §121) by
 * the monitoring sweep, on the inventory cadence. Nothing is asked of the
 * agent and nothing is evaluated from anything but stored rows. Opt-in: not
 * in RECOMMENDED. A separate set, as BACKUP_KINDS is: 0.55's INVENTORY_KINDS
 * and the 0.36 SWEEP_KINDS are unchanged.
 *
 * One alert per computer and policy (drift-alerts.ts driftKeyOf), raised on
 * the computer, so the alert list's visibility rule (alertWhere),
 * notification, maintenance windows, alert quality rules and PSA tickets all
 * apply unchanged. drift-alerts.ts (pure) decides; this only parses the
 * monitor's parameters.
 */
export const SECURITY_KINDS: ReadonlySet<MonitorKind> = new Set(['SECURITY_POLICY_DRIFT']);

/**
 * 0.142 (sec.policy-drift-grouping, §134): a monitor's grouping, from its
 * stored parameters (off when they do not parse). Its `holdMs` is how long a
 * new per-computer drift alert waits before anyone is told.
 */
export function driftGroupingOf(rule: RuleLike): ReturnType<typeof driftGrouping> {
  if (rule.kind !== 'SECURITY_POLICY_DRIFT') return { on: false };
  const p = parseParams(rule.kind, rule.params);
  return p.ok ? driftGrouping(p.params as { group?: number; groupMinutes?: number }) : { on: false };
}

export function evaluatePolicyDrift(rule: RuleLike, i: { name: string; policyId: string; state: string; since: Date; revision: number; visitedAt: Date | null }, now: Date): (DriftAlertVerdict & { evidence?: AlertEvidence }) | { verdict: 'skip'; reason: string } {
  if (rule.kind !== 'SECURITY_POLICY_DRIFT') return { verdict: 'skip', reason: 'not a security rule' };
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const P = p.params as { hours: number; conflicts: boolean };
  const v = driftAlertVerdict({
    name: i.name, policyId: i.policyId, state: i.state, since: i.since.getTime(), revision: i.revision,
    visitedAt: i.visitedAt ? i.visitedAt.getTime() : null, now: now.getTime(), hours: P.hours, conflicts: P.conflicts,
  });
  // 0.281 (§288): 1 compliant, 0 not (or in conflict), unknown when the evidence is missing or the sweep has not
  // re-checked; observed when the score sweep last visited. The policy is named by its id only, as the alert does.
  const compliant = i.state === 'not_compliant' || i.state === 'conflict' ? 0 : i.state === 'unknown' || v.verdict === 'hold' ? null : 1;
  return withEvidence(v, evidence({ metric: 'security_policy.compliant', value: compliant, threshold: 1, unit: 'state', subject: i.policyId, observedAt: i.visitedAt, source: 'security_score', now }));
}

/**
 * 0.211 (sec.rotation-overdue-notify, §206): the rotation kind. Read from what
 * the server already stores about each computer's permanent password
 * (RustdeskNode's rotation columns, 0.162 §153, and RotateAfterUseJob, 0.205
 * §199) by the monitoring sweep, on the inventory cadence. Nothing is asked
 * of the agent and nothing is written but the alert. Opt-in: not in
 * RECOMMENDED. Its own set, as SECURITY_KINDS is.
 *
 * One alert per computer (dedupKeyOf), raised on the computer, so the alert
 * list's visibility rule (alertWhere), notification policies, maintenance
 * windows, alert quality rules and PSA tickets apply unchanged.
 * rotation-alerts.ts (pure) decides; this only parses the parameters.
 */
export const ROTATION_KINDS: ReadonlySet<MonitorKind> = new Set(['CREDENTIAL_ROTATION']);

export function evaluateRotation(rule: RuleLike, i: Omit<RotationAlertInput, 'hours' | 'failed' | 'refused' | 'notStaged'>): (RotationAlertVerdict & { evidence?: AlertEvidence }) | { verdict: 'skip'; reason: string } {
  if (rule.kind !== 'CREDENTIAL_ROTATION') return { verdict: 'skip', reason: 'not a rotation rule' };
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const P = p.params as { hours: number; failed: boolean; refused: boolean; notStaged: boolean };
  const v = rotationAlertVerdict({ ...i, hours: P.hours, failed: P.failed, refused: P.refused, notStaged: P.notStaged });
  // 0.281 (§288): how long the staged rotation has waited (none staged: no value); the cause is the subject. Observed
  // when the sweep read the server's own record; nothing here names a password, a secret or a RustDesk ID.
  const pending = i.pendingAt !== null && Number.isFinite(i.pendingAt) ? Math.floor((i.now - i.pendingAt) / 3_600_000) : null;
  const cause = v.verdict === 'breach' ? v.cause : v.verdict === 'hold' ? 'pending' : null;
  return withEvidence(v, evidence({ metric: 'rotation.hours_since_staged', value: pending, threshold: P.hours, unit: 'hours', subject: cause, observedAt: i.now, source: 'rotation_record', now: i.now }));
}

/**
 * 0.239 (mon.disk-forecast, §235): the disk forecast kind. Read from the
 * volume history the server already stores (EndpointDiskSample, one row per
 * volume per inventory pass) by the monitoring sweep, at most every
 * MONITOR_FORECAST_SECONDS (an hour by default: the samples arrive six-hourly).
 * Nothing is asked of the agent and nothing is written but the alert. Opt-in:
 * not in RECOMMENDED. Its own set, as ROTATION_KINDS is.
 *
 * One alert per drive letter (driveKeyOf), as DRIVE_FREE, raised on the
 * computer, and from 0.246 (§243) one per Linux or macOS mount point
 * (volumeKeyOf), so the alert list's visibility rule, notification policies,
 * maintenance windows, alert quality rules and PSA tickets apply unchanged.
 * disk-forecast.ts forecasts and forecast-alerts.ts decides (both pure); this
 * only parses the parameters and picks the drives.
 */
export const FORECAST_KINDS: ReadonlySet<MonitorKind> = new Set(['DISK_FORECAST']);

export interface ForecastDriveVerdict { drive: string; dedupKey: string; v: ForecastAlertVerdict & { evidence?: AlertEvidence } }

export function evaluateForecast(
  rule: RuleLike, ep: { id: string; name: string },
  volumes: { drive: string; points: ForecastPoint[]; freeMb?: number | null; totalMb?: number | null; fsType?: string | null; readOnly?: boolean | null }[], now: Date,
): { verdict: 'skip'; reason: string } | { verdict: 'drives'; drives: ForecastDriveVerdict[] } {
  if (rule.kind !== 'DISK_FORECAST') return { verdict: 'skip', reason: 'not a forecast rule' };
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const P = p.params as { days: number; windowDays: number; drives: string[]; exceptDrives: string[]; mounts: string[]; exceptMounts: string[] };
  const out: ForecastDriveVerdict[] = [];
  const seen = new Set<string>();
  for (const vol of volumes) {
    const v = volumeOf(vol.drive, DRIVE_LETTER);
    if (!v || seen.has(v.id)) continue;
    const drive = v.id;
    if (v.kind === 'drive' && !DRIVE_LETTER.test(drive)) continue;
    if (!covers(P, v, vol.fsType)) continue;
    if (isReadOnlyVolume(v, vol.readOnly)) continue;
    seen.add(drive);
    const forecast = forecastDisk(vol.points, now.getTime(), P.windowDays);
    // 0.281 (§288): days to full (no value when the history cannot say), observed at the newest sample it was drawn through.
    const daysToFull = forecast.status === 'insufficient' ? null : forecast.daysToFull;
    out.push({
      drive, dedupKey: volumeKeyOf(rule.key, ep.id, drive),
      v: withEvidence(forecastAlertVerdict({ name: ep.name, drive, days: P.days, forecast, freeMb: vol.freeMb, totalMb: vol.totalMb }),
        evidence({ metric: 'volume.days_to_full', value: daysToFull, threshold: P.days, unit: 'days', subject: drive, observedAt: forecast.lastAt, source: 'disk_history', now })),
    });
    if (out.length >= MAX_DRIVES) break;
  }
  return { verdict: 'drives', drives: out };
}

/**
 * WINDOWS_SUPPORT (0.326, §352; pm.os-support-fleet-warning,
 * pm.quality-update-staleness): opt-in (no code or migration creates one, and
 * it is not in RECOMMENDED, whose set is pinned). One alert per computer,
 * for one cause at a time, most serious first:
 *
 *   ended    osSupport() says the build stopped receiving security updates;
 *   behind   (behindDays > 0) the msrc feed's stored months list a fix
 *            released more than behindDays ago above the reported revision
 *            (qualityUpdateLag); the feed off or not fresh is never behind;
 *   ending   support ends within daysBefore days (0 = off).
 *
 * Stateless, from stored facts: the inventory caption, build and revision,
 * the end-of-servicing table in the code, and the stored guide rows. Unknown
 * is never ended or behind, so it clears (an open alert resolves saying the
 * state can no longer be judged). The title carries dates, never a day count,
 * so it does not change from one sweep to the next; `cause` is in the detail,
 * and the sweep resolves and re-raises when it changes (ending → ended), so
 * that change is notified once and nothing else is.
 */
export const SUPPORT_KINDS: ReadonlySet<MonitorKind> = new Set(['WINDOWS_SUPPORT']);
export type SupportCause = 'ended' | 'behind' | 'ending';

export function evaluateWindowsSupport(
  rule: RuleLike, facts: QualityInput, name: string, fixes: readonly QualityFix[], feed: 'off' | 'empty' | 'fresh' | 'stale', st: MonitorStateLike, now: Date,
): Verdict {
  if (rule.kind !== 'WINDOWS_SUPPORT') return { verdict: 'skip', reason: 'not a Windows support rule' };
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const P = p.params as { daysBefore: number; behindDays: number };
  const t = now.getTime();
  const observedAt = facts.inventoryAt ?? t;
  const sup = fleetOsSupport({ platform: facts.platform, osCaption: facts.osCaption, osBuild: facts.osBuild, inventoryAt: facts.inventoryAt === null ? null : new Date(facts.inventoryAt) }, t);
  const daysLeft = sup.endsOn ? Math.floor((new Date(`${sup.endsOn}T00:00:00Z`).getTime() - t) / 86_400_000) : null;
  const supportEv = evidence({ metric: 'windows.servicing_days', value: daysLeft, threshold: P.daysBefore, unit: 'days', subject: 'end of support', observedAt, source: 'inventory', now });
  const ok: Verdict = { verdict: 'ok', state: { ...st, breachCount: 0, okCount: st.okCount + 1, breachSince: null }, clear: true, evidence: supportEv };
  const breach = (cause: SupportCause, title: string, detail: Record<string, unknown>): Verdict => ({
    verdict: 'breach', title, detail: { cause, build: sup.build, endsOn: sup.endsOn, ...detail },
    state: { ...st, breachCount: 1, okCount: 0, breachSince: st.breachSince ?? now },
  });
  if (sup.state === 'ended') {
    return breach('ended', `${name}: Windows no longer receives security updates (ended ${sup.endsOn})`, {
      supportDetail: sup.detail, fix: SUPPORT_FIX, evidence: supportEv,
    });
  }
  if (P.behindDays > 0) {
    const lag = qualityUpdateLag(facts, fixes, feed, t, { afterDays: P.behindDays });
    if (lag.state === 'behind' && lag.missing) {
      return breach('behind', `${name}: missing the monthly Windows update released ${lag.missing.releasedAt}`, {
        revision: lag.revision, missing: lag.missing, behindDays: P.behindDays, supportDetail: lag.detail,
        evidence: evidence({ metric: 'windows.servicing_days', value: lag.days, threshold: P.behindDays, unit: 'days', subject: 'monthly update', observedAt, source: 'inventory', now }),
      });
    }
  }
  if (P.daysBefore > 0 && (sup.state === 'ending' || sup.state === 'supported') && daysLeft !== null && daysLeft >= 0 && daysLeft < P.daysBefore) {
    return breach('ending', `${name}: Windows stops receiving security updates on ${sup.endsOn}`, {
      supportDetail: sup.detail, fix: 'Plan the upgrade to a supported Windows release before then.', daysBefore: P.daysBefore, evidence: supportEv,
    });
  }
  return ok;
}

/**
 * "40 min", "3 h", "12 d". Coarse on purpose: an open alert's title is
 * rewritten only when this changes (tens of minutes, then hours, then days),
 * not on every sweep.
 */
export function silentFor(minutes: number): string {
  if (minutes < 60) return `${Math.floor(minutes / 10) * 10} min`;
  if (minutes < 48 * 60) return `${Math.floor(minutes / 60)} h`;
  return `${Math.floor(minutes / 1440)} d`;
}

/** What the agent-silent alert says. Remote control should still work; the agent needs updating or reinstalling. */
export const AGENT_SILENT_ADVICE = 'Remote control should still work: RustDesk is reachable. Use Update agent on the computer’s Agent card, or re-run the installer on the machine.';
export function agentSilentTitle(name: string, silentMin: number): string {
  return `${name}: agent silent for ${silentFor(silentMin)} — remote control should still work`;
}
export function agentSilentDetail(lastSeenAt: Date, silentMin: number, threshold: number): Record<string, unknown> {
  return {
    lastHeartbeatAt: lastSeenAt.toISOString(),
    silentMinutes: Math.floor(silentMin),
    thresholdMinutes: threshold,
    remoteControl: 'should still work (RustDesk reachable)',
    whatToDo: AGENT_SILENT_ADVICE,
  };
}

/** A service rule, from a monitor report. */
export function evaluateService(rule: RuleLike, svc: ServiceReport | undefined, name: string, st: MonitorStateLike, now: Date): Verdict {
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  if (!svc) return { verdict: 'skip', reason: 'service not in the report' };
  const P = p.params as { service: string; alertIfMissing: boolean; ignoreDisabled: boolean };
  // 0.281 (§288): 1 running, 0 not; the subject is the monitor's own allowlisted service name, observed when the report arrived.
  const ev = (running: 0 | 1) => evidence({ metric: 'service.running', value: running, threshold: 1, unit: 'state', subject: P.service, observedAt: now, source: 'monitor_report', now });
  if (svc.status === 'Missing') {
    return P.alertIfMissing
      ? { verdict: 'breach', title: `${name}: service ${P.service} is not installed`, detail: { service: P.service, status: 'Missing', evidence: ev(0) }, state: { ...st, breachCount: st.breachCount + 1, okCount: 0, breachSince: st.breachSince ?? now } }
      : { verdict: 'ok', state: { ...st, breachCount: 0, okCount: st.okCount + 1, breachSince: null }, clear: true };
  }
  if (P.ignoreDisabled && svc.startType === 'Disabled') return { verdict: 'ok', state: { ...st, breachCount: 0, okCount: st.okCount + 1, breachSince: null }, clear: true };
  const running = svc.status === 'Running';
  if (running) return { verdict: 'ok', state: { ...st, breachCount: 0, okCount: st.okCount + 1, breachSince: null }, clear: true, evidence: ev(1) };
  // A service mid-transition gets one more report before it counts.
  const need = /Pending$/.test(svc.status) ? 2 : 1;
  return counted(st, true, now, need, `${name}: service ${P.service} is ${svc.status.toLowerCase()}`, { service: P.service, status: svc.status, startType: svc.startType }, ev(0));
}

/**
 * An event rule, from a monitor report. Matches raise (or repeat) the alert;
 * the alert clears after `clearAfterMinutes` with no further matches — the
 * sweep calls this with `ev` undefined to check that.
 */
export function evaluateEvents(rule: RuleLike, ev: EventReport | undefined, name: string, st: MonitorStateLike, now: Date, counted: number = ev?.count ?? 0): Verdict {
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const P = p.params as { log: string; ids: number[]; threshold: number; clearAfterMinutes: number };
  // 0.66: `counted` is what the classifier left after taking out events that
  // matched a known-harmless pattern (classify.ts); it defaults to the count.
  if (ev && counted >= P.threshold) {
    return {
      verdict: 'breach', title: `${name}: ${counted} matching event${counted === 1 ? '' : 's'} in ${P.log}`,
      detail: {
        log: P.log, count: ev.count, ...(counted !== ev.count ? { counted } : {}), newestAt: ev.newestAt, sample: ev.sample, samples: ev.samples, threshold: P.threshold,
        // 0.281 (§288): observed when the agent checked (its clock, never later than the report's arrival).
        evidence: evidence({ metric: 'events.matched', value: counted, threshold: P.threshold, unit: 'count', subject: P.log, observedAt: ev.checkedAt, source: 'monitor_report', now }),
      },
      state: { ...st, breachCount: st.breachCount + 1, okCount: 0, breachSince: st.breachSince ?? now, lastMatchAt: now },
    };
  }
  const quietFor = st.lastMatchAt ? now.getTime() - st.lastMatchAt.getTime() : Infinity;
  return { verdict: 'ok', state: { ...st, okCount: st.okCount + (ev ? 1 : 0) }, clear: quietFor >= P.clearAfterMinutes * 60_000 };
}

// ── Inventory and patch-evidence monitors (0.55) ────────────────────────────
//
// Four kinds read only what the server already stores — the inventory pass's
// drive list, the live sample's boot time, the signed agent's patch scan and
// Rem0te's own update-install results — so they need no agent change. The
// sweep evaluates them (monitoring.service.ts, at most every
// MONITOR_INVENTORY_SECONDS) and they change nothing on a computer.

/** A drive reading counts only from an inventory pass this recent (the pass runs six-hourly). */
export const INVENTORY_FRESH_MS = 48 * 3_600_000;
/** Percentage points above the line before a drive alert clears, so a drive hovering at the line does not flap. */
export const DRIVE_CLEAR_MARGIN = 2;
/**
 * At most this many volumes judged per computer: the inventory keeps 32. A
 * Windows computer has at most 26 letters, so this bounds only mounts (0.246;
 * it was 26 when only letters counted).
 */
export const MAX_DRIVES = 32;

/** One alert per drive: the computer's key plus the letter. Rule keys have no ':' (RULE_KEY), so the prefix is unambiguous. */
export const drivePrefixOf = (ruleKey: string, endpointId: string) => `${ruleKey}:${endpointId}:`;
export const driveKeyOf = (ruleKey: string, endpointId: string, drive: string) => `${drivePrefixOf(ruleKey, endpointId)}${drive.slice(0, 1)}`;
/**
 * 0.246 (§243): any volume's key. A drive letter is driveKeyOf's, unchanged,
 * so every alert open before 0.246 keeps deduplicating as it did; anything
 * else is a mount, whose last part is mountSuffix's (the mount when plain and
 * short, else a hash): never a lone letter, never a ':', at most 48 characters.
 */
export const volumeKeyOf = (ruleKey: string, endpointId: string, volume: string) =>
  (DRIVE_LETTER.test(volume) ? driveKeyOf(ruleKey, endpointId, volume) : `${drivePrefixOf(ruleKey, endpointId)}${mountSuffix(volume)}`);

export interface DriveVerdict { drive: string; dedupKey: string; verdict: 'breach' | 'ok' | 'hold'; title: string; detail: Record<string, unknown> }

const finiteNonNeg = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null);

/**
 * DRIVE_FREE: every fixed drive in the last inventory pass, by letter
 * (DRIVE_LETTER), and from 0.246 (§243) every Linux or macOS mount point but
 * the pseudo-filesystems (volume-keys.ts covers). `hold` is between the line
 * and the line plus DRIVE_CLEAR_MARGIN: an open alert stays open and none is
 * raised.
 */
export function evaluateDrives(rule: RuleLike, ep: { id: string; name: string }, inv: { disks: unknown; collectedAt: Date | null } | null, now: Date):
  { verdict: 'skip'; reason: string } | { verdict: 'drives'; drives: DriveVerdict[] } {
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const P = p.params as { minFreePercent: number; minFreeMb?: number; drives: string[]; exceptDrives: string[]; mounts: string[]; exceptMounts: string[] };
  if (!inv?.collectedAt || now.getTime() - inv.collectedAt.getTime() > INVENTORY_FRESH_MS) return { verdict: 'skip', reason: 'no recent inventory pass' };
  if (!Array.isArray(inv.disks)) return { verdict: 'skip', reason: 'drives not reported' };
  const out: DriveVerdict[] = [];
  const seen = new Set<string>();
  for (const raw of inv.disks.slice(0, 64)) {
    const d = (raw ?? {}) as Record<string, unknown>;
    const v = volumeOf(d.drive, DRIVE_LETTER);
    if (!v) continue;
    const drive = v.id;
    if (v.kind === 'drive') {
      if (!DRIVE_LETTER.test(drive) || seen.has(drive)) continue;
    } else if (seen.has(drive)) continue;
    if (!covers(P, v, d.fsType)) continue;
    if (isReadOnlyVolume(v, d.readOnly)) continue;
    const total = finiteNonNeg(d.totalBytes), free = finiteNonNeg(d.freeBytes);
    if (!total || free === null || free > total) continue;
    seen.add(drive);
    const pct = (100 * free) / total;
    const freeMb = Math.floor(free / 1_048_576), totalMb = Math.floor(total / 1_048_576);
    const breach = pct < P.minFreePercent || (typeof P.minFreeMb === 'number' && freeMb < P.minFreeMb);
    const clear = pct >= P.minFreePercent + DRIVE_CLEAR_MARGIN && (typeof P.minFreeMb !== 'number' || freeMb >= P.minFreeMb * 1.05);
    out.push({
      drive, dedupKey: volumeKeyOf(rule.key, ep.id, drive), verdict: breach ? 'breach' : clear ? 'ok' : 'hold',
      title: `${ep.name}: ${v.kind === 'drive' ? 'drive' : 'volume'} ${drive} ${pct.toFixed(1)}% free`,
      detail: {
        drive, freeMb, totalMb, freePercent: Math.round(pct * 10) / 10, minFreePercent: P.minFreePercent, minFreeMb: P.minFreeMb ?? null, inventoryAt: inv.collectedAt.toISOString(),
        evidence: evidence({ metric: 'volume.free_percent', value: pct, threshold: P.minFreePercent, unit: 'percent', subject: drive, observedAt: inv.collectedAt, source: 'inventory', now }),
      },
    });
    if (out.length >= MAX_DRIVES) break;
  }
  return { verdict: 'drives', drives: out };
}

/**
 * UPTIME_LONG: not restarted in P.days, from the live sample's boot time.
 * Only a live sample under LIVE_FRESH_MS counts: an offline computer may have
 * restarted since, so its alert is neither raised nor cleared.
 */
export function evaluateUptime(rule: RuleLike, live: { name: string; lastBootAt: Date | null; uptimeSeconds: number | null; liveSampledAt: Date | null }, now: Date): Verdict {
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const P = p.params as { days: number };
  if (!live.liveSampledAt || now.getTime() - live.liveSampledAt.getTime() >= LIVE_FRESH_MS) return { verdict: 'skip', reason: 'no recent live sample' };
  const bootMs = live.lastBootAt ? live.lastBootAt.getTime()
    : typeof live.uptimeSeconds === 'number' && live.uptimeSeconds >= 0 ? live.liveSampledAt.getTime() - live.uptimeSeconds * 1000 : null;
  if (bootMs === null || !Number.isFinite(bootMs)) return { verdict: 'skip', reason: 'boot time not reported' };
  if (bootMs > now.getTime() + 5 * 60_000) return { verdict: 'skip', reason: 'boot time is in the future' };
  const days = (now.getTime() - bootMs) / 86_400_000;
  const ev = evidence({ metric: 'uptime.days', value: Math.floor(days), threshold: P.days, unit: 'days', observedAt: live.liveSampledAt, source: 'heartbeat', now });
  if (days < P.days) return { verdict: 'ok', state: { ...EMPTY_STATE, okCount: 1 }, clear: true, evidence: ev };
  return {
    verdict: 'breach', title: `${live.name}: not restarted for ${Math.floor(days)} days`,
    detail: { lastBootAt: new Date(bootMs).toISOString(), uptimeDays: Math.floor(days), thresholdDays: P.days, evidence: ev },
    state: { ...EMPTY_STATE, breachCount: 1, breachSince: new Date(bootMs) },
  };
}

/** The scan's updates of the watched classes, by update id, with when Rem0te first saw each offered. */
export type SeenUpdates = Record<string, string>;
export const MAX_SEEN_UPDATES = 100;

/**
 * UPDATES_MISSING: security or critical updates the signed agent's patch
 * scan has offered for P.days. A scan does not say when Windows first
 * offered an update, so the age is from when Rem0te first saw it in a scan
 * (`seen`, kept in EndpointMonitorState.lastValue); the alert says so. A
 * stale or failed scan changes nothing. Optional (browse-only) updates do
 * not count.
 */
export function evaluateMissingUpdates(rule: RuleLike, name: string, posture: unknown, seen: SeenUpdates, now: Date):
  { verdict: 'skip'; reason: string } | { verdict: 'breach'; title: string; detail: Record<string, unknown>; seen: SeenUpdates } | { verdict: 'ok'; seen: SeenUpdates; evidence?: AlertEvidence } {
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const P = p.params as { days: number; classes: (typeof UPDATE_CLASS_NAMES)[number][] };
  const scan = Posture.safeParse(posture);
  if (!scan.success) return { verdict: 'skip', reason: 'no patch scan from the signed agent' };
  if (scan.data.error) return { verdict: 'skip', reason: 'the last patch scan failed' };
  if (now.getTime() - Date.parse(scan.data.scannedAt) > STALE_AFTER_MS) return { verdict: 'skip', reason: 'the last patch scan is stale' };
  const want = new Map(P.classes.map((c) => [UPDATE_CLASS_GUID[c], c]));
  const next: SeenUpdates = {};
  const old: { kb: string | null; title: string; class: string; since: string }[] = [];
  for (const u of scan.data.updates) {
    const cls = want.get(u.classification);
    if (!cls || u.browseOnly || next[u.updateId]) continue;
    if (Object.keys(next).length >= MAX_SEEN_UPDATES) break;
    const prev = typeof seen[u.updateId] === 'string' ? Date.parse(seen[u.updateId]) : NaN;
    const since = Number.isFinite(prev) && prev <= now.getTime() ? new Date(prev) : now;
    next[u.updateId] = since.toISOString();
    if (now.getTime() - since.getTime() >= P.days * 86_400_000) old.push({ kb: u.kb ?? null, title: u.title.slice(0, 160), class: cls, since: since.toISOString() });
  }
  // 0.281 (§288): the longest any watched update has been outstanding (0 with none), from the scan.
  const oldestDays = Math.floor(Math.max(0, ...Object.values(next).map((v) => now.getTime() - Date.parse(v))) / 86_400_000);
  const ev = evidence({ metric: 'updates.oldest_outstanding_days', value: oldestDays, threshold: P.days, unit: 'days', observedAt: scan.data.scannedAt, source: 'patch_scan', now });
  if (!old.length) return { verdict: 'ok', seen: next, evidence: ev };
  return {
    verdict: 'breach', seen: next,
    title: `${name}: ${old.length} security or critical update${old.length === 1 ? '' : 's'} outstanding for over ${P.days} days`,
    detail: { count: old.length, thresholdDays: P.days, classes: P.classes, updates: old.slice(0, 10), scannedAt: scan.data.scannedAt, note: 'counted from when Rem0te first saw each update offered', evidence: ev },
  };
}

/** One update-install result Rem0te recorded: an ActionTarget of windows.update.install. */
export interface DeploymentResultLike { resultAt: Date | null; result: unknown }
const UPDATE_OK = new Set(['installed', 'restart_required', 'already_installed']);

/**
 * UPDATE_FAILED: an update install that failed in the last P.days, from two
 * sources — Windows Update's own history in the patch scan (an install by
 * anyone) and Rem0te's deployment results (the signed agent's final result).
 * A failure is forgotten once a later install of the same update succeeded,
 * or once it is older than the window, which is how the alert clears.
 */
export function evaluateFailedUpdates(rule: RuleLike, name: string, posture: unknown, deployments: DeploymentResultLike[], now: Date): Verdict {
  const p = parseParams(rule.kind, rule.params);
  if (!p.ok) return { verdict: 'skip', reason: `invalid params: ${p.error}` };
  const P = p.params as { days: number };
  const scan = Posture.safeParse(posture);
  const history = scan.success ? scan.data.history : [];
  if (!scan.success && !deployments.length) return { verdict: 'skip', reason: 'no update history or deployment result' };
  const since = now.getTime() - P.days * 86_400_000;
  const titles = new Map<string, { kb: string | null; title: string }>();
  if (scan.success) for (const u of [...scan.data.history, ...scan.data.updates]) if (!titles.has(u.updateId)) titles.set(u.updateId, { kb: u.kb ?? null, title: u.title.slice(0, 160) });
  // When each update last installed successfully, from either source.
  const okAt = new Map<string, number>();
  const bump = (id: string, at: number) => { if (at > (okAt.get(id) ?? -Infinity)) okAt.set(id, at); };
  for (const h of history) { const at = Date.parse(h.date); if (h.operation === 'install' && (h.result === 'succeeded' || h.result === 'succeeded_with_errors') && Number.isFinite(at)) bump(h.updateId, at); }
  const results: { updateId: string; at: number; state: string; hresult: string | null }[] = [];
  for (const d of deployments) {
    const at = d.resultAt?.getTime();
    const ups = (d.result as { updates?: unknown } | null)?.updates;
    if (!at || !Array.isArray(ups)) continue;
    for (const u of ups.slice(0, 200)) {
      const o = (u ?? {}) as Record<string, unknown>;
      if (typeof o.updateId !== 'string' || typeof o.state !== 'string') continue;
      results.push({ updateId: o.updateId, at, state: o.state, hresult: typeof o.hresult === 'string' && /^0x[0-9A-Fa-f]{1,8}$/.test(o.hresult) ? o.hresult : null });
      if (UPDATE_OK.has(o.state)) bump(o.updateId, at);
    }
  }
  const failures = new Map<string, { at: number; source: 'windows_update' | 'deployment'; hresult: string | null }>();
  const add = (id: string, at: number, source: 'windows_update' | 'deployment', hresult: string | null) => {
    if (!Number.isFinite(at) || at < since || at > now.getTime() + 5 * 60_000) return;
    if ((okAt.get(id) ?? -Infinity) > at) return;
    const cur = failures.get(id);
    if (!cur || at > cur.at) failures.set(id, { at, source, hresult });
  };
  for (const h of history) if (h.operation === 'install' && h.result === 'failed') add(h.updateId, Date.parse(h.date), 'windows_update', h.hresult ?? null);
  for (const r of results) if (r.state === 'failed') add(r.updateId, r.at, 'deployment', r.hresult);
  // 0.281 (§288): observed when the newest evidence was gathered: the scan, else the newest deployment result.
  const newestResult = Math.max(-Infinity, ...deployments.map((d) => d.resultAt?.getTime() ?? -Infinity));
  const fromScan = scan.success && (!Number.isFinite(newestResult) || Date.parse(scan.data.scannedAt) >= newestResult);
  const ev = (n: number) => evidence({ metric: 'updates.failed', value: n, threshold: 1, unit: 'count', observedAt: fromScan && scan.success ? scan.data.scannedAt : newestResult, source: fromScan ? 'patch_scan' : 'deployment_results', now });
  if (!failures.size) return { verdict: 'ok', state: { ...EMPTY_STATE, okCount: 1 }, clear: true, evidence: ev(0) };
  const list = [...failures.entries()].sort((a, b) => b[1].at - a[1].at).map(([id, f]) => ({ kb: titles.get(id)?.kb ?? null, title: titles.get(id)?.title ?? id, at: new Date(f.at).toISOString(), source: f.source, hresult: f.hresult }));
  return {
    verdict: 'breach', title: `${name}: ${list.length} update install${list.length === 1 ? '' : 's'} failed in the last ${P.days} days`,
    detail: { count: list.length, days: P.days, failures: list.slice(0, 10), evidence: ev(list.length) },
    state: { ...EMPTY_STATE, breachCount: 1 },
  };
}

// ── Automatic PSA tickets (0.55) ────────────────────────────────────────────

export const AUTO_TICKET = {
  /** Sends per alert, the first included (0076's CHECK says the same). */
  maxAttempts: 4,
  /** Wait after the 1st, 2nd and 3rd failed send. */
  backoffMinutes: [5, 30, 120],
  /** A 'sending' row older than this was interrupted (a restart mid-send); it is given up, not resent, so a ticket is never made twice. */
  stuckMs: 15 * 60_000,
  /** Sends (first tries and retries) per business per hour; PSA_AUTO_TICKETS_PER_HOUR overrides. */
  perBusinessPerHour: 10,
  /** Alerts looked at per pass. */
  batch: 100,
} as const;

/** When to try again after `attempts` sends, or null when that was the last. */
export function autoTicketRetryAt(attempts: number, now: Date): Date | null {
  if (attempts >= AUTO_TICKET.maxAttempts) return null;
  const m = AUTO_TICKET.backoffMinutes[Math.max(0, Math.min(attempts - 1, AUTO_TICKET.backoffMinutes.length - 1))];
  return new Date(now.getTime() + m * 60_000);
}

/** Kinds an automatic ticket may name: a computer's monitors (a site outage has no computer to ticket). */
export const TicketPolicyInput = z.object({
  scope: z.enum(['global', 'business']),
  businessId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/).optional(),
  enabled: z.boolean(),
  minSeverity: z.enum(SEVERITIES).default('CRITICAL'),
  kinds: z.array(z.enum(MONITOR_KINDS)).max(MONITOR_KINDS.length).default([]),
}).strict();

export interface TicketPolicyLike { scopeKey: string; enabled: boolean; minSeverity: Severity; kinds: string[]; enabledAt: Date | null }

/** A business's own row if it has one (switched on or off), else the platform default — as policyFor does for notifications. */
export function ticketPolicyFor<P extends TicketPolicyLike>(policies: P[], customerId: string | null): P | null {
  return (customerId ? policies.find((p) => p.scopeKey === `b:${customerId}`) : undefined) ?? policies.find((p) => p.scopeKey === 'global') ?? null;
}

export interface TicketCandidate extends AlertScope {
  kind: string; severity: Severity; state: string; firstSeenAt: Date; notifyFrom: Date; parentOpen: boolean;
}

/**
 * Whether an alert is to be ticketed now — before the connector, the
 * `notifications` pause and the budget, which are the service's. Only after
 * the notify hold (the offline correlation hold, the end of a maintenance
 * window), never while a maintenance window covers it, never under an open
 * site outage (the outage has no computer, and its offline alerts are not
 * ticketed one by one while it is open), and only for alerts first seen
 * after the rule was switched on.
 */
export function autoTicketDecision(a: TicketCandidate, policy: TicketPolicyLike | null, sups: SuppressionLike[], now: Date): { ok: true } | { ok: false; reason: string } {
  if (!policy) return { ok: false, reason: 'no_rule' };
  if (!policy.enabled || !policy.enabledAt) return { ok: false, reason: 'off' };
  if (a.state === 'RESOLVED') return { ok: false, reason: 'resolved' };
  if (!a.endpointId || a.kind === 'SITE_OUTAGE') return { ok: false, reason: 'no_computer' };
  if (a.firstSeenAt < policy.enabledAt) return { ok: false, reason: 'before_rule' };
  if (SEVERITY_RANK[a.severity] < SEVERITY_RANK[policy.minSeverity]) return { ok: false, reason: 'severity' };
  if (policy.kinds.length && !policy.kinds.includes(a.kind)) return { ok: false, reason: 'kind' };
  if (a.notifyFrom > now) return { ok: false, reason: 'held' };
  if (a.parentOpen) return { ok: false, reason: 'in_outage' };
  if (suppressionFor(a, sups, now)) return { ok: false, reason: 'maintenance' };
  return { ok: true };
}

export const dedupKeyOf = (ruleKey: string, endpointId: string) => `${ruleKey}:${endpointId}`;
export const outageKeyOf = (siteId: string) => `site-outage:${siteId}`;

// ── Site outage correlation ─────────────────────────────────────────────────

export const OUTAGE = {
  /** A site needs this many active computers before its outages are correlated. */
  minComputers: 3,
  /** Raise when at least this many are offline… */
  minOffline: 3,
  /** …and they are at least this share of the site. */
  raiseShare: 0.5,
  /** Resolve when fewer than this share remain offline, or fewer than two. */
  clearShare: 0.25,
  /** Offline alerts wait this long before anyone is told, so a site going dark is one alert, not twenty. */
  holdMs: 3 * 60_000,
} as const;

export function outageDecision(site: { active: number; offline: number; open: boolean }): 'raise' | 'clear' | 'hold' | 'none' {
  if (site.active < OUTAGE.minComputers) return site.open ? 'clear' : 'none';
  const share = site.offline / site.active;
  if (!site.open) return site.offline >= OUTAGE.minOffline && share >= OUTAGE.raiseShare ? 'raise' : 'none';
  return site.offline < 2 || share < OUTAGE.clearShare ? 'clear' : 'hold';
}

// ── Suppression ─────────────────────────────────────────────────────────────

export interface SuppressionLike { id: string; scopeKey: string; ruleKeys: string[]; startsAt: Date; endsAt: Date; revokedAt: Date | null }
export interface AlertScope { customerId: string | null; siteId: string | null; endpointId: string | null; ruleKey: string }

export function suppressionFor<S extends SuppressionLike>(alert: AlertScope, sups: S[], now: Date): S | null {
  const scopes = new Set(['global', ...(alert.customerId ? [`b:${alert.customerId}`] : []), ...(alert.siteId ? [`s:${alert.siteId}`] : []), ...(alert.endpointId ? [`e:${alert.endpointId}`] : [])]);
  for (const s of sups) {
    if (s.revokedAt || s.startsAt > now || s.endsAt <= now) continue;
    if (!scopes.has(s.scopeKey)) continue;
    if (s.ruleKeys.length && !s.ruleKeys.includes(alert.ruleKey)) continue;
    return s;
  }
  return null;
}

// ── Notification and escalation ─────────────────────────────────────────────

/**
 * Where a level sends: a webhook (`url`) or, from 0.34, a confirmed email
 * recipient of the policy's own scope (`recipientId` — checked against
 * EmailRecipient when the policy is saved and again when mail is sent).
 */
export const Destination = z.union([
  z.object({ label: z.string().trim().min(1).max(60), url: z.string().url().max(500) }).strict(),
  z.object({ label: z.string().trim().min(1).max(60), recipientId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/) }).strict(),
]);
export type Destination = z.infer<typeof Destination>;
export const isEmailDestination = (d: Destination): d is { label: string; recipientId: string } => 'recipientId' in d;
export const NotifyLevel = z.object({
  afterMinutes: ints(0, 10080),
  minSeverity: z.enum(SEVERITIES).default('WARNING'),
  destinations: z.array(Destination).min(1).max(5),
}).strict();
export const NotifyPolicyInput = z.object({
  scope: z.enum(['global', 'business']),
  businessId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/).optional(),
  levels: z.array(NotifyLevel).max(4).default([]),
  ticketing: z.object({ enabled: z.boolean().default(false), minSeverity: z.enum(SEVERITIES).default('CRITICAL') }).strict().default({ enabled: false, minSeverity: 'CRITICAL' }),
}).strict().refine((p) => p.levels.every((l, i) => i === 0 || l.afterMinutes > p.levels[i - 1].afterMinutes), { message: 'levels must be in increasing afterMinutes order' });
export type NotifyLevel = z.infer<typeof NotifyLevel>;

/**
 * Which escalation levels are due now. `done` is how many levels have fired.
 * Levels fire in order; one whose severity floor the alert does not meet is
 * passed over (counted as done) so a later level is not blocked behind it.
 */
export function dueLevels(levels: NotifyLevel[], alert: { severity: Severity; notifyFrom: Date; escalationLevel: number }, now: Date): { index: number; level: NotifyLevel; skip: boolean }[] {
  const out: { index: number; level: NotifyLevel; skip: boolean }[] = [];
  const age = (now.getTime() - alert.notifyFrom.getTime()) / 60_000;
  for (let i = alert.escalationLevel; i < levels.length; i++) {
    const l = levels[i];
    if (age < l.afterMinutes) break;
    out.push({ index: i, level: l, skip: SEVERITY_RANK[alert.severity] < SEVERITY_RANK[l.minSeverity] });
  }
  return out;
}

// ── Inventory change history ────────────────────────────────────────────────

/**
 * 0.284 (§291, dm.change-history-complete): `identity` (hostname, the
 * console name), `warranty` (the end date) and `agent` (re-enrolment,
 * replacement) join. The categories map one to one onto P32's
 * `computer-changes` categories, but for disk and printer, which it reads as
 * hardware. `reenrolled` is the change R2's lineage writes for a re-enrolment
 * (category agent), so the two record the same fact the same way.
 */
export interface Change { category: 'hardware' | 'os' | 'disk' | 'network' | 'software' | 'printer' | 'identity' | 'warranty' | 'agent'; change: 'added' | 'removed' | 'changed' | 'reenrolled' | 'replaced'; subject: string; before: string | null; after: string | null }

const HW_FIELDS: [keyof InvSnapshot, Change['category'], string][] = [
  ['manufacturer', 'hardware', 'Manufacturer'], ['model', 'hardware', 'Model'], ['serialNumber', 'hardware', 'Serial number'],
  ['biosVersion', 'hardware', 'BIOS version'], ['cpuModel', 'hardware', 'Processor'], ['cpuCores', 'hardware', 'Processor cores'],
  ['memoryTotalGb', 'hardware', 'Installed memory (GB)'],
  ['osCaption', 'os', 'Operating system'], ['osBuild', 'os', 'OS build'], ['domain', 'os', 'Domain'],
  // 0.284 (§291): the name the computer reports for itself.
  ['hostname', 'identity', 'Hostname'],
];

export interface InvSnapshot {
  manufacturer?: string | null; model?: string | null; serialNumber?: string | null; biosVersion?: string | null;
  cpuModel?: string | null; cpuCores?: number | null; memoryTotalGb?: number | null;
  osCaption?: string | null; osBuild?: string | null; domain?: string | null;
  disks?: { drive: string; totalBytes: number | null }[] | null;
  /** 0.284 (§291): ipv4, gateway and dhcp compared per adapter, only when both passes carried the field. */
  networks?: { name: string; mac: string | null; ipv4?: string | null; gateway?: string | null; dhcp?: boolean | null }[] | null;
  /** 0.284 (§291): the device-reported hostname (Endpoint.hostname). */
  hostname?: string | null;
  /**
   * 0.284 (§291): the warranty end date (YYYY-MM-DD). Unlike the device's own
   * facts, a warranty is cleared on purpose (a person clears it), so an
   * explicit null `after` is a removal; an absent key is not compared.
   */
  warrantyEndsAt?: string | null;
  software?: { name: string; version: string | null; publisher: string | null }[] | null;
  /** 0.240 (dm.printer-inventory): compared only when both passes carried a list. */
  printers?: { name: string; driver: string | null; port: string | null }[] | null;
}

const s = (v: unknown) => (v === null || v === undefined || v === '' ? null : String(v));
const gb = (b: number | null | undefined) => (typeof b === 'number' ? `${Math.round(b / 1e9)} GB` : null);

/**
 * What changed between two inventory passes. Fields the new pass did not
 * report are not "removed" — an agent that failed one query must not write a
 * history full of disappearances — so a list is compared only when the new
 * pass carried it.
 */
export function diffInventory(before: InvSnapshot | null, after: InvSnapshot): Change[] {
  if (!before) return [];
  const out: Change[] = [];
  for (const [f, cat, label] of HW_FIELDS) {
    const a = s(after[f]), b = s(before[f]);
    if (a === null) continue;
    if (a !== b) out.push({ category: cat, change: b === null ? 'added' : 'changed', subject: label, before: b, after: a });
  }
  if (after.disks && before.disks) {
    const B = new Map(before.disks.map((d) => [d.drive, d])), A = new Map(after.disks.map((d) => [d.drive, d]));
    for (const [k, d] of A) {
      const o = B.get(k);
      if (!o) out.push({ category: 'disk', change: 'added', subject: `Disk ${k}`, before: null, after: gb(d.totalBytes) });
      // Capacity, not free space: free space moves all day and is a monitor, not history.
      else if (gb(o.totalBytes) !== gb(d.totalBytes)) out.push({ category: 'disk', change: 'changed', subject: `Disk ${k} capacity`, before: gb(o.totalBytes), after: gb(d.totalBytes) });
    }
    for (const [k, d] of B) if (!A.has(k)) out.push({ category: 'disk', change: 'removed', subject: `Disk ${k}`, before: gb(d.totalBytes), after: null });
  }
  if (after.networks && before.networks) {
    const id = (n: { name: string; mac: string | null }) => (n.mac || n.name).toLowerCase();
    const B = new Map(before.networks.map((n) => [id(n), n])), A = new Map(after.networks.map((n) => [id(n), n]));
    for (const [k, n] of A) if (!B.has(k)) out.push({ category: 'network', change: 'added', subject: n.name, before: null, after: n.mac });
    for (const [k, n] of B) if (!A.has(k)) out.push({ category: 'network', change: 'removed', subject: n.name, before: n.mac, after: null });
    // 0.284 (§291): an adapter on both passes whose address, gateway or DHCP
    // setting moved. A field either pass did not carry (an older agent's
    // stored list, an adapter with no address yet) is not compared, so a
    // missing reading never reads as a change.
    const dhcp = (v: boolean | null | undefined) => (v === true ? 'DHCP' : v === false ? 'static' : null);
    for (const [k, n] of A) {
      const o = B.get(k);
      if (!o) continue;
      for (const [label, a, b] of [['IPv4 address', s(n.ipv4), s(o.ipv4)], ['gateway', s(n.gateway), s(o.gateway)], ['addressing', dhcp(n.dhcp), dhcp(o.dhcp)]] as const) {
        if (a !== null && b !== null && a !== b) out.push({ category: 'network', change: 'changed', subject: `${n.name} ${label}`, before: b, after: a });
      }
    }
  }
  // 0.284 (§291): the warranty end date, entered by hand or read from the vendor.
  if ('warrantyEndsAt' in after) {
    const a = s(after.warrantyEndsAt), b = s(before.warrantyEndsAt);
    if (a !== b) out.push({ category: 'warranty', change: b === null ? 'added' : a === null ? 'removed' : 'changed', subject: 'Warranty end date', before: b, after: a });
  }
  if (after.software && before.software) {
    const id = (x: { name: string; publisher: string | null }) => `${x.name}\u0000${x.publisher ?? ''}`.toLowerCase();
    const B = new Map(before.software.map((x) => [id(x), x])), A = new Map(after.software.map((x) => [id(x), x]));
    for (const [k, x] of A) {
      const o = B.get(k);
      if (!o) out.push({ category: 'software', change: 'added', subject: x.name, before: null, after: x.version });
      else if ((o.version ?? '') !== (x.version ?? '')) out.push({ category: 'software', change: 'changed', subject: x.name, before: o.version, after: x.version });
    }
    for (const [k, x] of B) if (!A.has(k)) out.push({ category: 'software', change: 'removed', subject: x.name, before: x.version, after: null });
  }
  // 0.240 (dm.printer-inventory): a queue added or removed, or its driver or
  // port changed. Status and the default printer move all day and are not
  // history. A list the older pass did not have (an agent before 0.240, or a
  // Print Spooler that was stopped) is a baseline, not a run of additions.
  if (after.printers && before.printers) {
    const B = new Map(before.printers.map((x) => [x.name.toLowerCase(), x])), A = new Map(after.printers.map((x) => [x.name.toLowerCase(), x]));
    const how = (x: { driver: string | null; port: string | null }) => [x.driver, x.port].filter(Boolean).join(' on ') || null;
    for (const [k, x] of A) {
      const o = B.get(k);
      if (!o) out.push({ category: 'printer', change: 'added', subject: x.name, before: null, after: how(x) });
      else if ((o.driver ?? '') !== (x.driver ?? '') || (o.port ?? '') !== (x.port ?? '')) out.push({ category: 'printer', change: 'changed', subject: x.name, before: how(o), after: how(x) });
    }
    for (const [k, x] of B) if (!A.has(k)) out.push({ category: 'printer', change: 'removed', subject: x.name, before: how(x), after: null });
  }
  return out.slice(0, LIMITS.changesPerPass);
}

/**
 * One print queue from the inventory pass (0.240, dm.printer-inventory).
 * Configuration only: no document, job name, owner or job count is
 * collected or kept, because a job name is whatever the person printed.
 */
export interface InventoryPrinter {
  name: string; driver: string | null; port: string | null;
  shared: boolean | null; isDefault: boolean | null; network: boolean | null;
  status: (typeof PRINTER_STATUS)[number];
}
/** The words a printer's status is kept as. Anything else is `unknown`. */
export const PRINTER_STATUS = ['idle', 'printing', 'warming_up', 'stopped', 'offline', 'disabled', 'other', 'unknown'] as const;
/** Win32_Printer.PrinterStatus, by its documented numbers. */
const WIN32_PRINTER_STATUS: Record<number, (typeof PRINTER_STATUS)[number]> = { 1: 'other', 2: 'unknown', 3: 'idle', 4: 'printing', 5: 'warming_up', 6: 'stopped', 7: 'offline' };
/** At most this many queues are kept from one pass. */
export const PRINTERS_MAX = 64;
const boolOrNull = (v: unknown): boolean | null => (typeof v === 'boolean' ? v : null);

/**
 * The printer list from the inventory pass, clamped. Undefined (not an empty
 * list) when the agent sent none: an agent before 0.240, or a Print Spooler
 * that did not answer, is "not known", never "no printers". Windows sends the
 * Win32_Printer status number and its offline flag; the Linux and macOS
 * agents send a word from PRINTER_STATUS. Duplicate names keep the first.
 */
export function sanitizePrinters(v: unknown): InventoryPrinter[] | undefined {
  if (!Array.isArray(v)) return undefined;
  const out: InventoryPrinter[] = [];
  const seen = new Set<string>();
  for (const x of v.slice(0, PRINTERS_MAX * 2)) {
    const o = (x ?? {}) as Record<string, unknown>;
    const name = cleanStr(o.name, 128);
    if (!name || seen.has(name.toLowerCase())) continue;
    seen.add(name.toLowerCase());
    let status: InventoryPrinter['status'] = 'unknown';
    if (typeof o.status === 'number' && Number.isInteger(o.status)) status = WIN32_PRINTER_STATUS[o.status] ?? 'unknown';
    else if (typeof o.status === 'string' && (PRINTER_STATUS as readonly string[]).includes(o.status)) status = o.status as InventoryPrinter['status'];
    if (o.offline === true) status = 'offline';
    out.push({
      name, driver: cleanStr(o.driver, 128), port: cleanStr(o.port, 128),
      shared: boolOrNull(o.shared), isDefault: boolOrNull(o.isDefault), network: boolOrNull(o.network), status,
    });
    if (out.length >= PRINTERS_MAX) break;
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * One installed program. 0.41 adds, from agents that send them, its uninstall
 * key's name and registry view (kept only in the charset windows.software.remove
 * accepts) and two hints for the console: whether it registers a silent
 * uninstall, and whether it is a Windows Installer product. The computer
 * reads the key again before removing anything; these only decide what the
 * console offers.
 */
export interface InventorySoftware {
  name: string; version: string | null; publisher: string | null; installedOn: string | null;
  key?: string; view?: '64' | '32'; quiet?: boolean; msi?: boolean;
  /** 0.42: the removal kind the collector recognised (REMOVAL_KINDS). */
  kind?: (typeof REMOVAL_KINDS)[number];
}

/** The software list from the inventory pass, clamped. Duplicates (same name and publisher) keep the first. */
export function sanitizeSoftware(v: unknown): InventorySoftware[] | undefined {
  if (!Array.isArray(v)) return undefined;
  const out: InventorySoftware[] = [];
  const seen = new Set<string>();
  for (const x of v.slice(0, LIMITS.software * 2)) {
    const o = (x ?? {}) as Record<string, unknown>;
    const name = cleanStr(o.name, 200);
    if (!name) continue;
    const publisher = cleanStr(o.publisher, 128);
    const k = `${name}\u0000${publisher ?? ''}`.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    // Windows stores InstallDate as yyyyMMdd; keep it only in that shape.
    const inst = typeof o.installedOn === 'string' && /^\d{8}$/.test(o.installedOn) ? `${o.installedOn.slice(0, 4)}-${o.installedOn.slice(4, 6)}-${o.installedOn.slice(6, 8)}` : null;
    const item: InventorySoftware = { name, version: cleanStr(o.version, 64), publisher, installedOn: inst };
    if (typeof o.key === 'string' && PROGRAM_KEY_RE.test(o.key) && (o.view === '64' || o.view === '32')) {
      item.key = o.key; item.view = o.view;
      if (typeof o.quiet === 'boolean') item.quiet = o.quiet;
      if (typeof o.msi === 'boolean') item.msi = o.msi;
      if (typeof o.kind === 'string' && (REMOVAL_KINDS as readonly string[]).includes(o.kind)) item.kind = o.kind as InventorySoftware['kind'];
    }
    out.push(item);
    if (out.length >= LIMITS.software) break;
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}
