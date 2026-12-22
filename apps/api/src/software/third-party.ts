import { z } from 'zod';
import { SOFTWARE_VERSION_RE } from '../actions/catalog';
import { PolicyWindow, occurrenceAt } from '../actions/patch-policy';
import type { CuratedEntry } from './curated';
import { EVIDENCE_STALE_DAYS, compareVersions, installedOf, type InstalledProgram } from './definition';

/**
 * Third-party application patching (0.264, §267, pm.third-party-patching):
 * the pure rules, with no Nest, Prisma, clock or network. The service, the
 * console's words and unit-third-party-patching.mjs all read these.
 *
 * What it is. For each application of the curated catalog (curated.ts,
 * curated-apps.json), a Windows device's inventoried version is compared
 * with the version the server's copy of the winget index names as the
 * package's newest. Updating installs exactly that version through the
 * existing curated install path (resolveWinget pins the installer's
 * SHA-256 from the winget-pkgs manifest; windows.software.install@1; the
 * agent checks the hash and the Authenticode signer). Nothing here installs,
 * approves or signs anything.
 *
 * Unknown is never current. A device is "current" only from a fresh
 * inventory, a fresh index and two versions the rules can compare; anything
 * else is "unknown" with its reason, and never counted with the current.
 *
 * Success is never an exit code. An update counts as done ("verified") only
 * when an inventory collected after the agent's result shows the new
 * version; the agent's own success alone is "awaiting a fresh inventory".
 */

export const CURATED_ID_RE = /^[a-z0-9][a-z0-9-]{1,47}$/;
export const TP_MODES = ['manual', 'auto', 'excluded'] as const;
export type TpMode = (typeof TP_MODES)[number];
export const TP_DEFAULT_MODES = ['manual', 'excluded'] as const;
/** The longest an automatic request waits after a version is first seen, and the extra per ring. */
export const MAX_AFTER_DAYS = 60;
export const MAX_RING_DAYS = 14;
/** The longest a deferral holds an application's updates. */
export const MAX_DEFER_DAYS = 90;
/** A winget index not read for this long names no latest version anyone should trust. */
export const INDEX_STALE_DAYS = 7;
/** An automatic request needs at least this much of the window left (the plan's signed window is whole hours inside it). */
export const MIN_WINDOW_LEFT_MS = 60 * 60_000;
/** At most this many automatic attempts per device, application and version; none once a plan exists. */
export const MAX_AUTO_ATTEMPTS = 3;
/** After a refused automatic attempt, the sweep waits this long before asking again. */
export const AUTO_RETRY_MS = 60 * 60_000;
/** At most this many automatic plans per sweep pass, across every customer. */
export const MAX_AUTO_PER_PASS = 20;
/** A customer-wide update names at most this many devices (one plan each). */
export const MAX_BULK_DEVICES = 25;

export const AppRule = z.discriminatedUnion('mode', [
  z.object({ mode: z.literal('manual') }).strict(),
  z.object({ mode: z.literal('excluded') }).strict(),
  z.object({ mode: z.literal('auto'), afterDays: z.number().int().min(0).max(MAX_AFTER_DAYS) }).strict(),
]);
export type AppRule = z.infer<typeof AppRule>;

/** The stored setting, as it is validated on every read. */
export const ThirdPartySettings = z.object({
  enabled: z.boolean(),
  defaultMode: z.enum(TP_DEFAULT_MODES),
  apps: z.record(z.string().regex(CURATED_ID_RE), AppRule).refine((a) => Object.keys(a).length <= 100, 'at most 100 applications'),
  ringDays: z.number().int().min(0).max(MAX_RING_DAYS),
  window: PolicyWindow.nullable(),
}).strict().superRefine((s, ctx) => {
  if (!s.window && Object.values(s.apps).some((a) => a.mode === 'auto')) {
    ctx.addIssue({ code: 'custom', path: ['window'], message: 'automatic requests need a maintenance window' });
  }
});
export type ThirdPartySettings = z.infer<typeof ThirdPartySettings>;

/** A change: the whole setting, the revision it replaces (0 when there is none) and why. */
export const SaveSettingsDto = z.object({
  businessId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/),
  settings: z.unknown(),
  revision: z.number().int().min(0),
  reason: z.string().trim().min(3).max(300),
}).strict();

export const UpdateRequestDto = z.object({
  /** The version the person saw as the newest; refused if the index has moved since (LATEST_CHANGED). */
  version: z.string().regex(SOFTWARE_VERSION_RE),
  reason: z.string().trim().min(3).max(400).optional(),
  windowHours: z.number().int().min(1).max(24).default(8),
  /** 'now', or the opening of the customer's next maintenance window (at most 14 days ahead). */
  when: z.enum(['now', 'next_window']).default('now'),
}).strict();

export const BulkUpdateDto = z.object({
  businessId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/),
  endpointIds: z.array(z.string().regex(/^[A-Za-z0-9_-]{8,64}$/)).min(1).max(MAX_BULK_DEVICES),
  version: z.string().regex(SOFTWARE_VERSION_RE),
  reason: z.string().trim().min(3).max(400).optional(),
  windowHours: z.number().int().min(1).max(24).default(8),
  when: z.enum(['now', 'next_window']).default('now'),
}).strict();

export const DeferDto = z.object({
  businessId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/),
  curatedId: z.string().regex(CURATED_ID_RE),
  /** One device, or none for the whole customer. */
  endpointId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/).optional(),
  days: z.number().int().min(1).max(MAX_DEFER_DAYS),
  reason: z.string().trim().min(3).max(300),
}).strict();

/** The stored setting, or null (off) when there is none or it does not validate: never a guess. */
export function readSettings(row: { enabled: boolean; defaultMode: string; apps: unknown; ringDays: number; window: unknown } | null): ThirdPartySettings | null {
  if (!row) return null;
  const r = ThirdPartySettings.safeParse({ enabled: row.enabled, defaultMode: row.defaultMode, apps: row.apps, ringDays: row.ringDays, window: row.window ?? null });
  return r.success ? r.data : null;
}

/** How one application is patched for a customer: 'off' when patching is off for it, else its rule. */
export function ruleOf(s: ThirdPartySettings | null, curatedId: string): { mode: 'off' } | AppRule {
  if (!s || !s.enabled) return { mode: 'off' };
  return s.apps[curatedId] ?? { mode: s.defaultMode };
}

export const RULE_WORDS: Record<'off' | TpMode, string> = {
  off: 'Third-party patching is off for this customer',
  manual: 'A person requests each update',
  auto: 'Requested automatically inside the maintenance window; approved on the approval signer',
  excluded: 'Excluded: never updated by third-party patching',
};

// ── Detection ───────────────────────────────────────────────────────────────

export type TpState = 'update_available' | 'current' | 'unknown' | 'not_installed';
export type TpUnknown = 'no_inventory' | 'stale_inventory' | 'inventory_without_keys' | 'version_unreadable' | 'latest_unknown' | 'index_stale' | 'latest_not_installable' | 'compare_not_supported';

export const UNKNOWN_WORDS: Record<TpUnknown, string> = {
  no_inventory: 'This device has not reported a software inventory.',
  stale_inventory: `This device's software inventory is more than ${EVIDENCE_STALE_DAYS} days old.`,
  inventory_without_keys: 'This device\'s inventory comes from an agent that does not report uninstall keys, which this application\'s rule reads.',
  version_unreadable: 'The inventory lists the application without a version that can be compared.',
  latest_unknown: 'The winget index this server holds does not name a newest version of this package (not read yet, or the package is missing from it).',
  index_stale: `The winget index this server holds was last read more than ${INDEX_STALE_DAYS} days ago.`,
  latest_not_installable: 'The newest version the index names has characters the agent refuses, so it cannot be installed.',
  compare_not_supported: 'This application\'s rule compares the version the installer registers, which the index does not carry.',
};

export const STATE_WORDS: Record<TpState, string> = {
  update_available: 'Update available',
  current: 'Current',
  unknown: 'Unknown',
  not_installed: 'Not installed',
};

/** The inventory's programs this curated application's rule names (the agent's own matching, as detectFromInventory). */
export function hitsFor(cur: Pick<CuratedEntry, 'detection'>, programs: InstalledProgram[]): InstalledProgram[] {
  const d = cur.detection;
  if (d.kind === 'uninstall_key') return programs.filter((p) => p.key !== null && p.key.toLowerCase() === d.key.toLowerCase());
  const want = d.name.toLowerCase();
  return programs.filter((p) => (d.match === 'exact' ? p.name.toLowerCase() === want : p.name.toLowerCase().startsWith(want)));
}

/** The highest version among the hits, as the agent's detection takes it; null when one has none. */
function bestVersion(hits: InstalledProgram[]): string | null {
  const vs = hits.map((h) => h.version ?? '').sort((a, b) => compareVersions(b, a));
  return vs[0] || null;
}

export interface Assessment {
  state: TpState;
  unknown: TpUnknown | null;
  installed: string | null;
  latest: string | null;
}

export interface Latest { version: string | null; indexAt: Date | null }

/**
 * One device and one curated application. `inv` is the stored inventory
 * (EndpointInventory.software and collectedAt), `latest` the index's newest
 * version and when the index was read.
 */
export function assessApp(cur: Pick<CuratedEntry, 'detection'>, inv: { software: unknown; collectedAt: Date | null } | null, latest: Latest, now: Date): Assessment {
  const out = (state: TpState, unknown: TpUnknown | null, installed: string | null = null): Assessment => ({ state, unknown, installed, latest: latest.version });
  if (!inv || !inv.collectedAt || !Array.isArray(inv.software)) return out('unknown', 'no_inventory');
  const programs = installedOf(inv.software);
  if (cur.detection.kind === 'uninstall_key' && programs.length > 0 && programs.every((p) => p.key === null)) return out('unknown', 'inventory_without_keys');
  const hits = hitsFor(cur, programs);
  if (!hits.length) return out('not_installed', null);
  const installed = bestVersion(hits);
  if (now.getTime() - inv.collectedAt.getTime() > EVIDENCE_STALE_DAYS * 86_400_000) return out('unknown', 'stale_inventory', installed);
  if (!installed || !SOFTWARE_VERSION_RE.test(installed)) return out('unknown', 'version_unreadable', installed);
  if (!latest.version || !latest.indexAt) return out('unknown', 'latest_unknown', installed);
  if (now.getTime() - latest.indexAt.getTime() > INDEX_STALE_DAYS * 86_400_000) return out('unknown', 'index_stale', installed);
  if (!SOFTWARE_VERSION_RE.test(latest.version)) return out('unknown', 'latest_not_installable', installed);
  if (cur.detection.version !== 'package') return out('unknown', 'compare_not_supported', installed);
  return out(compareVersions(installed, latest.version) >= 0 ? 'current' : 'update_available', null, installed);
}

/** Counts by state. Unknown is its own count: never added to current. */
export function tally(states: TpState[]) {
  const t = { update_available: 0, current: 0, unknown: 0 };
  for (const s of states) if (s !== 'not_installed') t[s]++;
  return t;
}

// ── Automatic requests ──────────────────────────────────────────────────────

/** When an automatic request for a version becomes due on a device in this ring. */
export function autoDueAt(firstSeenAt: Date, afterDays: number, ring: number, ringDays: number): Date {
  return new Date(firstSeenAt.getTime() + (afterDays + Math.max(0, ring) * ringDays) * 86_400_000);
}

/**
 * The window an automatic plan may be signed for, now: the open occurrence
 * of the maintenance window, in whole hours that end inside it (at most 8),
 * or why not.
 */
export function autoWindow(window: ThirdPartySettings['window'], now: Date): { ok: true; hours: number; end: Date } | { ok: false; code: 'NO_WINDOW' | 'OUTSIDE_WINDOW' | 'WINDOW_ENDING' } {
  if (!window) return { ok: false, code: 'NO_WINDOW' };
  const o = occurrenceAt(now, window);
  if (!o) return { ok: false, code: 'OUTSIDE_WINDOW' };
  const left = o.end.getTime() - now.getTime();
  if (left < MIN_WINDOW_LEFT_MS) return { ok: false, code: 'WINDOW_ENDING' };
  return { ok: true, hours: Math.min(8, Math.floor(left / 3_600_000)), end: o.end };
}

/** Whether a deferral holds this application on this device now. */
export function deferralHolds(d: { endpointId: string | null; until: Date; endedAt: Date | null }, endpointId: string, now: Date): boolean {
  return !d.endedAt && d.until > now && (d.endpointId === null || d.endpointId === endpointId);
}

// ── Verification ────────────────────────────────────────────────────────────

export type Verification = 'awaiting_approval' | 'in_progress' | 'verified' | 'awaiting_inventory' | 'not_verified' | 'failed' | 'not_run' | 'unknown';
export const VERIFICATION_WORDS: Record<Verification, string> = {
  awaiting_approval: 'Awaiting approval on the approval signer',
  in_progress: 'Approved; waiting for the device',
  verified: 'Verified: an inventory collected after the update shows the new version',
  awaiting_inventory: 'The agent reported success; waiting for a fresh inventory to verify it',
  not_verified: 'Not verified: an inventory collected after the update does not show the new version',
  failed: 'Failed or refused on the device',
  not_run: 'Not run (rejected, canceled or expired)',
  unknown: 'Unknown: the device has not said what happened',
};

/**
 * What became of one update on one device. Success is the inventory's word,
 * not the agent's: SUCCEEDED with no later inventory is awaiting_inventory,
 * and a later inventory without the new version is not_verified.
 */
export function verifyUpdate(
  t: { status: string; resultAt: Date | null; jobStatus: string },
  cur: Pick<CuratedEntry, 'detection'>, version: string,
  inv: { software: unknown; collectedAt: Date | null } | null,
): Verification {
  switch (t.status) {
    case 'PENDING': return t.jobStatus === 'AWAITING_APPROVAL' ? 'awaiting_approval' : ['REJECTED', 'CANCELED', 'EXPIRED'].includes(t.jobStatus) ? 'not_run' : 'in_progress';
    case 'DISPATCHED': return 'in_progress';
    case 'UNKNOWN': return 'unknown';
    case 'CANCELED': return 'not_run';
    case 'SUCCEEDED': break;
    default: return 'failed';
  }
  if (!t.resultAt || !inv?.collectedAt || inv.collectedAt <= t.resultAt) return 'awaiting_inventory';
  const best = bestVersion(hitsFor(cur, installedOf(inv.software)));
  return best && SOFTWARE_VERSION_RE.test(best) && compareVersions(best, version) >= 0 ? 'verified' : 'not_verified';
}

// ── Possible CVEs ───────────────────────────────────────────────────────────

/**
 * Whether a third-party possible match (security-center vuln-apps: the
 * program names it was guessed from) is this application: a program name the
 * application's display-name rule names. An uninstall-key rule names no
 * display name, so its matches are tied by the catalog's own name, prefix.
 */
export function cveTies(cur: Pick<CuratedEntry, 'detection' | 'name'>, names: readonly string[]): boolean {
  const d = cur.detection;
  const want = (d.kind === 'display_name' ? d.name : cur.name).toLowerCase();
  const exact = d.kind === 'display_name' && d.match === 'exact';
  return names.some((n) => typeof n === 'string' && (exact ? n.toLowerCase() === want : n.toLowerCase().startsWith(want)));
}
