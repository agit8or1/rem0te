/**
 * Patch-compliance and availability history, one row per computer per UTC
 * day (0.284, §291; rep.patch-compliance-history, rep.availability-history).
 * Pure: no Nest, no Prisma beyond types. unit-period-summary.mjs tests it.
 *
 * Patch compliance. One word a day, from the stored evidence the Patches tab
 * and the Linux page already read (patching/compliance.ts for Windows Update
 * scans, linux-updates.ts linuxCompliance for Linux):
 *
 *   compliant      a fresh scan, nothing pending that is a security update,
 *                  and it is known which pending updates are security ones
 *   not_compliant  a fresh scan with security updates pending (Windows: any
 *                  update pending, the dashboard's definition)
 *   unknown        no scan, a stale scan, a failed scan, or a platform with
 *                  no patch evidence at all (macOS). Never compliant.
 *
 * Availability. The staleness sweep (EnrollmentService, every minute)
 * observes each assigned computer's connectivity (common/connectivity.ts) and
 * credits one minute to that state in the computer's row for the UTC day.
 * `coverage` is the minutes observed: a day the sweep never ran has no row,
 * and a part-day is that part. An unobserved minute is unknown, never online.
 */
import { buildPatchSummary } from '../patching/summary';
import { Posture } from '../patching/posture';
import type { PatchInventory } from '../patching/compliance';
import { linuxCompliance, type InventoryFacts } from '../linux-updates/linux-updates';

export const PATCH_DAY_STATES = ['compliant', 'not_compliant', 'unknown'] as const;
export type PatchDayState = (typeof PATCH_DAY_STATES)[number];

export interface PatchDay {
  state: PatchDayState;
  /** Why: up_to_date | needs_updates | stale_scan | no_scan (Windows), compliant | security_pending | <first reason> (Linux), unsupported. */
  detail: string;
  source: 'signed_agent_scan' | 'standard_agent_scan' | 'linux_scan' | 'none';
  pendingCount: number | null;
  /** Null when which pending updates are security updates is not known. */
  pendingSecurity: number | null;
  scanAt: Date | null;
  scanAgeHours: number | null;
}

/** A Windows Update title or severity that names a security update (summary.ts KB_RANK's first two ranks). */
const SECURITY_SEVERITY = /critical|important|security/i;

export interface PatchDayInput {
  platform: string | null;
  isOnline: boolean;
  lastSeenAt: Date | null;
  /** The Windows Update evidence (EndpointInventory). */
  windows: PatchInventory | null;
  /** The Linux update inventory, its facts read by linux-updates.service factsOf, and its pending counts. */
  linux: { facts: InventoryFacts | null; total: number; security: number; unknownSecurity: number } | null;
}

const ageHours = (now: Date, at: Date | null) => (at ? Math.max(0, Math.round((now.getTime() - at.getTime()) / 360_000) / 10) : null);

/** One computer's patch-compliance word for today. Unknown is never compliant. */
export function patchDayOf(i: PatchDayInput, now: Date): PatchDay {
  const p = (i.platform ?? '').toLowerCase();
  if (p.startsWith('linux')) {
    const l = i.linux;
    const c = linuxCompliance(l?.facts ?? null, [
      ...(l?.security ? [{ security: true as const }] : []),
      ...(l?.unknownSecurity ? [{ security: null }] : []),
    ], now);
    const scanAt = l?.facts?.scannedAt ?? null;
    return {
      state: c.state,
      detail: c.state === 'compliant' ? 'compliant' : c.reasons.some((r) => r.code === 'security_pending') && c.state === 'not_compliant' ? 'security_pending' : c.reasons[0]?.code ?? 'no_scan',
      source: l?.facts ? 'linux_scan' : 'none',
      pendingCount: l?.facts ? l.total : null,
      pendingSecurity: l?.facts && !l.unknownSecurity ? l.security : null,
      scanAt, scanAgeHours: ageHours(now, scanAt),
    };
  }
  if (!p.includes('windows')) {
    // macOS and anything else: no patch evidence is collected, so nothing is known.
    return { state: 'unknown', detail: 'unsupported', source: 'none', pendingCount: null, pendingSecurity: null, scanAt: null, scanAgeHours: null };
  }
  const inv = i.windows;
  const parsed = Posture.safeParse(inv?.patchPosture);
  const posture = parsed.success ? parsed.data : null;
  const basicUpdates = inv && Array.isArray(inv.pendingUpdates) ? (inv.pendingUpdates as { title: string; kb: string | null; severity: string | null }[]) : [];
  const s = buildPatchSummary({
    now, posture, postureScannedAt: inv?.patchScannedAt ?? null,
    basic: inv ? { checkedAt: inv.updatesCheckedAt, rebootRequired: inv.rebootRequired, updates: basicUpdates } : null,
    lastBootAt: inv?.lastBootAt ?? null, isOnline: i.isOnline, lastSeenAt: i.lastSeenAt, signedCapable: false, outcomes: [],
  });
  const f = s.evidence.freshness;
  const scanAt = s.evidence.at;
  if (f !== 'fresh') {
    return { state: 'unknown', detail: f === 'none' ? 'no_scan' : 'stale_scan', source: s.evidence.source, pendingCount: f === 'none' ? null : s.pendingCount, pendingSecurity: null, scanAt, scanAgeHours: ageHours(now, scanAt) };
  }
  const pending = posture ? posture.updates.map((u) => ({ title: u.title, severity: u.severity ?? null })) : basicUpdates.map((u) => ({ title: u.title, severity: u.severity }));
  // A pending update whose severity was not reported may or may not be a security update: the count is unknown.
  const severityKnown = pending.every((u) => typeof u.severity === 'string' && u.severity.length > 0);
  const security = pending.filter((u) => SECURITY_SEVERITY.test(u.severity ?? '')).length;
  // The dashboard's definition: a fresh scan listing nothing pending is up to date; anything pending is not.
  return {
    state: s.pendingCount === 0 ? 'compliant' : 'not_compliant',
    detail: s.pendingCount === 0 ? 'up_to_date' : 'needs_updates',
    source: s.evidence.source,
    pendingCount: s.pendingCount,
    pendingSecurity: s.pendingCount === 0 ? 0 : severityKnown ? security : null,
    scanAt, scanAgeHours: ageHours(now, scanAt),
  };
}

// ── Availability ────────────────────────────────────────────────────────────

/** Minutes in a UTC day: the most a row can cover. */
export const DAY_MINUTES = 1440;
/**
 * An observation within this many ms of the row's last one is the same minute
 * (a second API process, or a tick that ran late and then on time): it is not
 * credited again. The sweep ticks every 60 s.
 */
export const AVAILABILITY_MIN_GAP_MS = 45_000;

export interface AvailabilityDay {
  onlineMinutes: number; agentSilentMinutes: number; offlineMinutes: number; coverageMinutes: number;
}

/**
 * A period's availability over the days it spans, from the stored rows.
 * `expectedMinutes` is what full observation of every computer on every day
 * would be (computers × days × 1,440, the caller's denominator); unobserved is
 * the rest. The percentage is of observed minutes only, and null when nothing
 * was observed: an unobserved day is unknown, never 100%.
 */
export function availabilityOf(rows: readonly AvailabilityDay[], expectedMinutes: number) {
  const t = { online: 0, agentSilent: 0, offline: 0, observed: 0 };
  for (const r of rows) { t.online += r.onlineMinutes; t.agentSilent += r.agentSilentMinutes; t.offline += r.offlineMinutes; t.observed += r.coverageMinutes; }
  const expected = Math.max(expectedMinutes, t.observed);
  return {
    ...t,
    unobserved: expected - t.observed,
    expected,
    /** Online share of the minutes observed; null with none observed. */
    onlinePercentOfObserved: t.observed ? Math.round((t.online / t.observed) * 1000) / 10 : null,
    completenessPercent: expected ? Math.floor((t.observed / expected) * 100) : 0,
  };
}

/**
 * The patch-compliance tally over a period: each (computer, day) pair counts
 * once (`n` rows of one state when grouped), as its stored state, or as unknown when no row was stored for it.
 * Compliance is a share of the days whose state is known; unknown days are
 * counted apart and never as compliant.
 */
export function patchComplianceOf(rows: readonly { state: string; n?: number }[], expectedDays: number) {
  const t = { compliant: 0, notCompliant: 0, unknown: 0, missing: 0 };
  let stored = 0;
  for (const r of rows) {
    const n = r.n ?? 1;
    stored += n;
    if (r.state === 'compliant') t.compliant += n;
    else if (r.state === 'not_compliant') t.notCompliant += n;
    else t.unknown += n;
  }
  t.missing = Math.max(0, expectedDays - stored);
  const known = t.compliant + t.notCompliant;
  const all = known + t.unknown + t.missing;
  return {
    ...t,
    deviceDays: all,
    compliancePercentOfKnown: known ? Math.round((t.compliant / known) * 1000) / 10 : null,
    completenessPercent: all ? Math.floor((known / all) * 100) : 0,
  };
}
