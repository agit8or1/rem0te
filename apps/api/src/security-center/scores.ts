/**
 * The Security Posture Score and the Endpoint Health Score (0.122,
 * sec.scores; design: docs/security-center-design.md §3.4; the rules in
 * words: docs/security-scores.md).
 *
 * Pure: it imports only types from controls.ts, reads no clock (`now` is
 * passed in, every time is epoch milliseconds) and touches no database. The
 * unit test (scripts/unit-security-scores.mjs) runs exactly what the API
 * runs, and §115 checks the imports.
 *
 * Two scores, never combined:
 *
 *   Security Posture  how the computer's security controls judge, by
 *                     category, weighted by severity.
 *   Endpoint Health   whether it is reporting, has disk, is not overloaded,
 *                     runs a current agent, has its watched services running,
 *                     needs no restart and has not been crashing.
 *
 * The rules that matter most:
 *   - **A missing fact is never a number.** Unknown, stale, excepted and
 *     unsupported controls never count as passing, and never as failing:
 *     they only lower coverage. An absent health input lowers coverage,
 *     never the score.
 *   - **No score below 50% coverage** (MIN_COVERAGE): `score: null`, shown
 *     as "Not enough evidence".
 *   - **A failed critical control caps the posture score at 49**
 *     (CRITICAL_CAP), which is the Critical band.
 *   - **Confidence comes from coverage and freshness, with its rule in
 *     words** (`confidenceOf`).
 */
import type { Category, ControlStatus, Severity } from './controls';

/**
 * Bumped when a weight, a threshold or a rule here changes. Stored with every daily row.
 * 2 (0.141): customer weights and a lower critical cap (score-weights.ts), the KEV
 * exposure factor in the posture score (score-factors.ts) and the reader-gated
 * health inputs (backups, alerts), which never reach a stored row.
 */
export const SCORES_VERSION = 2;

// ── The daily snapshot sweep ────────────────────────────────────────────────

/** SCORE_SWEEP=off, exactly, stops the daily snapshots in that API. Any other value leaves it on. */
export const scoreSweepEnabled = (env: Record<string, string | undefined>) => env.SCORE_SWEEP !== 'off';

/**
 * How the sweep runs: every SCORE_SWEEP_SECONDS (default 600; at least 60,
 * or 5 under NODE_ENV=test; at most 3600), at most SCORE_BATCH computers a
 * pass (200), each once its row for today is SCORE_REFRESH_HOURS (6) old.
 */
export const SCORE_BATCH = 200;
export const SCORE_REFRESH_HOURS = 6;
export function scoreSweepConfig(env: Record<string, string | undefined>): { sweepSeconds: number; batch: number; refreshHours: number } {
  const n = Number(env.SCORE_SWEEP_SECONDS);
  const min = env.NODE_ENV === 'test' ? 5 : 60;
  const sweepSeconds = Number.isFinite(n) && n > 0 ? Math.min(3600, Math.max(min, Math.floor(n))) : 600;
  return { sweepSeconds, batch: SCORE_BATCH, refreshHours: SCORE_REFRESH_HOURS };
}

/** Midnight UTC of the day containing `ms` (epoch ms). */
export function utcDay(ms: number): number {
  return ms - (((ms % 86_400_000) + 86_400_000) % 86_400_000);
}

// ── Shared: bands, coverage, confidence ─────────────────────────────────────

export const BANDS = ['excellent', 'good', 'needs_attention', 'poor', 'critical'] as const;
export type Band = (typeof BANDS)[number];
export const BAND_LABEL: Readonly<Record<Band, string>> = {
  excellent: 'Excellent', good: 'Good', needs_attention: 'Needs Attention', poor: 'Poor', critical: 'Critical',
};
/** The lowest score of each band: Excellent 90–100, Good 80–89, Needs Attention 70–79, Poor 50–69, Critical 0–49. */
export const BAND_FLOOR: Readonly<Record<Band, number>> = { excellent: 90, good: 80, needs_attention: 70, poor: 50, critical: 0 };

export const CONFIDENCES = ['high', 'medium', 'low'] as const;
export type Confidence = (typeof CONFIDENCES)[number];

/** Below this share of what applies, there is no score. */
export const MIN_COVERAGE = 0.5;
/** A failed critical control caps the posture score here: the top of the Critical band. */
export const CRITICAL_CAP = 49;
export const NOT_ENOUGH_EVIDENCE = 'Not enough evidence';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** High confidence: at least 80% measured, and nothing that counted older than two days. */
export const HIGH_COVERAGE = 0.8;
export const HIGH_MAX_AGE_MS = 2 * DAY;
/** Medium confidence: at least 65% measured, and nothing that counted older than four days. */
export const MEDIUM_COVERAGE = 0.65;
export const MEDIUM_MAX_AGE_MS = 4 * DAY;

export function bandOf(score: number): Band {
  if (score >= BAND_FLOOR.excellent) return 'excellent';
  if (score >= BAND_FLOOR.good) return 'good';
  if (score >= BAND_FLOOR.needs_attention) return 'needs_attention';
  if (score >= BAND_FLOOR.poor) return 'poor';
  return 'critical';
}

const pct = (r: number) => `${Math.round(r * 100)}%`;
/** "40 minutes", "5 hours", "3 days". */
export function ageWords(ms: number): string {
  const m = Math.max(0, Math.round(ms / 60_000));
  if (m < 60) return `${m} minute${m === 1 ? '' : 's'}`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} hour${h === 1 ? '' : 's'}`;
  const d = Math.round(h / 24);
  return `${d} day${d === 1 ? '' : 's'}`;
}

/**
 * Confidence, from coverage and the age of the oldest evidence that counted:
 *   high    coverage at least 80% and the oldest evidence at most two days old;
 *   medium  coverage at least 65% and the oldest evidence at most four days old;
 *   low     anything else, and always when there is no score.
 */
export function confidenceOf(coverage: number | null, oldestMs: number | null, now: number): { confidence: Confidence; reason: string } {
  if (coverage === null) return { confidence: 'low', reason: 'Low: nothing that applies has been measured.' };
  if (coverage < MIN_COVERAGE) {
    return { confidence: 'low', reason: `Low: only ${pct(coverage)} of what applies was measured; a score needs at least ${pct(MIN_COVERAGE)}.` };
  }
  const age = oldestMs === null ? Infinity : Math.max(0, now - oldestMs);
  const said = `${pct(coverage)} of what applies was measured, and the oldest evidence that counted is ${Number.isFinite(age) ? `${ageWords(age)} old` : 'of unknown age'}`;
  if (coverage >= HIGH_COVERAGE && age <= HIGH_MAX_AGE_MS) return { confidence: 'high', reason: `High: ${said}.` };
  if (coverage >= MEDIUM_COVERAGE && age <= MEDIUM_MAX_AGE_MS) {
    return { confidence: 'medium', reason: `Medium: ${said}. High needs at least ${pct(HIGH_COVERAGE)} measured and nothing older than two days.` };
  }
  return { confidence: 'low', reason: `Low: ${said}. Medium needs at least ${pct(MEDIUM_COVERAGE)} measured and nothing older than four days.` };
}

export interface ScoreSummary {
  /** 0–100, or null: not enough evidence. */
  score: number | null;
  band: Band | null;
  /** The band in words, or "Not enough evidence". */
  label: string;
  /** Measured ÷ applicable (0–1, three places), or null when nothing applies. */
  coverage: number | null;
  /** The oldest evidence that counted (epoch ms), or null. */
  oldestAt: number | null;
  confidence: Confidence;
  confidenceReason: string;
  /** One sentence on why the score is what it is. */
  reason: string;
}

const round3 = (x: number) => Math.round(x * 1000) / 1000;

// ── Security Posture ────────────────────────────────────────────────────────

/**
 * Default category weights, summing to 100 (design §3.4). The directive names
 * the nine categories but no numbers; these are Rem0te's defaults, weighting
 * what most often decides whether a workstation is compromised (protection,
 * patching, identity) above what records it afterwards. Customer-configurable
 * weights are roadmap item sec.score-weights.
 */
export const CATEGORY_WEIGHTS: Readonly<Record<Category, number>> = {
  identity: 15,
  endpoint_protection: 18,
  patching: 15,
  network: 12,
  encryption: 12,
  hardening: 10,
  logging: 6,
  application: 6,
  configuration: 6,
};

/** Each decided control counts by its severity within its category. */
export const SEVERITY_WEIGHTS: Readonly<Record<Severity, number>> = { critical: 10, high: 6, medium: 3, low: 1 };

/** What a control counts as in a score. Only pass and fail are decided. */
export type ScoredStatus = 'pass' | 'fail' | 'unknown' | 'stale' | 'excepted' | 'not_applicable' | 'unsupported';

export interface PostureInput {
  controlId: string;
  category: Category;
  severity: Severity;
  critical: boolean;
  /** The stored status, or null when the control has never been judged here. */
  status: ControlStatus | 'unsupported' | string | null;
  /** When the evidence was read on the device (epoch ms), or null. */
  checkedAt: number | null;
  freshnessMs: number;
  /** An exception holds (sec.exceptions; none exist in 0.122). Never passing. */
  excepted?: boolean;
}

/**
 * How one control counts. Stale (older than its freshness limit, or with no
 * time) is unknown; an unrecognised status is unknown; excepted and
 * unsupported are never pass. Not applicable is neither decided nor
 * applicable, unless stale (then it is unknown, as controls.ts effectiveStatus).
 */
export function scoredStatus(c: PostureInput, now: number): ScoredStatus {
  if (c.status === 'unsupported') return 'unsupported';
  if (c.status === null) return 'unknown';
  const known = c.status === 'pass' || c.status === 'fail' || c.status === 'unknown' || c.status === 'not_applicable';
  if (!known) return 'unknown';
  const stale = c.checkedAt === null || !Number.isFinite(c.checkedAt) || now - c.checkedAt > c.freshnessMs;
  if (stale) return c.status === 'unknown' ? 'unknown' : 'stale';
  if (c.excepted) return 'excepted';
  return c.status as 'pass' | 'fail' | 'unknown' | 'not_applicable';
}

const DECIDED = (s: ScoredStatus) => s === 'pass' || s === 'fail';
/** Applicable: everything but not applicable and unsupported. Unknown, stale and excepted are applicable and undecided. */
const APPLICABLE = (s: ScoredStatus) => s !== 'not_applicable' && s !== 'unsupported';

export interface CategoryScore {
  category: Category;
  weight: number;
  /** 0–100 over its decided controls, or null when none was decided. */
  score: number | null;
  decided: number;
  applicable: number;
  passedWeight: number;
  decidedWeight: number;
}

export interface PostureScore extends ScoreSummary {
  version: number;
  categories: CategoryScore[];
  counts: Record<ScoredStatus, number>;
  decided: number;
  applicable: number;
  /** Failed critical controls (effective, not stale). Any one caps the score at 49, or the customer's lower cap. */
  criticalFailures: string[];
  capped: boolean;
  /** The cap a critical failure applies (0.141: CRITICAL_CAP, or a customer's lower one). */
  criticalCap: number;
}

/**
 * `weights` and `criticalCap` are a customer's (0.141, sec.score-weights,
 * parsed by score-weights.ts); the defaults are 0.122's. The cap only goes
 * down: CRITICAL_CAP applies first, and a customer's cap only when lower.
 */
export function postureScore(inputs: readonly PostureInput[], now: number, weights: Readonly<Record<Category, number>> = CATEGORY_WEIGHTS, criticalCap: number = CRITICAL_CAP): PostureScore {
  const counts: Record<ScoredStatus, number> = { pass: 0, fail: 0, unknown: 0, stale: 0, excepted: 0, not_applicable: 0, unsupported: 0 };
  const per = new Map<Category, CategoryScore>();
  for (const cat of Object.keys(weights) as Category[]) {
    per.set(cat, { category: cat, weight: weights[cat], score: null, decided: 0, applicable: 0, passedWeight: 0, decidedWeight: 0 });
  }
  const criticalFailures: string[] = [];
  let decided = 0, applicable = 0;
  let oldestAt: number | null = null;
  for (const c of inputs) {
    const s = scoredStatus(c, now);
    counts[s]++;
    const cat = per.get(c.category);
    if (!APPLICABLE(s)) continue;
    applicable++;
    if (cat) cat.applicable++;
    if (!DECIDED(s)) continue;
    decided++;
    // The oldest evidence that counted: only decided controls contribute.
    if (c.checkedAt !== null && (oldestAt === null || c.checkedAt < oldestAt)) oldestAt = c.checkedAt;
    if (s === 'fail' && c.critical) criticalFailures.push(c.controlId);
    if (!cat) continue;
    const w = SEVERITY_WEIGHTS[c.severity] ?? 0;
    cat.decided++;
    cat.decidedWeight += w;
    if (s === 'pass') cat.passedWeight += w;
  }
  const categories = [...per.values()].map((c) => ({ ...c, score: c.decidedWeight > 0 ? Math.round((1000 * c.passedWeight) / c.decidedWeight) / 10 : null }));

  const coverage = applicable ? round3(decided / applicable) : null;
  const conf = confidenceOf(coverage, oldestAt, now);
  const lowerCap = Number.isInteger(criticalCap) && criticalCap >= 0 && criticalCap < CRITICAL_CAP ? criticalCap : CRITICAL_CAP;
  const base = { version: SCORES_VERSION, categories, counts, decided, applicable, criticalFailures, criticalCap: lowerCap, coverage, oldestAt, confidence: conf.confidence, confidenceReason: conf.reason };

  if (coverage === null || coverage < MIN_COVERAGE) {
    return {
      ...base, score: null, band: null, label: NOT_ENOUGH_EVIDENCE, capped: false,
      reason: coverage === null
        ? 'No security control applies to this computer yet.'
        : `Only ${decided} of ${applicable} applicable controls could be decided (${pct(coverage)}); a score needs at least ${pct(MIN_COVERAGE)}. Unknown and stale controls are not counted as passing or failing.`,
    };
  }
  // The weighted mean over the categories that decided anything, re-normalised to their weights.
  const scored = categories.filter((c) => c.score !== null && c.weight > 0);
  const wsum = scored.reduce((a, c) => a + c.weight, 0);
  if (wsum <= 0) {
    return { ...base, confidence: 'low', confidenceReason: 'Low: no weighted category had a decided control.', score: null, band: null, label: NOT_ENOUGH_EVIDENCE, capped: false, reason: 'No weighted category had a decided control.' };
  }
  const mean = scored.reduce((a, c) => a + c.weight * (c.score as number), 0) / wsum;
  let score = Math.round(mean);
  let capped = false;
  if (criticalFailures.length && score > CRITICAL_CAP) { score = CRITICAL_CAP; capped = true; }
  // 0.141: a customer's cap may only be lower (configurable downwards only).
  if (criticalFailures.length && lowerCap < CRITICAL_CAP && score > lowerCap) { score = lowerCap; capped = true; }
  const band = bandOf(score);
  const reason = capped
    ? `Capped at ${score}: ${criticalFailures.length} critical control${criticalFailures.length === 1 ? '' : 's'} failed (${criticalFailures.join(', ')}). Without the cap it would be ${Math.round(mean)}.`
    : `${counts.pass} of ${decided} decided controls pass, weighted by severity within ${scored.length} categor${scored.length === 1 ? 'y' : 'ies'}${criticalFailures.length ? '' : ', and no critical control failed'}.`;
  return { ...base, score, band, label: BAND_LABEL[band], capped, reason };
}

// ── Endpoint Health ─────────────────────────────────────────────────────────

/**
 * The inputs, all of them facts the server already stores. SMART, battery and
 * thermal data have no collector yet, so they are absent.
 *
 * 0.141 (sec.score-health-permissions): backup verdicts and open alerts are
 * health inputs too, but only for a reader who may see them
 * (HEALTH_READER_INPUTS). Backups are readable only with backups:view and
 * alerts only with monitoring:alerts, while the score is shown to anyone with
 * computers:view; so the service hands them in only after asking the
 * backups and monitoring read rules as that reader, and leaves them
 * `undefined` otherwise. `undefined` is "not included for this reader": the
 * input does not apply, lowers no coverage and says nothing about the device.
 * The daily row is always computed without them (SecurityScoresService), so
 * history, roll-ups, band changes, webhooks and the public API can never
 * reveal a backup or an alert.
 */
export const HEALTH_INPUTS = ['connectivity', 'disk', 'metrics', 'agent', 'services', 'restart', 'shutdowns'] as const;
export type HealthInput = (typeof HEALTH_INPUTS)[number];
export const HEALTH_WEIGHTS: Readonly<Record<HealthInput, number>> = {
  connectivity: 25, disk: 20, metrics: 15, agent: 15, services: 10, restart: 10, shutdowns: 5,
};
/** How old an input may be before it is stale, and so absent. Connectivity is the server's own knowledge, always current. */
export const HEALTH_FRESHNESS_MS: Readonly<Record<Exclude<HealthInput, 'connectivity'>, number>> = {
  disk: DAY, metrics: DAY, agent: 7 * DAY, services: DAY, restart: 7 * DAY, shutdowns: 7 * DAY,
};
export const HEALTH_LABEL: Readonly<Record<HealthInput, string>> = {
  connectivity: 'Reporting', disk: 'System disk space', metrics: 'Processor and memory (24 h)', agent: 'Agent version',
  services: 'Watched services', restart: 'Pending restart', shutdowns: 'Unexpected shutdowns (30 days)',
};

/** 0.141: the inputs a reader sees only with their own permission, and that never reach a stored row. */
export const HEALTH_READER_INPUTS = ['backups', 'alerts'] as const;
export type HealthReaderInput = (typeof HEALTH_READER_INPUTS)[number];
export const HEALTH_READER_WEIGHTS: Readonly<Record<HealthReaderInput, number>> = { backups: 10, alerts: 10 };
/** The permission each one needs, in words. */
export const HEALTH_READER_NEEDS: Readonly<Record<HealthReaderInput, string>> = { backups: 'View backups', alerts: 'View alerts' };
export const HEALTH_READER_LABEL: Readonly<Record<HealthReaderInput, string>> = { backups: 'Backups', alerts: 'Open alerts' };
/** A backup provider that has not reported for two days, or a computer silent for a day, is stale: absent, never a number. */
export const HEALTH_READER_FRESHNESS_MS: Readonly<Record<HealthReaderInput, number>> = { backups: 2 * DAY, alerts: DAY };
/** One linked backup's verdict, as backups/state.ts assetState decides it, and when its provider last reported. */
export interface BackupFact { backup: 'never' | 'ok' | 'stale' | 'failing' | 'running'; drill: 'never_tested' | 'verified' | 'failed' | 'simulated_only'; syncedAt: number | null }

export interface HealthFacts {
  windows: boolean;
  /** The last heartbeat (epoch ms), or null: never reported. */
  lastSeenAt: number | null;
  /** HEARTBEAT_STALE_MS, passed in (common/connectivity.ts). */
  reportingMs: number;
  agentVersion: string | null;
  /** The version this server serves (version.json), or null when it could not be read. */
  servedVersion: string | null;
  /** System disk free, percent, from the live sample, and when it was sampled. */
  disk: { freePercent: number; at: number } | null;
  /** Mean processor and memory over the last day's samples, and the newest sample's time. */
  metrics: { cpuAvg: number | null; memoryAvg: number | null; samples: number; at: number } | null;
  /** The services monitors watch, from the last monitor report. */
  services: { watched: number; running: number; at: number } | null;
  /** Windows Update's restart-required flag, and when it was checked. */
  restart: { required: boolean; at: number } | null;
  /** The newest unexpected_shutdowns check's reading (interpret.ts overall), and when it was read. */
  shutdowns: { state: 'healthy' | 'warning' | 'critical'; at: number } | null;
  /**
   * 0.141: the backups linked to this computer that the reader may see.
   * `undefined`: not included for this reader (no backups:view, or the stored
   * row, which never includes them). An empty list: none is linked, so it
   * does not apply.
   */
  backups?: BackupFact[];
  /**
   * 0.141: the open alerts on this computer that the reader may see, by
   * severity, and the computer's last report (the evidence that "none open"
   * is current). `undefined`: not included for this reader; null: it has
   * never reported.
   */
  alerts?: { critical: number; warning: number; info: number; at: number } | null;
}

export interface HealthInputResult {
  input: HealthInput | HealthReaderInput;
  /** 0.141: a reader-gated input (backups, alerts); never part of a stored row. */
  reader: boolean;
  label: string;
  weight: number;
  applicable: boolean;
  /** Counted: applicable, present and fresh. */
  present: boolean;
  stale: boolean;
  /** 0–100 when present. */
  score: number | null;
  at: number | null;
  detail: string;
}

export interface HealthScore extends ScoreSummary {
  version: number;
  inputs: HealthInputResult[];
  /** 0.141: the reader-gated inputs that counted. Empty for a stored row, always. */
  readerInputs: HealthReaderInput[];
  /** 0.141: the reader-gated inputs not handed in (this reader may not see them, or a stored row). Not an input: no weight, no coverage. */
  notIncluded: HealthReaderInput[];
}

/** One reader-gated input's 0–100 and its words, or why it is absent (or does not apply). */
function judgeReaderInput(i: HealthReaderInput, f: HealthFacts): { score: number; detail: string; at: number } | { absent: string } | { notApplicable: string } {
  if (i === 'backups') {
    const list = f.backups ?? [];
    if (!list.length) return { notApplicable: 'No backup is linked to this device.' };
    // Only a verdict whose provider has reported counts; "never" (nothing succeeded yet inside its window) is not a verdict.
    const known = list.filter((b) => b.backup !== 'never' && b.syncedAt !== null && Number.isFinite(b.syncedAt));
    if (!known.length) return { absent: 'No linked backup has a result yet.' };
    const one = (b: BackupFact) => {
      const s = b.backup === 'failing' ? 0 : b.backup === 'stale' ? 25 : 100;
      return b.drill === 'failed' ? Math.min(s, 60) : s;
    };
    const score = Math.min(...known.map(one));
    const failing = known.filter((b) => b.backup === 'failing').length, stale = known.filter((b) => b.backup === 'stale').length;
    const drills = known.filter((b) => b.drill === 'failed').length;
    const parts = [failing ? `${failing} failing` : '', stale ? `${stale} stale` : '', drills ? `${drills} with a failed restore drill` : ''].filter(Boolean);
    return {
      score, at: Math.min(...known.map((b) => b.syncedAt as number)),
      detail: `${known.length} linked backup${known.length === 1 ? '' : 's'}${parts.length ? `: ${parts.join(', ')}` : ', each backed up inside its window'}. A successful backup is not a verified restore.`,
    };
  }
  const a = f.alerts;
  if (!a) return { absent: 'Has never reported, so no open alert is known to be current.' };
  const score = a.critical > 0 ? 20 : a.warning > 0 ? 60 : a.info > 0 ? 90 : 100;
  const n = a.critical + a.warning + a.info;
  return { score, at: a.at, detail: n ? `${n} open alert${n === 1 ? '' : 's'}: ${a.critical} critical, ${a.warning} warning, ${a.info} information.` : 'No open alert.' };
}

/** Compare dotted versions numerically; -1, 0 or 1. Pure, no import. */
export function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length, 3); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}
/** "1.2" or "1.2.3", with an optional leading v; each part digits only, at most six. */
function isVersion(v: string): boolean {
  const parts = v.replace(/^v/, '').split('.');
  return (parts.length === 2 || parts.length === 3) && parts.every((x) => x.length >= 1 && x.length <= 6 && [...x].every((ch) => ch >= '0' && ch <= '9'));
}

/** One input's 0–100 and its words, or null when absent. */
function judgeInput(i: HealthInput, f: HealthFacts, now: number): { score: number; detail: string; at: number } | { absent: string } {
  switch (i) {
    case 'connectivity': {
      if (f.lastSeenAt === null) return { absent: 'Has never reported.' };
      const since = Math.max(0, now - f.lastSeenAt);
      if (since <= f.reportingMs) return { score: 100, detail: 'Reporting now.', at: now };
      if (since <= DAY) return { score: 60, detail: `No heartbeat for ${ageWords(since)}.`, at: now };
      if (since <= 7 * DAY) return { score: 25, detail: `No heartbeat for ${ageWords(since)}.`, at: now };
      return { score: 0, detail: `No heartbeat for ${ageWords(since)}.`, at: now };
    }
    case 'disk': {
      if (!f.disk) return { absent: 'System disk space has not been reported.' };
      const p = f.disk.freePercent;
      const s = p >= 20 ? 100 : p >= 10 ? 75 : p >= 5 ? 30 : 0;
      return { score: s, detail: `${Math.round(p * 10) / 10}% free.`, at: f.disk.at };
    }
    case 'metrics': {
      if (!f.metrics || f.metrics.samples < 1 || (f.metrics.cpuAvg === null && f.metrics.memoryAvg === null)) return { absent: 'No processor or memory samples in the last day.' };
      const cpu = f.metrics.cpuAvg, mem = f.metrics.memoryAvg;
      const sc = cpu === null ? 100 : cpu > 90 ? 20 : cpu > 75 ? 60 : 100;
      const sm = mem === null ? 100 : mem > 95 ? 20 : mem > 85 ? 60 : 100;
      const parts = [cpu === null ? null : `processor ${Math.round(cpu)}%`, mem === null ? null : `memory ${Math.round(mem)}%`].filter(Boolean);
      return { score: Math.min(sc, sm), detail: `Mean over ${f.metrics.samples} sample${f.metrics.samples === 1 ? '' : 's'}: ${parts.join(', ')}.`, at: f.metrics.at };
    }
    case 'agent': {
      if (!f.agentVersion || !isVersion(f.agentVersion)) return { absent: 'No agent version has been reported.' };
      if (!f.servedVersion || !isVersion(f.servedVersion)) return { absent: 'This server’s own version could not be read.' };
      if (f.lastSeenAt === null) return { absent: 'Has never reported.' };
      const a = f.agentVersion.replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0);
      const s = f.servedVersion.replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0);
      if (compareVersions(f.agentVersion, f.servedVersion) >= 0 || (a[0] === s[0] && a[1] === s[1])) {
        return { score: 100, detail: `${f.agentVersion}, current.`, at: f.lastSeenAt };
      }
      const minorsBehind = a[0] === s[0] ? s[1] - a[1] : Infinity;
      const sc = minorsBehind <= 5 ? 75 : minorsBehind <= 20 ? 40 : 10;
      return { score: sc, detail: `${f.agentVersion}; this server serves ${f.servedVersion}.`, at: f.lastSeenAt };
    }
    case 'services': {
      if (!f.services || f.services.watched < 1) return { absent: 'No monitor watches a service here, or none has reported.' };
      const r = f.services.running / f.services.watched;
      return { score: Math.round(100 * r), detail: `${f.services.running} of ${f.services.watched} watched services running.`, at: f.services.at };
    }
    case 'restart': {
      if (!f.restart) return { absent: 'No Windows Update scan has said whether a restart is pending.' };
      return f.restart.required ? { score: 40, detail: 'A restart is pending.', at: f.restart.at } : { score: 100, detail: 'No restart pending.', at: f.restart.at };
    }
    case 'shutdowns': {
      if (!f.shutdowns) return { absent: 'The Unexpected shutdowns check has not run in the last week.' };
      const st = f.shutdowns.state;
      return { score: st === 'healthy' ? 100 : st === 'warning' ? 50 : 0, detail: st === 'healthy' ? 'None found.' : st === 'warning' ? 'Some unexpected shutdowns.' : 'Repeated unexpected shutdowns or blue screens.', at: f.shutdowns.at };
    }
  }
}

export function healthScore(f: HealthFacts, now: number, weights: Readonly<Record<HealthInput, number>> = HEALTH_WEIGHTS): HealthScore {
  const own: HealthInputResult[] = HEALTH_INPUTS.map((i) => {
    const weight = weights[i];
    // Restart, services and shutdowns are Windows facts; elsewhere they do not apply.
    const applicable = f.windows || (i !== 'restart' && i !== 'services' && i !== 'shutdowns');
    const base = { input: i, label: HEALTH_LABEL[i], weight, applicable, reader: false };
    if (!applicable) return { ...base, present: false, stale: false, score: null, at: null, detail: 'Does not apply to this platform.' };
    const j = judgeInput(i, f, now);
    if ('absent' in j) return { ...base, present: false, stale: false, score: null, at: null, detail: j.absent };
    if (i !== 'connectivity') {
      const limit = HEALTH_FRESHNESS_MS[i as Exclude<HealthInput, 'connectivity'>];
      if (!Number.isFinite(j.at) || now - j.at > limit) {
        return { ...base, present: false, stale: true, score: null, at: j.at, detail: `Stale: last reported ${ageWords(now - j.at)} ago (limit ${ageWords(limit)}).` };
      }
    }
    return { ...base, present: true, stale: false, score: j.score, at: j.at, detail: j.detail };
  });
  // 0.141: the reader-gated inputs. Not handed in (undefined) is "not included for this reader": it does not apply.
  // Not handed in is listed in `notIncluded` and is no input at all, so a stored row's inputs are exactly 0.122's.
  const handedIn = (i: HealthReaderInput) => (i === 'backups' ? f.backups !== undefined : f.alerts !== undefined);
  const notIncluded = HEALTH_READER_INPUTS.filter((i) => !handedIn(i));
  const gated: HealthInputResult[] = HEALTH_READER_INPUTS.filter(handedIn).map((i) => {
    const base = { input: i, label: HEALTH_READER_LABEL[i], weight: HEALTH_READER_WEIGHTS[i], reader: true };
    const j = judgeReaderInput(i, f);
    if ('notApplicable' in j) return { ...base, applicable: false, present: false, stale: false, score: null, at: null, detail: j.notApplicable };
    if ('absent' in j) return { ...base, applicable: true, present: false, stale: false, score: null, at: null, detail: j.absent };
    const limit = HEALTH_READER_FRESHNESS_MS[i];
    if (!Number.isFinite(j.at) || now - j.at > limit) {
      return { ...base, applicable: true, present: false, stale: true, score: null, at: Number.isFinite(j.at) ? j.at : null, detail: `Stale: last reported ${ageWords(now - j.at)} ago (limit ${ageWords(limit)}).` };
    }
    return { ...base, applicable: true, present: true, stale: false, score: j.score, at: j.at, detail: j.detail };
  });
  const inputs = [...own, ...gated];
  const readerInputs = gated.filter((x) => x.present).map((x) => x.input as HealthReaderInput);
  const applicableWeight = inputs.filter((x) => x.applicable).reduce((a, x) => a + x.weight, 0);
  const present = inputs.filter((x) => x.present);
  const presentWeight = present.reduce((a, x) => a + x.weight, 0);
  const coverage = applicableWeight > 0 ? round3(presentWeight / applicableWeight) : null;
  const oldestAt = present.length ? Math.min(...present.map((x) => x.at as number)) : null;
  const conf = confidenceOf(coverage, oldestAt, now);
  const base = { version: SCORES_VERSION, inputs, readerInputs, notIncluded, coverage, oldestAt, confidence: conf.confidence, confidenceReason: conf.reason };
  if (coverage === null || coverage < MIN_COVERAGE || presentWeight <= 0) {
    const missing = inputs.filter((x) => x.applicable && !x.present).map((x) => x.label.toLowerCase());
    return {
      ...base, confidence: 'low', confidenceReason: conf.confidence === 'low' ? conf.reason : 'Low: no health input that applies is known.', score: null, band: null, label: NOT_ENOUGH_EVIDENCE,
      reason: `Only ${pct(coverage ?? 0)} of the health inputs that apply are known; a score needs at least ${pct(MIN_COVERAGE)}. Missing: ${missing.join(', ') || 'none'}.`,
    };
  }
  const score = Math.round(present.reduce((a, x) => a + x.weight * (x.score as number), 0) / presentWeight);
  const band = bandOf(score);
  const worst = [...present].sort((a, b) => (a.score as number) - (b.score as number))[0];
  const reason = worst && (worst.score as number) < 100
    ? `Weighted over ${present.length} known input${present.length === 1 ? '' : 's'}; the weakest is ${worst.label.toLowerCase()}: ${worst.detail}`
    : `Weighted over ${present.length} known input${present.length === 1 ? '' : 's'}, every one at its best.`;
  return { ...base, score, band, label: BAND_LABEL[band], reason };
}
