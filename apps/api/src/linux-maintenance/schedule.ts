/**
 * Linux maintenance schedules (0.260, §262, pm.linux-schedule-*): when the
 * scan, download, install and reboot of a managed Linux computer may happen.
 *
 * Pure: zod, node:crypto's randomInt and the patch policy's own Intl-based
 * clock (actions/patch-policy.ts localTime, validTimezone), no other import,
 * no clock but the one passed in, no I/O, no Nest, no Prisma. The unit suite
 * (scripts/unit-linux-maintenance.mjs) runs exactly what the API runs.
 *
 * This is not a scheduler. Nothing here runs on a timer: the patch policy
 * sweep (PatchPolicyService.sweep, every PATCH_POLICY_SWEEP_SECONDS) calls
 * LinuxMaintenanceService.tick, which asks these functions what is due. What
 * runs is decided elsewhere: the dispatcher a package-action release
 * registers (linux-maintenance.service.ts LinuxPhaseDispatcher).
 *
 * The rules, each enforced here and named in docs/linux-maintenance.md:
 *
 *   Time.  A window is wall-clock time in a named IANA zone, read through the
 *          runtime's own zone data (Intl / ICU), never a fixed offset. A
 *          wall time a DST change skips does not exist: an edge that falls in
 *          the gap moves to the first valid instant after it (02:30 on the US
 *          spring-forward night is 03:00 EDT). A wall time a DST change
 *          repeats is read once, at its first (earlier) instant, so a window
 *          opens once. A window both of whose edges fall in the same gap is
 *          empty that day and does not happen. An end at or before the start
 *          ends on the next day (a window across midnight).
 *
 *   Holds. A blackout (§111, PatchBlackout) holds every phase but the scan;
 *          an excluded weekday holds install and reboot (the disruptive
 *          phases) from that local day's midnight to the next. A window is
 *          cut around every hold; what is left are its segments.
 *
 *   Missed windows. Disruptive work (install, reboot) is dispatched only
 *          while `now` is inside one of the current occurrence's segments,
 *          never after it closes: a computer that was off for its window
 *          waits for the next one. Only a scan, which changes nothing, may
 *          run when the computer comes back (`scan_on_return`).
 *
 *   Retry.  Bounded (at most MAX_RETRY_ATTEMPTS), with doubling backoff, and
 *          only inside the same segment: a retry that would start after the
 *          segment closes is not scheduled.
 *
 *   Jitter. A random start inside the segment, from crypto.randomInt, never
 *          past the segment's end less MIN_RUN_MINUTES.
 *
 *   Concurrency. At most maxConcurrent installs in flight per policy and
 *          maxConcurrentPerSite per site (from 0.301 counted across every
 *          policy at the site: admitAcrossPolicies); the rest wait in the window.
 */
import { randomInt } from 'node:crypto';
import { z } from 'zod';
import { WEEKDAYS, localTime, validTimezone, type Weekday } from '../actions/patch-policy';

export const LINUX_SCHEDULE_SCHEMA = 'rem0te-linux-maintenance/1';
export const PHASES = ['scan', 'download', 'install', 'reboot'] as const;
export type Phase = (typeof PHASES)[number];
/** Install and reboot change what runs on the computer; scan and download do not. */
export const DISRUPTIVE: readonly Phase[] = ['install', 'reboot'];
export const isDisruptive = (p: Phase) => DISRUPTIVE.includes(p);
/** A blackout holds every phase but the scan (it changes nothing). */
export const BLACKOUT_HOLDS: readonly Phase[] = ['download', 'install', 'reboot'];

export const LINUX_WEEKS = ['first', 'second', 'third', 'fourth', 'fifth', 'last'] as const;
export type LinuxWeek = (typeof LINUX_WEEKS)[number];
export const MAX_MONTH_DAY = 28;
/** The shortest segment a run is started in, and the margin jitter keeps from a segment's end. */
export const MIN_RUN_MINUTES = 15;
export const MAX_JITTER_MINUTES = 240;
export const MAX_RETRY_ATTEMPTS = 5;
export const MAX_BACKOFF_MINUTES = 240;
export const MAX_DEADLINE_DAYS = 90;
export const MAX_CONCURRENT = 500;
export const MAX_BANDWIDTH_KBPS = 1_000_000;
/** How far ahead the calculator looks for a window's next occurrence (a one-time window or a fifth weekday may be months away). */
export const HORIZON_DAYS = 400;

const Hhmm = z.string().regex(/^([01][0-9]|2[0-3]):[0-5][0-9]$/, 'a time is HH:MM, 00:00 to 23:59');
const Day = z.enum(WEEKDAYS);
const DateStr = z.string().regex(/^\d{4}-\d\d-\d\d$/, 'a date is YYYY-MM-DD').refine((s) => {
  const [y, m, d] = s.split('-').map(Number);
  const t = new Date(Date.UTC(y, m - 1, d));
  return t.getUTCFullYear() === y && t.getUTCMonth() === m - 1 && t.getUTCDate() === d && y >= 2020 && y <= 2100;
}, 'not a calendar date');
export const Timezone = z.string().min(1).max(64).refine(validTimezone, 'not a time zone this server knows (an IANA name, e.g. America/New_York)');
const notEmpty = (w: { start: string; end: string }) => w.start !== w.end;
const msg = 'a window must not start and end at the same time';

export const OnceWindow = z.object({ kind: z.literal('once'), date: DateStr, start: Hhmm, end: Hhmm }).strict().refine(notEmpty, msg);
export const DailyWindow = z.object({ kind: z.literal('daily'), start: Hhmm, end: Hhmm }).strict().refine(notEmpty, msg);
export const WeeklyWindow = z.object({
  kind: z.literal('weekly'),
  days: z.array(Day).min(1).max(7).refine((d) => new Set(d).size === d.length, 'a day is listed twice'),
  start: Hhmm, end: Hhmm,
}).strict().refine(notEmpty, msg);
export const MonthlyDayWindow = z.object({ kind: z.literal('monthly_day'), day: z.number().int().min(1).max(MAX_MONTH_DAY), start: Hhmm, end: Hhmm }).strict().refine(notEmpty, msg);
export const MonthlyWeekdayWindow = z.object({ kind: z.literal('monthly_weekday'), week: z.enum(LINUX_WEEKS), weekday: Day, start: Hhmm, end: Hhmm }).strict().refine(notEmpty, msg);
export const LinuxWindow = z.union([OnceWindow, DailyWindow, WeeklyWindow, MonthlyDayWindow, MonthlyWeekdayWindow]);
export type LinuxWindow = z.infer<typeof LinuxWindow>;

/** A maintenance policy's schedule (LinuxMaintenancePolicy.schedule). Every phase is optional: null is "not scheduled". */
export const LinuxSchedule = z.object({
  schema: z.literal(LINUX_SCHEDULE_SCHEMA),
  /** The policy's own zone, overriding the site's and the customer's. Null: the device's site, then its customer. */
  timezone: Timezone.nullable(),
  scan: LinuxWindow.nullable(),
  download: LinuxWindow.nullable(),
  install: LinuxWindow.nullable(),
  reboot: LinuxWindow.nullable(),
  /** No install or reboot on these local days. */
  excludedWeekdays: z.array(Day).max(6).refine((d) => new Set(d).size === d.length, 'a day is listed twice'),
  /** Approved updates should be installed within this many days of their approval. Reported, never acted on outside a window. */
  deadlineDays: z.number().int().min(1).max(MAX_DEADLINE_DAYS).nullable(),
  retry: z.object({ maxAttempts: z.number().int().min(0).max(MAX_RETRY_ATTEMPTS), backoffMinutes: z.number().int().min(5).max(MAX_BACKOFF_MINUTES) }).strict(),
  jitterMinutes: z.number().int().min(0).max(MAX_JITTER_MINUTES),
  maxConcurrent: z.number().int().min(1).max(MAX_CONCURRENT).nullable(),
  maxConcurrentPerSite: z.number().int().min(1).max(MAX_CONCURRENT).nullable(),
  /** Passed to the download and install actions' params (batch 11 contract). Null: no limit. */
  bandwidthKBps: z.number().int().min(0).max(MAX_BANDWIDTH_KBPS).nullable(),
}).strict().refine((s) => s.excludedWeekdays.length < 7, 'every day cannot be excluded');
export type LinuxSchedule = z.infer<typeof LinuxSchedule>;

/** Read a stored schedule; null when it does not parse (fail closed: an unreadable schedule schedules nothing). */
export function readSchedule(raw: unknown): LinuxSchedule | null {
  const p = LinuxSchedule.safeParse(raw);
  return p.success ? p.data : null;
}

/**
 * The owner's preferred template (directive 2026-12-21 §5). A starting point
 * the editor offers; never applied by itself and never a default. Scan and
 * download are left unscheduled because the directive does not name them.
 */
export const LINUX_SCHEDULE_TEMPLATES: readonly { id: string; name: string; description: string; schedule: LinuxSchedule }[] = [{
  id: 'weekend-nights-new-york',
  name: 'Weekend nights, New York',
  description: 'Installs Saturday 22:00 to Sunday 02:00, reboots when required Sunday 02:00 to 03:00, America/New_York, no install or reboot on Mondays.',
  schedule: {
    schema: LINUX_SCHEDULE_SCHEMA, timezone: 'America/New_York',
    scan: null, download: null,
    install: { kind: 'weekly', days: ['sat'], start: '22:00', end: '02:00' },
    reboot: { kind: 'weekly', days: ['sun'], start: '02:00', end: '03:00' },
    excludedWeekdays: ['mon'], deadlineDays: null,
    retry: { maxAttempts: 2, backoffMinutes: 15 }, jitterMinutes: 30,
    maxConcurrent: null, maxConcurrentPerSite: null, bandwidthKBps: null,
  },
}];

// ── Wall clock ──────────────────────────────────────────────────────────────

export interface LocalDate { y: number; m: number; d: number }
const addDays = (x: LocalDate, n: number): LocalDate => { const t = new Date(Date.UTC(x.y, x.m - 1, x.d + n)); return { y: t.getUTCFullYear(), m: t.getUTCMonth() + 1, d: t.getUTCDate() }; };
const weekdayOf = (x: LocalDate): Weekday => WEEKDAYS[new Date(Date.UTC(x.y, x.m - 1, x.d)).getUTCDay()];
const daysInMonth = (y: number, m: number) => new Date(Date.UTC(y, m, 0)).getUTCDate();
const hm = (s: string) => s.split(':').map(Number) as [number, number];
/** A wall time as one comparable number (minutes since 1970-01-01 on the wall). */
const wallKey = (y: number, m: number, d: number, hh: number, mm: number) => Date.UTC(y, m - 1, d, hh, mm) / 60_000;
const wallAt = (t: number, tz: string) => { const l = localTime(new Date(t), tz); return wallKey(l.y, l.m, l.d, l.hh, l.mm); };

/**
 * The instant `tz` shows this wall time. Repeated (a fall-back hour): the
 * earlier instant. Skipped (a spring-forward gap): the first valid instant
 * after it, which is the moment the clocks change. Always through Intl.
 */
export function wallToInstant(x: LocalDate, hh: number, mm: number, tz: string): Date {
  const want = wallKey(x.y, x.m, x.d, hh, mm);
  const guess = want * 60_000;
  // Every offset this wall time could carry is one in force within a day of it (no zone moves by more).
  const offs = new Set<number>();
  for (const dt of [-36, -12, 0, 12, 36]) { const t = guess + dt * 3_600_000; offs.add(wallAt(t, tz) * 60_000 - Math.floor(t / 60_000) * 60_000); }
  const hits = [...offs].map((o) => guess - o).filter((t) => wallAt(t, tz) === want).sort((a, b) => a - b);
  if (hits.length) return new Date(hits[0]);
  // In a gap: the first minute whose wall time is at or after the one asked for. Walls only jump forward
  // across a gap; the search stays between the instants the two offsets around it give, so no other change is inside.
  const o = [...offs];
  let lo = Math.floor((guess - Math.max(...o) - 3_600_000) / 60_000) * 60_000;
  let hi = Math.floor((guess - Math.min(...o) + 3_600_000) / 60_000) * 60_000;
  if (wallAt(lo, tz) >= want || wallAt(hi, tz) < want) return new Date(guess - Math.max(...o)); // never in a real zone
  while (hi - lo > 60_000) {
    const mid = Math.floor((lo + hi) / 120_000) * 60_000;
    if (wallAt(mid, tz) >= want) hi = mid; else lo = mid;
  }
  return new Date(hi);
}

export function localDateOf(t: Date, tz: string): LocalDate { const l = localTime(t, tz); return { y: l.y, m: l.m, d: l.d }; }

/** The local date a monthly-weekday window opens in month (y, m), or null when that month has no such day (a fifth Friday in a month of four). */
export function nthWeekday(y: number, m: number, week: LinuxWeek, weekday: Weekday): LocalDate | null {
  const wd = WEEKDAYS.indexOf(weekday);
  if (wd < 0) return null;
  if (week === 'last') {
    const last = daysInMonth(y, m);
    return { y, m, d: last - ((new Date(Date.UTC(y, m - 1, last)).getUTCDay() - wd + 7) % 7) };
  }
  const n = LINUX_WEEKS.indexOf(week);
  if (n < 0 || n > 4) return null;
  const d = 1 + ((wd - new Date(Date.UTC(y, m - 1, 1)).getUTCDay() + 7) % 7) + 7 * n;
  return d <= daysInMonth(y, m) ? { y, m, d } : null;
}

function opensOn(x: LocalDate, w: LinuxWindow): boolean {
  switch (w.kind) {
    case 'once': { const [y, m, d] = w.date.split('-').map(Number); return x.y === y && x.m === m && x.d === d; }
    case 'daily': return true;
    case 'weekly': return w.days.includes(weekdayOf(x));
    case 'monthly_day': return x.d === w.day;
    case 'monthly_weekday': { const t = nthWeekday(x.y, x.m, w.week, w.weekday); return !!t && t.d === x.d; }
    default: return false; // fail closed on a shape this code does not know
  }
}

export interface Span { start: Date; end: Date }

/** The occurrence of the window that opens on this local date, or null (it does not open, or both edges fell in one DST gap). */
export function occurrenceOn(x: LocalDate, w: LinuxWindow, tz: string): Span | null {
  if (!opensOn(x, w)) return null;
  const [sh, sm] = hm(w.start), [eh, em] = hm(w.end);
  const crosses = eh * 60 + em <= sh * 60 + sm;
  const start = wallToInstant(x, sh, sm, tz);
  const end = wallToInstant(crosses ? addDays(x, 1) : x, eh, em, tz);
  return end.getTime() > start.getTime() ? { start, end } : null;
}

/** Occurrences that have not ended by `after`, in order, at most `count`, looking at most `horizonDays` ahead. */
export function occurrencesFrom(after: Date, w: LinuxWindow, tz: string, count: number, horizonDays = HORIZON_DAYS): Span[] {
  const out: Span[] = [];
  const first = localDateOf(after, tz);
  for (let n = -1; n <= horizonDays && out.length < count; n++) {
    const o = occurrenceOn(addDays(first, n), w, tz);
    if (o && o.end.getTime() > after.getTime()) out.push(o);
  }
  return out;
}

/** The most recent occurrence that ended at or before `now`, within `lookbackDays`. */
export function lastEnded(now: Date, w: LinuxWindow, tz: string, lookbackDays = 40): Span | null {
  const today = localDateOf(now, tz);
  for (let n = 1; n >= -lookbackDays; n--) {
    const o = occurrenceOn(addDays(today, n), w, tz);
    if (o && o.end.getTime() <= now.getTime()) return o;
  }
  return null;
}

// ── Holds ───────────────────────────────────────────────────────────────────

export interface Hold { start: Date; end: Date; why: string }
export interface BlackoutLike { name: string; startsAt: Date; endsAt: Date; endedAt: Date | null }

/** The local days of `excluded` that touch a span, as holds from local midnight to the next. */
export function excludedDayHolds(span: Span, excluded: readonly Weekday[], tz: string): Hold[] {
  if (!excluded.length) return [];
  const out: Hold[] = [];
  const a = localDateOf(span.start, tz);
  for (let n = 0; n <= 2; n++) {
    const x = addDays(a, n);
    if (!excluded.includes(weekdayOf(x))) continue;
    const s = wallToInstant(x, 0, 0, tz), e = wallToInstant(addDays(x, 1), 0, 0, tz);
    if (e > span.start && s < span.end) out.push({ start: s, end: e, why: `no install or reboot on ${WEEKDAY_WORD[weekdayOf(x)]}s` });
  }
  return out;
}

export function blackoutHolds(blackouts: readonly BlackoutLike[]): Hold[] {
  return blackouts.filter((b) => !b.endedAt && b.endsAt > b.startsAt).map((b) => ({ start: b.startsAt, end: b.endsAt, why: `blackout "${b.name}"` }));
}

/** What is left of a span with every hold cut out: its segments, in order, and the holds that cut it. */
export function segmentsOf(span: Span, holds: readonly Hold[]): { segments: Span[]; cutBy: string[] } {
  let segs: Span[] = [{ start: span.start, end: span.end }];
  const cut = new Set<string>();
  for (const h of holds) {
    const next: Span[] = [];
    for (const s of segs) {
      if (h.end <= s.start || h.start >= s.end) { next.push(s); continue; }
      cut.add(h.why);
      if (h.start > s.start) next.push({ start: s.start, end: h.start });
      if (h.end < s.end) next.push({ start: h.end, end: s.end });
    }
    segs = next;
  }
  return { segments: segs.filter((s) => s.end.getTime() > s.start.getTime()), cutBy: [...cut].sort() };
}

/** The holds that apply to a phase of an occurrence. */
export function holdsFor(phase: Phase, span: Span, s: Pick<LinuxSchedule, 'excludedWeekdays'>, blackouts: readonly BlackoutLike[], tz: string): Hold[] {
  const out: Hold[] = [];
  if (BLACKOUT_HOLDS.includes(phase)) out.push(...blackoutHolds(blackouts));
  if (isDisruptive(phase)) out.push(...excludedDayHolds(span, s.excludedWeekdays, tz));
  return out;
}

export interface NextRun {
  phase: Phase;
  /** The occurrence as scheduled, and the segment of it in which the phase may run. */
  occurrence: Span;
  segment: Span;
  /** True when `now` is inside the segment. */
  openNow: boolean;
  /** Holds that cut this or an earlier skipped occurrence. */
  heldBy: string[];
  /** Occurrences skipped entirely by holds before this one. */
  skipped: number;
}

/**
 * The next instant a phase may run: the first segment, of the window's next
 * occurrences, that has not ended by `now`. Null: no window, or none within
 * the horizon (a one-time window in the past, or every occurrence held).
 */
export function nextRun(phase: Phase, s: LinuxSchedule, tz: string, blackouts: readonly BlackoutLike[], now: Date, look = 24): NextRun | null {
  const w = s[phase];
  if (!w) return null;
  const held = new Set<string>();
  let skipped = 0;
  for (const occ of occurrencesFrom(now, w, tz, look)) {
    const { segments, cutBy } = segmentsOf(occ, holdsFor(phase, occ, s, blackouts, tz));
    cutBy.forEach((c) => held.add(c));
    const seg = segments.find((x) => x.end.getTime() > now.getTime());
    if (!seg) { skipped++; continue; }
    return { phase, occurrence: occ, segment: seg, openNow: seg.start.getTime() <= now.getTime(), heldBy: [...held].sort(), skipped };
  }
  return null;
}

/** The segment of the current occurrence `now` is inside, or null. Disruptive work runs only here. */
export function openSegment(phase: Phase, s: LinuxSchedule, tz: string, blackouts: readonly BlackoutLike[], now: Date): { occurrence: Span; segment: Span } | null {
  const n = nextRun(phase, s, tz, blackouts, now, 2);
  return n && n.openNow ? { occurrence: n.occurrence, segment: n.segment } : null;
}

// ── Zone, jitter, retry, concurrency ────────────────────────────────────────

export type ZoneSource = 'policy' | 'site' | 'customer';
/** The zone a device's schedule is read in: the policy's override, then its site's, then its customer's. Null when none is set (nothing is scheduled). */
export function zoneFor(z: { policy: string | null; site: string | null; customer: string | null }): { tz: string; source: ZoneSource; ignored: string[] } | null {
  const ignored: string[] = [];
  for (const [source, tz] of [['policy', z.policy], ['site', z.site], ['customer', z.customer]] as const) {
    if (!tz) continue;
    if (validTimezone(tz)) return { tz, source, ignored };
    ignored.push(`the ${source}'s time zone "${tz.slice(0, 64)}" is not one this server knows`);
  }
  return null;
}

/**
 * A random start inside a segment: start + randomInt over at most
 * jitterMinutes, never closer than MIN_RUN_MINUTES to the segment's end. A
 * segment shorter than that is started at its start. `rnd` is
 * crypto.randomInt; the unit suite passes its own only to pin the bounds.
 */
export function jitteredStart(seg: Span, jitterMinutes: number, rnd: (min: number, max: number) => number = randomInt): Date {
  const room = Math.min(jitterMinutes * 60, Math.floor((seg.end.getTime() - seg.start.getTime()) / 1000) - MIN_RUN_MINUTES * 60);
  if (room <= 0) return new Date(seg.start.getTime());
  return new Date(seg.start.getTime() + rnd(0, room + 1) * 1000);
}

/** When to try again after attempt `attempt` (1 is the first): the backoff doubled each time, capped at a day. */
export function retryAt(from: Date, attempt: number, backoffMinutes: number): Date {
  const mins = Math.min(backoffMinutes * 2 ** Math.max(0, attempt - 1), 24 * 60);
  return new Date(from.getTime() + mins * 60_000);
}

/** May attempt `attempt` be followed by another inside this segment? Bounded, and never past the segment. */
export function mayRetry(attempt: number, retry: LinuxSchedule['retry'], from: Date, seg: Span): { ok: true; at: Date } | { ok: false; why: string } {
  if (attempt > retry.maxAttempts) return { ok: false, why: `tried ${attempt} time${attempt === 1 ? '' : 's'}; the policy allows ${retry.maxAttempts} ${retry.maxAttempts === 1 ? 'retry' : 'retries'}` };
  const at = retryAt(from, attempt, retry.backoffMinutes);
  if (at.getTime() >= seg.end.getTime() - MIN_RUN_MINUTES * 60_000) return { ok: false, why: 'the next retry would fall outside the window: it waits for the next one' };
  return { ok: true, at };
}

/** Which of the waiting installs may start now, oldest planned first, inside both limits. Deterministic. */
export function admit<T extends { endpointId: string; siteId: string | null; plannedAt: Date }>(
  waiting: readonly T[], limits: { maxConcurrent: number | null; maxConcurrentPerSite: number | null },
  inFlight: { policy: number; bySite: ReadonlyMap<string, number> },
): { start: T[]; wait: { item: T; why: string }[] } {
  const start: T[] = [], wait: { item: T; why: string }[] = [];
  let policy = inFlight.policy;
  const bySite = new Map(inFlight.bySite);
  const order = [...waiting].sort((a, b) => a.plannedAt.getTime() - b.plannedAt.getTime() || (a.endpointId < b.endpointId ? -1 : 1));
  for (const it of order) {
    if (limits.maxConcurrent !== null && policy >= limits.maxConcurrent) { wait.push({ item: it, why: `${policy} of at most ${limits.maxConcurrent} installs are running under this policy` }); continue; }
    const site = it.siteId ?? '';
    const n = bySite.get(site) ?? 0;
    if (it.siteId && limits.maxConcurrentPerSite !== null && n >= limits.maxConcurrentPerSite) { wait.push({ item: it, why: `${n} of at most ${limits.maxConcurrentPerSite} installs are running at this site` }); continue; }
    start.push(it); policy++; bySite.set(site, n + 1);
  }
  return { start, wait };
}

/**
 * 0.301 (pm.linux-schedule-site-concurrency): admission for every policy with
 * an install waiting, one site's count shared by all of them. Each policy's
 * maxConcurrentPerSite is checked against every install in flight at the
 * site, whichever policy started it, and an install one policy starts in this
 * pass counts against the next policy's. Policies are admitted in a fixed
 * order (their oldest planned install first, then id), so the result is
 * deterministic. `bySite` is the installs in flight at each site now, across
 * every policy.
 */
export function admitAcrossPolicies<T extends { endpointId: string; siteId: string | null; plannedAt: Date }>(
  policies: readonly { policyId: string; limits: { maxConcurrent: number | null; maxConcurrentPerSite: number | null }; waiting: readonly T[]; inFlight: number }[],
  bySite: ReadonlyMap<string, number>,
): { start: T[]; wait: { item: T; why: string }[] } {
  const site = new Map(bySite);
  const first = (w: readonly T[]) => Math.min(...w.map((x) => x.plannedAt.getTime()));
  const order = [...policies].sort((a, b) => first(a.waiting) - first(b.waiting) || (a.policyId < b.policyId ? -1 : a.policyId > b.policyId ? 1 : 0));
  const start: T[] = [], wait: { item: T; why: string }[] = [];
  for (const p of order) {
    const r = admit(p.waiting, p.limits, { policy: p.inFlight, bySite: site });
    for (const it of r.start) { start.push(it); if (it.siteId) site.set(it.siteId, (site.get(it.siteId) ?? 0) + 1); }
    for (const w of r.wait) wait.push({ item: w.item, why: w.why.replace('installs are running at this site', 'installs are running at this site, under every policy') });
  }
  return { start, wait };
}

// ── One device, one phase, one sweep ────────────────────────────────────────

export type RunStatus = 'waiting' | 'retry' | 'dispatched' | 'succeeded' | 'failed' | 'unavailable' | 'missed';
export const OPEN_RUN: readonly RunStatus[] = ['waiting', 'retry'];
export interface RunLike { status: RunStatus; plannedAt: Date; nextAttemptAt: Date | null; attempt: number; windowKey: string }

export type Step =
  | { kind: 'idle'; why: string }
  | { kind: 'create'; windowKey: string; plannedAt: Date; segment: Span }
  | { kind: 'wait'; why: string }
  | { kind: 'dispatch'; windowKey: string; segment: Span; catchUp: boolean }
  | { kind: 'miss'; windowKey: string; why: string };

/**
 * What the sweep does for one device and one phase now. The whole of the
 * missed-window rule is here: `dispatch` is returned only inside the open
 * segment, except a scan whose last window was missed, on return.
 */
export function step(i: {
  phase: Phase; schedule: LinuxSchedule; tz: string; blackouts: readonly BlackoutLike[]; now: Date;
  online: boolean;
  /** The run row for the open occurrence, if there is one. */
  current: RunLike | null;
  /** The run row for the occurrence that ended last, if there is one. */
  previous: RunLike | null;
  /** Reboot only: the device's own report. Never true on unknown. */
  rebootRequired?: boolean | null;
  rnd?: (min: number, max: number) => number;
}): Step {
  const w = i.schedule[i.phase];
  if (!w) return { kind: 'idle', why: 'not scheduled' };
  // A run that was waiting when its window closed is recorded as missed, and never run late.
  const open = openSegment(i.phase, i.schedule, i.tz, i.blackouts, i.now);
  if (i.previous && OPEN_RUN.includes(i.previous.status) && (!open || open.occurrence.start.toISOString() !== i.previous.windowKey)) {
    return { kind: 'miss', windowKey: i.previous.windowKey, why: i.online ? 'the window closed before it could run' : 'the device was offline for its window' };
  }
  if (!open) {
    // A scan changes nothing: one missed while the device was away runs when it is back.
    if (i.phase === 'scan' && i.previous?.status === 'missed' && i.online) return { kind: 'dispatch', windowKey: i.previous.windowKey, segment: { start: i.now, end: i.now }, catchUp: true };
    return { kind: 'idle', why: 'outside its window' };
  }
  const key = open.occurrence.start.toISOString();
  if (i.phase === 'reboot' && i.rebootRequired !== true) return { kind: 'idle', why: i.rebootRequired === false ? 'no restart is required' : 'whether a restart is required is not known: never restarted on unknown' };
  if (!i.current || i.current.windowKey !== key) return { kind: 'create', windowKey: key, plannedAt: jitteredStart(open.segment, i.schedule.jitterMinutes, i.rnd), segment: open.segment };
  if (!OPEN_RUN.includes(i.current.status)) return { kind: 'idle', why: `already ${i.current.status} in this window` };
  const due = i.current.status === 'retry' ? i.current.nextAttemptAt ?? i.current.plannedAt : i.current.plannedAt;
  if (due.getTime() > i.now.getTime()) return { kind: 'wait', why: `starts at ${due.toISOString()}` };
  if (!i.online) return { kind: 'wait', why: 'the device is offline: it runs if it returns inside this window' };
  return { kind: 'dispatch', windowKey: key, segment: open.segment, catchUp: false };
}

// ── Assignment and the effective policy ─────────────────────────────────────

/**
 * Targets an assignment names. From 0.306 (pm.linux-schedule-proxmox-targets)
 * 'cluster', 'node' and 'container' take the ranks reserved in 0.260 between
 * group and device. Each applies to the Linux devices of Proxmox VE guests
 * linked to their own worker (Method A, PveGuest.linkedEndpointId, not
 * retired): every guest of the cluster, the guests the latest discovery puts
 * on the node, or the one container. A node's own computer is never one of
 * them: it is maintained only by its cluster's rolling maintenance
 * (PVE_NODE_NEEDS_ROLLOUT). The caller supplies the facts (DeviceFacts.pve).
 */
export const TARGET_KINDS = ['customer', 'site', 'tag', 'group', 'cluster', 'node', 'container', 'endpoint'] as const;
export type TargetKind = (typeof TARGET_KINDS)[number];
/** Higher is more specific. */
export const TARGET_RANK: Record<TargetKind, number> = { customer: 1, site: 2, tag: 3, group: 4, cluster: 5, node: 6, container: 7, endpoint: 8 };
export const ASSIGN_MODES = ['assign', 'exclude'] as const;
export type AssignMode = (typeof ASSIGN_MODES)[number];

export interface AssignmentLike { id: string; targetKind: TargetKind; targetId: string; mode: AssignMode; policyId: string | null; priority: number | null }
/** 0.306: the Proxmox VE guest a device is, when it is one (Method A): its cluster, the node row it is on, and its guest id when it is a container. */
export interface PveFacts { clusterId: string; nodeId: string | null; containerId: string | null }
export interface DeviceFacts { id: string; customerId: string; siteId: string | null; groupIds: ReadonlySet<string>; tags: ReadonlySet<string>; pve?: PveFacts | null }

export function applies(a: AssignmentLike, d: DeviceFacts): boolean {
  switch (a.targetKind) {
    case 'customer': return a.targetId === d.customerId;
    case 'site': return !!d.siteId && a.targetId === d.siteId;
    case 'tag': return d.tags.has(a.targetId);
    case 'group': return d.groupIds.has(a.targetId);
    case 'cluster': return !!d.pve && a.targetId === d.pve.clusterId;
    case 'node': return !!d.pve?.nodeId && a.targetId === d.pve.nodeId;
    case 'container': return !!d.pve?.containerId && a.targetId === d.pve.containerId;
    case 'endpoint': return a.targetId === d.id;
    default: return false; // a kind this release does not know never applies
  }
}

export function compareAssignments(a: AssignmentLike, b: AssignmentLike): number {
  const r = (TARGET_RANK[b.targetKind] ?? 0) - (TARGET_RANK[a.targetKind] ?? 0);
  if (r) return r;
  const pa = a.priority ?? Number.MAX_SAFE_INTEGER, pb = b.priority ?? Number.MAX_SAFE_INTEGER;
  if (pa !== pb) return pa - pb;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

export interface Ranked<A extends AssignmentLike> { assignment: A; won: boolean; why: string }
export interface Effective<A extends AssignmentLike> { policyId: string | null; excluded: boolean; winner: A | null; ranked: Ranked<A>[]; why: string }

/**
 * Which assignment governs one device, and why each other one lost. Most
 * specific first: endpoint > container > node > cluster > group > tag > site > customer; between two
 * groups or two tags the lower priority number wins, then the id. An
 * exclusion is an assignment like any other: the most specific wins, so a
 * device assigned on its own is patched even in an excluded group, and a
 * device excluded on its own is never patched by its customer's policy.
 */
export function effectiveAssignment<A extends AssignmentLike>(d: DeviceFacts, all: readonly A[]): Effective<A> {
  const ranked = all.filter((a) => applies(a, d)).sort(compareAssignments);
  const winner = ranked[0] ?? null;
  const out: Ranked<A>[] = ranked.map((a, i) => ({
    assignment: a, won: i === 0,
    why: i === 0 ? (a.mode === 'exclude' ? 'The most specific assignment, and it excludes this device.' : 'The most specific assignment that applies.')
      : TARGET_RANK[a.targetKind] !== TARGET_RANK[winner!.targetKind] ? `A ${winner!.targetKind} assignment is more specific than a ${a.targetKind} one.`
        : (a.priority ?? null) !== (winner!.priority ?? null) ? `Priority ${winner!.priority} comes before priority ${a.priority}.` : 'Same rank and priority: the earlier id wins.',
  }));
  if (!winner) return { policyId: null, excluded: false, winner: null, ranked: out, why: 'No maintenance policy is assigned to this device, its groups, tags, site or customer: nothing is scheduled.' };
  if (winner.mode === 'exclude') return { policyId: null, excluded: true, winner, ranked: out, why: `Excluded by its ${winner.targetKind} assignment: nothing is scheduled.` };
  return { policyId: winner.policyId, excluded: false, winner, ranked: out, why: `Assigned through its ${winner.targetKind}.` };
}

// ── Words ───────────────────────────────────────────────────────────────────

const WEEKDAY_WORD: Record<Weekday, string> = { sun: 'Sunday', mon: 'Monday', tue: 'Tuesday', wed: 'Wednesday', thu: 'Thursday', fri: 'Friday', sat: 'Saturday' };
export const PHASE_WORD: Record<Phase, string> = { scan: 'Scan', download: 'Download', install: 'Install', reboot: 'Reboot when required' };

/** A window in words: "Saturdays 22:00–02:00 (ends the next day)". */
export function describeWindow(w: LinuxWindow | null): string {
  if (!w) return 'Not scheduled';
  const crosses = hm(w.end)[0] * 60 + hm(w.end)[1] <= hm(w.start)[0] * 60 + hm(w.start)[1];
  const t = `${w.start}–${w.end}${crosses ? ' (ends the next day)' : ''}`;
  switch (w.kind) {
    case 'once': return `Once, on ${w.date}, ${t}`;
    case 'daily': return `Every day, ${t}`;
    case 'weekly': return `${w.days.map((d) => `${WEEKDAY_WORD[d]}s`).join(', ')}, ${t}`;
    case 'monthly_day': return `Day ${w.day} of each month, ${t}`;
    case 'monthly_weekday': return `The ${w.week} ${WEEKDAY_WORD[w.weekday]} of each month${w.week === 'fifth' ? ' (months without one are skipped)' : ''}, ${t}`;
    default: return 'An unrecognised window: never opens';
  }
}

/** An instant as the device's zone shows it: "Sat 2027-03-13 22:00 America/New_York". */
export function inZone(t: Date, tz: string): string {
  const l = localTime(t, tz);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${WEEKDAY_WORD[l.weekday].slice(0, 3)} ${l.y}-${p(l.m)}-${p(l.d)} ${p(l.hh)}:${p(l.mm)} ${tz}`;
}

/** The action each phase asks for, once a release that has it registers a dispatcher. */
export const ACTION_FOR: Record<Phase, string> = {
  scan: 'linux.packages.scan@1', download: 'linux.packages.download@1', install: 'linux.packages.install@1', reboot: 'linux.reboot@1',
};

/** The bandwidth limit in words, against what this device's package manager supports (the batch 11 contract). */
export function bandwidthWords(kbps: number | null, pm: string | null): string {
  if (kbps === null) return 'No bandwidth limit.';
  const lim = `${kbps} KB/s`;
  if (pm === 'apt') return `${lim} (APT Acquire::http::Dl-Limit).`;
  if (pm === 'dnf4' || pm === 'dnf5' || pm === 'yum') return `${lim} (DNF throttle).`;
  if (pm === 'zypper' || pm === 'apk') return `${lim}: not supported by this package manager. Downloads are not limited on this device.`;
  return `${lim}: whether this device's package manager supports a limit is not known until it is scanned.`;
}
