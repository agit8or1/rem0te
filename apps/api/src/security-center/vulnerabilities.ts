/**
 * Vulnerability exposure (0.125, sec.vulnerabilities; design:
 * docs/security-center-design.md §3.9; the rules in words:
 * docs/vulnerabilities.md).
 *
 * Pure: no import, no clock (`now` is passed in, every time is epoch
 * milliseconds), no database, no network. The unit test
 * (scripts/unit-vulnerabilities.mjs) runs exactly what the API runs, and
 * §118 checks the purity.
 *
 * What "exposed" means here, and nothing more: a computer is exposed to a
 * CVE when an update Windows Update still offers it (a pending update in
 * its last scan) names that CVE (IUpdate.CveIDs, reported by agents from
 * 0.118). It is Microsoft's own statement about an update, matched by id,
 * never by product name. This is not a vulnerability scanner: a CVE that no
 * pending update names is not seen, and third-party software is not
 * assessed at all.
 *
 * The rules that matter most:
 *   - **Unknown is never zero.** A computer whose last scan is missing or
 *     stale (SCAN_STALE_MS, the patching pages' own 36 hours), or whose
 *     agent is older than 0.118 (it reports no CVE ids) or unknown, is
 *     `unknown`: counted apart, never as `none_reported` and never as
 *     exposed. Its last reported CVEs are kept as `unconfirmed`.
 *   - **None reported is not "not vulnerable".** A fresh scan from a
 *     current agent whose pending updates name no CVE is `none_reported`,
 *     and says only that.
 *   - **Ranking** is KEV first, then EPSS, then CVSS (when the NVD feed
 *     supplied one, 0.143), then how many computers are exposed, unconfirmed
 *     and matched by build. With no feed data it is by computers alone.
 *   - **A build match is labelled as one (0.143, sec.vuln-msrc-builds).** A
 *     Windows build that is missing a fix the Microsoft Security Update
 *     Guide lists for it (vuln-msrc.ts) is counted apart from Windows
 *     Update's exposure and never changes a decided scan's state.
 *   - **Feeds are parsed strictly.** A row that fails any check is dropped
 *     and counted, never repaired.
 */

export const VULNERABILITIES_VERSION = 1;

/** patching/references.ts CVE_RE, the same source (§118 compares them). */
export const CVE_RE = /^CVE-[0-9]{4}-[0-9]{4,7}$/;
/** The first agent whose scans carry IUpdate.CveIDs (§112). */
export const MIN_CVE_AGENT = '0.118.0';
/** patching/summary.ts STALE_AFTER_MS, the same value (§118 compares them): three missed 12-hour scans. */
export const SCAN_STALE_MS = 36 * 3_600_000;
/** Feed data older than this is stale: still shown, labelled with its age, never as current. */
export const FEED_STALE_MS = 72 * 3_600_000;
/** A successful fetch is repeated after a day; a failed one after an hour. */
export const FEED_REFRESH_MS = 24 * 3_600_000;
export const FEED_RETRY_MS = 3_600_000;

/**
 * 0.143 (sec.vuln-cvss, sec.vuln-msrc-builds): NVD for CVSS and the Microsoft Security Update Guide for build matching.
 * 0.148 (sec.vuln-third-party, §140): `apps`, the NVD asked about guessed third-party products (vuln-apps.ts), matches only ever possible.
 * 0.157 (sec.vuln-third-party-backports, §149): `osv`, OSV.dev asked for the distribution's own advisories on Linux packages (vuln-distro.ts).
 */
export const FEEDS = ['kev', 'epss', 'nvd', 'msrc', 'apps', 'osv'] as const;
export type Feed = (typeof FEEDS)[number];
export const FEED_LABEL: Readonly<Record<Feed, string>> = {
  kev: 'CISA Known Exploited Vulnerabilities',
  epss: 'FIRST Exploit Prediction Scoring System',
  nvd: 'NIST National Vulnerability Database (CVSS)',
  msrc: 'Microsoft Security Update Guide (Windows builds)',
  apps: 'NIST National Vulnerability Database (third-party applications)',
  osv: 'OSV.dev distribution advisories (Linux packages)',
};

export const DEVICE_STATES = ['exposed', 'none_reported', 'unknown', 'not_applicable'] as const;
export type DeviceState = (typeof DEVICE_STATES)[number];
export const UNKNOWN_REASONS = ['agent_version_unknown', 'agent_too_old', 'no_scan', 'stale_scan'] as const;
export type UnknownReason = (typeof UNKNOWN_REASONS)[number];

export const DEVICE_STATE_LABEL: Readonly<Record<DeviceState, string>> = {
  exposed: 'Exposed',
  none_reported: 'None reported',
  unknown: 'Unknown',
  not_applicable: 'Not assessed',
};
export const UNKNOWN_REASON_LABEL: Readonly<Record<UnknownReason, string>> = {
  agent_version_unknown: 'The agent has not reported its version.',
  agent_too_old: `The agent is older than ${MIN_CVE_AGENT}, which reports no CVE ids.`,
  no_scan: 'Windows Update has never been scanned on this device.',
  stale_scan: `The last Windows Update scan is older than ${SCAN_STALE_MS / 3_600_000} hours.`,
};

/** Said on every page and in every export: what exposed means, and what it does not. */
export const STATEMENT =
  'A device is exposed to a CVE when an update Windows Update still offers it names that CVE. This is Microsoft\'s statement about its own updates, not a vulnerability scan: CVEs no pending update names, and third-party software, are not seen. A device with no recent scan, or an agent older than 0.118, is Unknown and is never counted as not exposed. With the Microsoft Security Update Guide feed on, a Windows build missing a fix the guide lists for it is shown as a build match, counted apart, and never changes what a Windows Update scan decided. An accepted risk is still counted as exposed.';

// ── Small pure helpers ──────────────────────────────────────────────────────

/** Compare dotted versions numerically; -1, 0 or 1. */
export function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length, 3); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

const isWindows = (platform: string | null | undefined) => !!platform && /windows/i.test(platform);
const str = (v: unknown, max: number): string | null => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : null);

/** A YYYY-MM-DD that is a real calendar day, or null. No Date is made. */
export function cleanDay(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/.exec(v);
  if (!m) return null;
  const y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]);
  if (y < 1999 || y > 2200 || mo < 1 || mo > 12 || d < 1) return null;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  return d <= days ? v : null;
}

/** A probability in [0, 1], from the decimal string the feed sends (or a number), or null. */
export function cleanUnit(v: unknown): number | null {
  if (typeof v === 'string') {
    // Digits and at most one point, at most 16 characters; then the range. Never an exponent, sign or space.
    if (v.length > 16 || !/^[0-9]*\.?[0-9]*$/.test(v)) return null;
    const n = Number(v);
    return v !== '' && v !== '.' && Number.isFinite(n) && n >= 0 && n <= 1 ? n : null;
  }
  if (typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1) return v;
  return null;
}

// ── One computer ────────────────────────────────────────────────────────────

export interface DeviceInput {
  platform: string | null;
  agentVersion: string | null;
  /** EndpointInventory.updatesCheckedAt: the last successful scan's list (epoch ms). */
  scannedAt: number | null;
  /** EndpointInventory.pendingUpdates, as stored: [{ title, kb, severity, cves }]. */
  pendingUpdates: unknown;
}
export interface ExposureUpdate { title: string; kb: string | null; severity: string | null }
export interface DeviceCve { cve: string; updates: ExposureUpdate[] }
export interface DeviceExposure {
  state: DeviceState;
  reason: UnknownReason | null;
  scannedAt: number | null;
  /** Pending updates in the last scan, CVE-bearing or not. */
  pendingUpdates: number;
  /**
   * The CVEs the last scan's pending updates name: when `exposed`, and when
   * the scan is stale (`unknown`, `stale_scan`: unconfirmed, never counted as
   * exposure). Empty otherwise.
   */
  cves: DeviceCve[];
}

/** At most this many updates, and CVEs per update, are read from one stored scan (the server stores at most 100 and 20). */
export const MAX_UPDATES_READ = 100;
export const MAX_CVES_PER_UPDATE = 20;

/** The CVEs a stored pending-update list names, grouped by CVE, each well formed and once. */
export function cvesOf(pending: unknown): { cves: DeviceCve[]; updates: number } {
  if (!Array.isArray(pending)) return { cves: [], updates: 0 };
  const by = new Map<string, ExposureUpdate[]>();
  const list = pending.slice(0, MAX_UPDATES_READ);
  for (const raw of list) {
    if (!raw || typeof raw !== 'object') continue;
    const u = raw as Record<string, unknown>;
    if (!Array.isArray(u.cves)) continue;
    const upd: ExposureUpdate = { title: str(u.title, 300) ?? '', kb: str(u.kb, 32), severity: str(u.severity, 32) };
    const seen = new Set<string>();
    for (const c of u.cves.slice(0, MAX_CVES_PER_UPDATE)) {
      if (typeof c !== 'string' || !CVE_RE.test(c) || seen.has(c)) continue;
      seen.add(c);
      const l = by.get(c);
      if (l) l.push(upd); else by.set(c, [upd]);
    }
  }
  const cves = [...by.entries()].map(([cve, updates]) => ({ cve, updates })).sort((a, b) => a.cve.localeCompare(b.cve));
  return { cves, updates: list.length };
}

/**
 * One computer's exposure. Order: not Windows is not assessed; then the
 * agent (unknown version, older than MIN_CVE_AGENT); then the scan (none,
 * stale). Only a fresh scan from a current agent is decided, as exposed or
 * none reported.
 */
export function deviceExposure(d: DeviceInput, now: number): DeviceExposure {
  const { cves, updates } = cvesOf(d.pendingUpdates);
  // Only a decided scan's CVEs, or a stale one's (kept as unconfirmed), are carried: an agent that
  // reports no CVE ids, or a list with no scan time, says nothing about any CVE.
  const out = (state: DeviceState, reason: UnknownReason | null): DeviceExposure => ({
    state, reason, scannedAt: d.scannedAt, pendingUpdates: updates,
    cves: state === 'exposed' || reason === 'stale_scan' ? cves : [],
  });
  if (!isWindows(d.platform)) return { ...out('not_applicable', null), pendingUpdates: 0 };
  if (!d.agentVersion) return out('unknown', 'agent_version_unknown');
  if (compareVersions(d.agentVersion, MIN_CVE_AGENT) < 0) return out('unknown', 'agent_too_old');
  if (d.scannedAt === null || !Array.isArray(d.pendingUpdates)) return out('unknown', 'no_scan');
  if (now - d.scannedAt > SCAN_STALE_MS) return out('unknown', 'stale_scan');
  return out(cves.length ? 'exposed' : 'none_reported', null);
}

export interface DeviceSummary {
  devices: number;
  exposed: number;
  noneReported: number;
  unknown: number;
  notApplicable: number;
  unknownBy: Record<UnknownReason, number>;
}

/** Counts by state. Unknown is its own count: nothing is ever derived as "total minus exposed". */
export function summarise(list: readonly DeviceExposure[]): DeviceSummary {
  const s: DeviceSummary = {
    devices: list.length, exposed: 0, noneReported: 0, unknown: 0, notApplicable: 0,
    unknownBy: { agent_version_unknown: 0, agent_too_old: 0, no_scan: 0, stale_scan: 0 },
  };
  for (const d of list) {
    if (d.state === 'exposed') s.exposed++;
    else if (d.state === 'none_reported') s.noneReported++;
    else if (d.state === 'not_applicable') s.notApplicable++;
    else { s.unknown++; if (d.reason) s.unknownBy[d.reason]++; }
  }
  return s;
}

// ── Per CVE ─────────────────────────────────────────────────────────────────

export interface KevFacts { dateAdded: string; dueDate: string | null; ransomware: boolean }
export interface EpssFacts { score: number; percentile: number; scoreDate: string | null }
/** 0.143 (sec.vuln-cvss): the NVD's CVSS base score for a CVE: the score, its CVSS version and severity band. */
export interface CvssFacts { score: number; version: string; severity: string }
export interface CveFeedFacts { kev: KevFacts | null; epss: EpssFacts | null; cvss: CvssFacts | null }

export interface CveTally {
  cve: string;
  /** Computers whose fresh scan names it. */
  exposed: number;
  /** Computers whose last scan named it but is Unknown now (stale). Never counted as exposed, never as not. */
  unconfirmed: number;
  /** 0.143: computers whose Windows build is missing a fix the Security Update Guide lists for it. Counted apart. */
  buildMatched: number;
  kbs: string[];
}

/** 0.143: one computer's build match, as tallyCves needs it (vuln-msrc.ts BuildExposure has this shape). */
export interface BuildMatchFacts { state: string; cves: readonly { cve: string; kb: string | null }[] }

/**
 * Tally every CVE the computers' last scans name: exposed (decided) and
 * unconfirmed (unknown) apart; and (0.143) every CVE a build match names,
 * as buildMatched, apart from both.
 */
export function tallyCves(list: readonly DeviceExposure[], builds: readonly BuildMatchFacts[] = []): CveTally[] {
  const by = new Map<string, { exposed: number; unconfirmed: number; buildMatched: number; kbs: Set<string> }>();
  const get = (cve: string) => {
    let t = by.get(cve);
    if (!t) { t = { exposed: 0, unconfirmed: 0, buildMatched: 0, kbs: new Set() }; by.set(cve, t); }
    return t;
  };
  for (const d of list) {
    if (d.state !== 'exposed' && d.reason !== 'stale_scan') continue;
    for (const c of d.cves) {
      const t = get(c.cve);
      if (d.state === 'exposed') t.exposed++; else t.unconfirmed++;
      for (const u of c.updates) if (u.kb) t.kbs.add(u.kb);
    }
  }
  for (const b of builds) {
    if (b.state !== 'matched') continue;
    const seen = new Set<string>();
    for (const c of b.cves) {
      if (!CVE_RE.test(c.cve) || seen.has(c.cve)) continue;
      seen.add(c.cve);
      const t = get(c.cve);
      t.buildMatched++;
      if (c.kb) t.kbs.add(c.kb);
    }
  }
  return [...by.entries()].map(([cve, t]) => ({ cve, exposed: t.exposed, unconfirmed: t.unconfirmed, buildMatched: t.buildMatched, kbs: [...t.kbs].sort() }));
}

export type RankedCve = CveTally & CveFeedFacts;

/**
 * The ranking: a KEV entry first, then the higher EPSS score, then the
 * higher CVSS base score (0.143: from the NVD feed), then more computers
 * exposed, then more unconfirmed, then more matched by build, then the newer
 * id. A missing feed value sorts after any present one, so with every feed
 * off it is by computers alone.
 */
export function compareCves(a: RankedCve, b: RankedCve): number {
  const k = Number(!!b.kev) - Number(!!a.kev);
  if (k) return k;
  const desc = (x: number | null, y: number | null) => (x === null && y === null ? 0 : x === null ? 1 : y === null ? -1 : y - x);
  return desc(a.epss?.score ?? null, b.epss?.score ?? null)
    || desc(a.cvss?.score ?? null, b.cvss?.score ?? null)
    || b.exposed - a.exposed
    || b.unconfirmed - a.unconfirmed
    || b.buildMatched - a.buildMatched
    || b.cve.localeCompare(a.cve, 'en', { numeric: true });
}

export function rankCves(rows: readonly RankedCve[]): RankedCve[] {
  return [...rows].sort(compareCves);
}

// ── Feeds ───────────────────────────────────────────────────────────────────

export type FeedState = 'off' | 'empty' | 'fresh' | 'stale';
export const FEED_STATE_LABEL: Readonly<Record<FeedState, string>> = {
  off: 'Off', empty: 'On, not fetched yet', fresh: 'Current', stale: 'Stale',
};

/** A feed's data: off (not used at all), on with nothing fetched, fresh, or stale (shown with its age). */
export function feedState(f: { enabled: boolean; lastSuccessAt: number | null }, now: number): FeedState {
  if (!f.enabled) return 'off';
  if (f.lastSuccessAt === null) return 'empty';
  return now - f.lastSuccessAt > FEED_STALE_MS ? 'stale' : 'fresh';
}

/** Whether the sweep should fetch this feed now: enabled, and never tried, or due after a success or a failure. */
export function feedDue(f: { enabled: boolean; lastAttemptAt: number | null; lastResult: string | null }, now: number): boolean {
  if (!f.enabled) return false;
  if (f.lastAttemptAt === null) return true;
  return now - f.lastAttemptAt >= (f.lastResult === 'OK' ? FEED_REFRESH_MS : FEED_RETRY_MS);
}

export interface KevRow { cveId: string; dateAdded: string; dueDate: string; ransomware: boolean }
export interface EpssRow { cveId: string; score: number; percentile: number; scoreDate: string | null }
export type Parsed<T> = { ok: true; rows: T[]; dropped: number; version: string | null } | { ok: false; code: 'BAD_FEED' };

/** The KEV catalogue holds about 1,500 entries; anything near this is not it. */
export const KEV_MAX_ROWS = 20_000;
const VERSION_RE = /^[0-9A-Za-z.:_-]{1,40}$/;

/**
 * The CISA KEV JSON (`{ catalogVersion, vulnerabilities: [{ cveID,
 * dateAdded, dueDate, knownRansomwareCampaignUse, … }] }`). Only four fields
 * are kept. A row is dropped unless its id passes CVE_RE, both dates are
 * real days and the ransomware field is exactly "Known" or "Unknown"; a
 * second row for the same id is dropped. A document of the wrong shape, too
 * many rows or no valid row at all is refused whole.
 */
export function parseKev(raw: unknown): Parsed<KevRow> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, code: 'BAD_FEED' };
  const doc = raw as Record<string, unknown>;
  const list = doc.vulnerabilities;
  if (!Array.isArray(list) || list.length > KEV_MAX_ROWS) return { ok: false, code: 'BAD_FEED' };
  const rows: KevRow[] = [];
  const seen = new Set<string>();
  let dropped = 0;
  for (const r of list) {
    const o = r && typeof r === 'object' ? r as Record<string, unknown> : null;
    const cveId = o && typeof o.cveID === 'string' && CVE_RE.test(o.cveID) ? o.cveID : null;
    const dateAdded = o ? cleanDay(o.dateAdded) : null;
    const dueDate = o ? cleanDay(o.dueDate) : null;
    const rw = o?.knownRansomwareCampaignUse;
    if (!cveId || !dateAdded || !dueDate || (rw !== 'Known' && rw !== 'Unknown') || seen.has(cveId)) { dropped++; continue; }
    seen.add(cveId);
    rows.push({ cveId, dateAdded, dueDate, ransomware: rw === 'Known' });
  }
  if (!rows.length) return { ok: false, code: 'BAD_FEED' };
  const v = doc.catalogVersion;
  return { ok: true, rows, dropped, version: typeof v === 'string' && VERSION_RE.test(v) ? v : null };
}

/**
 * One FIRST EPSS API answer (`{ status: "OK", data: [{ cve, epss,
 * percentile, date }] }`). A row is dropped unless its id passes CVE_RE and
 * was asked for, both numbers are in [0, 1] and the date (when present) is a
 * real day; a second row for an id is dropped.
 */
export function parseEpss(raw: unknown, asked: ReadonlySet<string>): Parsed<EpssRow> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, code: 'BAD_FEED' };
  const doc = raw as Record<string, unknown>;
  if (doc.status !== 'OK' || !Array.isArray(doc.data) || doc.data.length > asked.size + 50) return { ok: false, code: 'BAD_FEED' };
  const rows: EpssRow[] = [];
  const seen = new Set<string>();
  let dropped = 0;
  for (const r of doc.data) {
    const o = r && typeof r === 'object' ? r as Record<string, unknown> : null;
    const cveId = o && typeof o.cve === 'string' && CVE_RE.test(o.cve) && asked.has(o.cve) ? o.cve : null;
    const score = o ? cleanUnit(o.epss) : null;
    const percentile = o ? cleanUnit(o.percentile) : null;
    const scoreDate = o && o.date !== undefined ? cleanDay(o.date) : null;
    if (!cveId || score === null || percentile === null || (o!.date !== undefined && scoreDate === null) || seen.has(cveId)) { dropped++; continue; }
    seen.add(cveId);
    rows.push({ cveId, score, percentile, scoreDate });
  }
  const v = doc.version;
  return { ok: true, rows, dropped, version: typeof v === 'string' && VERSION_RE.test(v) ? v : null };
}

/** EPSS is asked by id, this many to a request, at most this many requests a pass. */
export const EPSS_BATCH = 35;
export const EPSS_MAX_REQUESTS = 40;

/** The ids to ask EPSS about, in batches: well formed, once each, in the order given, at most EPSS_BATCH × EPSS_MAX_REQUESTS. */
export function epssBatches(cves: readonly string[]): string[][] {
  const ids: string[] = [];
  const seen = new Set<string>();
  for (const c of cves) {
    if (ids.length >= EPSS_BATCH * EPSS_MAX_REQUESTS) break;
    if (typeof c === 'string' && CVE_RE.test(c) && !seen.has(c)) { seen.add(c); ids.push(c); }
  }
  const out: string[][] = [];
  for (let i = 0; i < ids.length; i += EPSS_BATCH) out.push(ids.slice(i, i + EPSS_BATCH));
  return out;
}

export const vulnFeedSweepEnabled = (env: Record<string, string | undefined>) => env.VULN_FEED_SWEEP !== 'off';
