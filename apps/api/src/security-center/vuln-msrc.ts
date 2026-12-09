/**
 * Matching Windows builds against the Microsoft Security Update Guide
 * (0.143, sec.vuln-msrc-builds, §135; docs/vulnerabilities.md).
 *
 * Pure: one import (./vulnerabilities, itself import-free), no clock (every
 * time is epoch milliseconds passed in), no database, no network.
 *
 * The guide publishes one CVRF document a month. For every Windows CVE it
 * names, each "Vendor Fix" remediation lists the products it applies to and
 * the build that fixes them (FixedBuild, e.g. 10.0.22631.3007). Kept from a
 * document, and nothing more: the CVE id, the build number (22631), client
 * or server, the first revision that has the fix (3007) and the update's KB.
 *
 * A computer is a **build match** for a CVE when its Windows build number
 * and family (client or server) have a row and its revision (the UBR the
 * agent reports from 0.143) is below that row's fixed revision. That is a
 * statement about the build, not a scan, and it is labelled as one:
 *
 *   - it is counted apart from Windows Update's exposure and **never
 *     changes what a decided Windows Update scan says** (vulnerabilities.ts
 *     deviceExposure is not read here and not changed by this);
 *   - **unknown is never "no match"**: the feed off or not fresh, no agent
 *     version, an agent before MIN_REVISION_AGENT, no build or revision,
 *     an inventory older than BUILD_STALE_MS, or a build the stored
 *     documents do not cover is `unknown` with its reason;
 *   - `no_match` says only that no stored document lists a fix this build
 *     is missing, never that the computer is not vulnerable.
 */
import { CVE_RE, compareVersions } from './vulnerabilities';

/** The newest monthly documents kept. A build missing older fixes still matches the newer ones. */
export const MSRC_MONTHS = 6;
/** The first agent whose inventory carries the Windows revision (UBR). */
export const MIN_REVISION_AGENT = '0.143.0';
/** The inventory is collected every six hours; older than this, the build is not trusted. */
export const BUILD_STALE_MS = 36 * 3_600_000;
/** Bounds on one document. A real month is a few hundred CVEs and a few thousand rows. */
export const MSRC_MAX_VULNS = 5_000;
export const MSRC_MAX_ROWS = 50_000;

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'] as const;
/** A monthly document id, as the guide names them (2024-Jan). The URL is built from it, never taken from the answer. */
export const MSRC_DOC_RE = /^(20[1-9][0-9])-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/;
/** A Windows FixedBuild: 10.0.<build>.<revision> (6.x for the older servers). */
export const FIXED_BUILD_RE = /^(?:10\.0|6\.[0-3])\.([0-9]{4,5})\.([0-9]{1,6})$/;
/** A Windows product name in the guide's product tree. */
export const WINDOWS_PRODUCT_RE = /^Windows (Server|10|11|RT|8\.1|7)\b/;
const KB_DIGITS_RE = /^[0-9]{6,8}$/;
// eslint-disable-next-line security/detect-unsafe-regex -- anchored, bounded, one optional group starting with a literal dot the digit class excludes
const ISO_RE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,7})?Z$/;

export const FAMILIES = ['client', 'server'] as const;
export type Family = (typeof FAMILIES)[number];

/** client or server from a product or OS name; null when there is none. */
export function familyOf(name: string | null | undefined): Family | null {
  if (typeof name !== 'string' || !name.trim()) return null;
  return /\bServer\b/i.test(name) ? 'server' : 'client';
}

/** An ISO time with a Z as epoch ms (no Date made), or null. */
export function isoMs(v: unknown): number | null {
  if (typeof v !== 'string') return null;
  const m = ISO_RE.exec(v);
  if (!m) return null;
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return null;
  return Date.UTC(y, mo - 1, d, h, mi, s);
}

/** A document id's month as a sortable number (2024-Jan → 2024 * 12). */
export function docOrder(id: string): number {
  const m = MSRC_DOC_RE.exec(id);
  return m ? Number(m[1]) * 12 + MONTHS.indexOf(m[2] as (typeof MONTHS)[number]) : -1;
}

export interface MsrcDocRef { id: string; releasedAt: number }
export type UpdatesParsed = { ok: true; docs: MsrcDocRef[]; dropped: number } | { ok: false; code: 'BAD_FEED' };

/**
 * The guide's list of monthly documents (`{ value: [{ ID, CurrentReleaseDate, … }] }`).
 * Only the id and its current release time are kept; a row whose id is not
 * a monthly id or whose time is not an ISO time is dropped and counted. The
 * newest MSRC_MONTHS are returned, newest first.
 */
export function parseMsrcUpdates(raw: unknown): UpdatesParsed {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, code: 'BAD_FEED' };
  const list = (raw as Record<string, unknown>).value;
  if (!Array.isArray(list) || list.length > 2_000) return { ok: false, code: 'BAD_FEED' };
  const docs: MsrcDocRef[] = [];
  const seen = new Set<string>();
  let dropped = 0;
  for (const r of list) {
    const o = r && typeof r === 'object' ? r as Record<string, unknown> : null;
    const id = o && typeof o.ID === 'string' && MSRC_DOC_RE.test(o.ID) ? o.ID : null;
    const at = o ? isoMs(o.CurrentReleaseDate) : null;
    if (!id || at === null || seen.has(id)) { dropped++; continue; }
    seen.add(id);
    docs.push({ id, releasedAt: at });
  }
  if (!docs.length) return { ok: false, code: 'BAD_FEED' };
  docs.sort((a, b) => docOrder(b.id) - docOrder(a.id));
  return { ok: true, docs: docs.slice(0, MSRC_MONTHS), dropped };
}

export interface MsrcRow { cveId: string; build: string; family: Family; fixedRevision: number; kb: string | null }
export type DocParsed = { ok: true; rows: MsrcRow[]; dropped: number; cves: number } | { ok: false; code: 'BAD_FEED' };

/**
 * One monthly CVRF document. Kept: for each CVE that passes CVE_RE, each
 * Vendor Fix (Type 2) remediation's FixedBuild on the Windows products it
 * names, as (CVE, build, family) with the lowest fixed revision and its KB.
 * Dropped and counted: a CVE id that fails CVE_RE, and a fix on a Windows
 * product whose FixedBuild is not a Windows build. A remediation with no
 * FixedBuild, or on another product (Office, Edge), is not a Windows build
 * and is skipped. A document of the wrong shape, too large, or with no
 * Windows row at all is refused whole.
 */
export function parseMsrcDoc(raw: unknown): DocParsed {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, code: 'BAD_FEED' };
  const doc = raw as Record<string, unknown>;
  const tree = doc.ProductTree && typeof doc.ProductTree === 'object' ? doc.ProductTree as Record<string, unknown> : null;
  const names = tree && Array.isArray(tree.FullProductName) ? tree.FullProductName : null;
  const vulns = doc.Vulnerability;
  if (!names || names.length > 20_000 || !Array.isArray(vulns) || vulns.length > MSRC_MAX_VULNS) return { ok: false, code: 'BAD_FEED' };
  const windows = new Map<string, Family>();
  for (const p of names) {
    const o = p && typeof p === 'object' ? p as Record<string, unknown> : null;
    if (o && typeof o.ProductID === 'string' && o.ProductID.length <= 20 && typeof o.Value === 'string' && o.Value.length <= 200 && WINDOWS_PRODUCT_RE.test(o.Value)) {
      windows.set(o.ProductID, familyOf(o.Value)!);
    }
  }
  const best = new Map<string, MsrcRow>();
  let dropped = 0;
  const cves = new Set<string>();
  for (const v of vulns) {
    const o = v && typeof v === 'object' ? v as Record<string, unknown> : null;
    if (!o || typeof o.CVE !== 'string' || !CVE_RE.test(o.CVE)) { dropped++; continue; }
    const rems = Array.isArray(o.Remediations) ? o.Remediations.slice(0, 2_000) : [];
    for (const r of rems) {
      const x = r && typeof r === 'object' ? r as Record<string, unknown> : null;
      if (!x || x.Type !== 2 || x.FixedBuild === undefined || x.FixedBuild === null || !Array.isArray(x.ProductID)) continue;
      const fams = new Set<Family>();
      for (const pid of x.ProductID.slice(0, 500)) { const f = typeof pid === 'string' ? windows.get(pid) : undefined; if (f) fams.add(f); }
      if (!fams.size) continue;
      const m = typeof x.FixedBuild === 'string' ? FIXED_BUILD_RE.exec(x.FixedBuild) : null;
      if (!m) { dropped++; continue; }
      const desc = x.Description && typeof x.Description === 'object' ? (x.Description as Record<string, unknown>).Value : null;
      const kb = typeof desc === 'string' && KB_DIGITS_RE.test(desc) ? `KB${desc}` : null;
      const build = String(Number(m[1]));
      const fixedRevision = Number(m[2]);
      for (const family of fams) {
        const key = `${o.CVE}|${build}|${family}`;
        const cur = best.get(key);
        if (!cur || fixedRevision < cur.fixedRevision) best.set(key, { cveId: o.CVE, build, family, fixedRevision, kb });
      }
      cves.add(o.CVE);
    }
    if (best.size > MSRC_MAX_ROWS) return { ok: false, code: 'BAD_FEED' };
  }
  if (!best.size) return { ok: false, code: 'BAD_FEED' };
  const rows = [...best.values()].sort((a, b) => a.cveId.localeCompare(b.cveId) || a.build.localeCompare(b.build) || a.family.localeCompare(b.family));
  return { ok: true, rows, dropped, cves: cves.size };
}

// ── One computer ────────────────────────────────────────────────────────────

export const BUILD_STATES = ['matched', 'no_match', 'unknown', 'not_applicable'] as const;
export type BuildState = (typeof BUILD_STATES)[number];
export const BUILD_UNKNOWN_REASONS = ['feed_off', 'feed_not_fresh', 'agent_version_unknown', 'agent_too_old', 'no_build', 'stale_inventory', 'build_not_in_guide'] as const;
export type BuildUnknownReason = (typeof BUILD_UNKNOWN_REASONS)[number];

export const BUILD_STATE_LABEL: Readonly<Record<BuildState, string>> = {
  matched: 'Build match',
  no_match: 'No missing fix found',
  unknown: 'Unknown',
  not_applicable: 'Not assessed',
};
export const BUILD_REASON_LABEL: Readonly<Record<BuildUnknownReason, string>> = {
  feed_off: 'The Microsoft Security Update Guide feed is off.',
  feed_not_fresh: 'The Microsoft Security Update Guide data is not current (never fetched, or older than three days).',
  agent_version_unknown: 'The agent has not reported its version.',
  agent_too_old: `The agent is older than ${MIN_REVISION_AGENT}, which reports no Windows revision.`,
  no_build: 'The device has not reported its Windows build and revision.',
  stale_inventory: `The device's inventory is older than ${BUILD_STALE_MS / 3_600_000} hours.`,
  build_not_in_guide: 'The stored Security Update Guide months list no fix for this Windows build.',
};

export interface BuildInput {
  platform: string | null;
  agentVersion: string | null;
  osCaption: string | null;
  osBuild: string | null;
  osRevision: number | null;
  /** When the inventory carrying the build was collected (epoch ms). */
  inventoryAt: number | null;
}
export interface BuildCve { cve: string; kb: string | null; fixedRevision: number }
export interface BuildExposure {
  state: BuildState;
  reason: BuildUnknownReason | null;
  build: string | null;
  revision: number | null;
  family: Family | null;
  /** The CVEs whose fix this build is missing; only when `matched`. */
  cves: BuildCve[];
}

const isWindows = (platform: string | null | undefined) => !!platform && /windows/i.test(platform);
/** A Windows build number as the inventory stores it (22631), or null. */
export function cleanBuild(v: unknown): string | null {
  return typeof v === 'string' && /^[0-9]{4,5}$/.test(v.trim()) ? String(Number(v.trim())) : null;
}

/**
 * One computer's build match. Order: not Windows is not assessed; then the
 * feed (off, not fresh); then the agent (unknown version, older than
 * MIN_REVISION_AGENT); then the build (none, stale); then the guide's
 * coverage. Only a covered, fresh build is decided, as matched or no match.
 * `rows` are the stored rows for this build (any family); `feed` is the msrc
 * feed's state.
 */
export function buildExposure(d: BuildInput, rows: readonly MsrcRow[], feed: 'off' | 'empty' | 'fresh' | 'stale', now: number): BuildExposure {
  const build = cleanBuild(d.osBuild);
  const revision = typeof d.osRevision === 'number' && Number.isInteger(d.osRevision) && d.osRevision >= 0 && d.osRevision <= 999_999 ? d.osRevision : null;
  const family = familyOf(d.osCaption);
  const out = (state: BuildState, reason: BuildUnknownReason | null, cves: BuildCve[] = []): BuildExposure => ({ state, reason, build, revision, family, cves });
  if (!isWindows(d.platform)) return out('not_applicable', null);
  if (feed === 'off') return out('unknown', 'feed_off');
  if (feed !== 'fresh') return out('unknown', 'feed_not_fresh');
  if (!d.agentVersion) return out('unknown', 'agent_version_unknown');
  if (compareVersions(d.agentVersion, MIN_REVISION_AGENT) < 0) return out('unknown', 'agent_too_old');
  if (build === null || revision === null || family === null || d.inventoryAt === null) return out('unknown', 'no_build');
  if (now - d.inventoryAt > BUILD_STALE_MS) return out('unknown', 'stale_inventory');
  const mine = rows.filter((r) => r.build === build && r.family === family && CVE_RE.test(r.cveId));
  if (!mine.length) return out('unknown', 'build_not_in_guide');
  const by = new Map<string, BuildCve>();
  for (const r of mine) {
    if (revision >= r.fixedRevision) continue;
    const cur = by.get(r.cveId);
    if (!cur || r.fixedRevision < cur.fixedRevision) by.set(r.cveId, { cve: r.cveId, kb: r.kb, fixedRevision: r.fixedRevision });
  }
  const cves = [...by.values()].sort((a, b) => a.cve.localeCompare(b.cve));
  return cves.length ? out('matched', null, cves) : out('no_match', null);
}

export interface BuildSummary {
  devices: number; matched: number; noMatch: number; unknown: number; notApplicable: number;
  unknownBy: Record<BuildUnknownReason, number>;
}
/** Counts by build state. Unknown is its own count. */
export function summariseBuilds(list: readonly BuildExposure[]): BuildSummary {
  const s: BuildSummary = {
    devices: list.length, matched: 0, noMatch: 0, unknown: 0, notApplicable: 0,
    unknownBy: Object.fromEntries(BUILD_UNKNOWN_REASONS.map((r) => [r, 0])) as Record<BuildUnknownReason, number>,
  };
  for (const b of list) {
    if (b.state === 'matched') s.matched++;
    else if (b.state === 'no_match') s.noMatch++;
    else if (b.state === 'not_applicable') s.notApplicable++;
    else { s.unknown++; if (b.reason) s.unknownBy[b.reason]++; }
  }
  return s;
}
