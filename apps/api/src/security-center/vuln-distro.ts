/**
 * Distribution advisories for Linux packages (0.157, sec.vuln-third-party-backports,
 * §149; the rules in words: docs/vulnerabilities.md, "Fixed by the distribution").
 *
 * Pure: two imports (./vulnerabilities and ./vuln-apps, both pure), no clock
 * (every time is epoch milliseconds passed in), no database, no network. The
 * unit test (scripts/unit-vuln-distro.mjs) runs exactly what the API runs.
 *
 * Why it exists: the third-party feed (0.148, vuln-apps.ts) asks the NVD about
 * a Linux package at its **upstream** version, with the epoch and the
 * distribution's revision left out. A distribution often fixes a CVE by
 * backporting the patch into the same upstream version (`3.0.2-0ubuntu1.15`
 * carries fixes `3.0.2` upstream does not), so the NVD's range lists the
 * package and the match stays "possible" although the installed build is
 * fixed. This module asks the distribution itself, through OSV.dev's query
 * API, with the **full** distribution version, and decides per CVE:
 *
 *   - `affected`  the distribution's own advisory names this CVE and says
 *                 this exact version is affected: the match **stays
 *                 possible**. It is never upgraded to exposed (only Windows
 *                 Update's answer is ever "exposed", vulnerabilities.ts);
 *   - `fixed`     the distribution's advisory names this CVE for this
 *                 package, records a fixed version, and OSV says this exact
 *                 version is not affected: the possible match is
 *                 **withdrawn**, shown as "Fixed by the distribution" with
 *                 the advisory id;
 *   - no verdict  anything else (the distribution does not name the CVE, the
 *                 answer was cut or refused, the package or release is not
 *                 one OSV knows, the feed is off or stale): the possible
 *                 match is **unchanged**. Unknown is never "not vulnerable".
 *
 * Only Debian, Ubuntu, AlmaLinux and Rocky Linux are asked (OSV_ECOSYSTEMS),
 * recognised from the computer's own os-release PRETTY_NAME (the stored
 * osCaption). Windows and macOS matches are never touched here.
 *
 * What a request carries is exactly an ecosystem, a package name and (for
 * one of the two queries) a version, each a closed charset: never a
 * computer, customer, hostname or count.
 */
import { CVE_RE } from './vulnerabilities';
import { appKey, appPlatform, APPS_PER_DEVICE_MAX, type AppExposure, type AppMatch, type AppState, type AppReason } from './vuln-apps';

export const DISTRO_VERSION = 1;

/** The OSV ecosystems asked, by family, in this order (0144's CHECK names the same forms). */
export const OSV_FAMILIES = ['Debian', 'Ubuntu', 'AlmaLinux', 'Rocky Linux'] as const;
export type OsvFamily = (typeof OSV_FAMILIES)[number];
/** An OSV ecosystem as asked: `Debian:12`, `Ubuntu:22.04:LTS` / `Ubuntu:23.10`, `AlmaLinux:9`, `Rocky Linux:9`. */
export const OSV_ECOSYSTEM_RE = /^(Debian:[0-9]{1,2}|Ubuntu:[0-9]{2}\.[0-9]{2}(:LTS)?|AlmaLinux:[0-9]{1,2}|Rocky Linux:[0-9]{1,2})$/;
/** A package name as asked: dpkg's and rpm's own characters, without the `:arch` qualifier. */
export const DISTRO_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$/;
/** A full distribution version as installed (dpkg: epoch, upstream, revision; rpm: version-release). */
export const DISTRO_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z.+~:^_-]{0,99}$/;
/** An advisory id as kept: `DEBIAN-CVE-2024-1234`, `DSA-5555-1`, `UBUNTU-CVE-…`, `USN-6543-1`, `ALSA-2024:1234`, `RLSA-2024:1234`, `CVE-…`. */
export const ADVISORY_RE = /^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9:._-]{1,48}$/;
/** The stored key, `ecosystem|name|version`: `|` is in none of the three charsets. */
export const DISTRO_SEP = '|';

/** At most this many packages are asked a pass (two requests each). */
export const OSV_MAX_PACKAGES = 100;
/** An answered package is asked again after a week; a refused one after a day; and at once when the NVD answered its product again since. */
export const OSV_REFRESH_MS = 7 * 24 * 3_600_000;
export const OSV_REFUSED_RETRY_MS = 24 * 3_600_000;
/** Advisories read from one answer, at most; an answer listing more is refused whole. */
export const OSV_RECORDS_MAX = 2_000;
/** Distinct packages kept from the inventories a pass, at most. */
export const OSV_CANDIDATES_MAX = 5_000;

export const DISTRO_VERDICTS = ['affected', 'fixed'] as const;
export type DistroVerdictState = (typeof DISTRO_VERDICTS)[number];

/**
 * The OSV ecosystem of a Linux computer, from its os-release PRETTY_NAME (the
 * inventory's osCaption), or null: not a release OSV is asked about here.
 * Point releases name their major release (`AlmaLinux 9.3` → `AlmaLinux:9`);
 * Ubuntu's LTS releases carry `:LTS`, as OSV names them.
 */
export function distroEcosystem(caption: unknown): string | null {
  if (typeof caption !== 'string') return null;
  const c = caption.trim().slice(0, 128);
  let m: RegExpExecArray | null;
  let eco: string | null = null;
  if ((m = /^Debian GNU\/Linux ([0-9]{1,2})\b/.exec(c))) eco = `Debian:${m[1]}`;
  // eslint-disable-next-line security/detect-unsafe-regex -- anchored, bounded digit runs, at most one optional group each, over 128 characters
  else if ((m = /^Ubuntu ([0-9]{2}\.[0-9]{2})(\.[0-9]{1,2})?( LTS)?\b/.exec(c))) eco = `Ubuntu:${m[1]}${m[3] ? ':LTS' : ''}`;
  // eslint-disable-next-line security/detect-unsafe-regex -- anchored, bounded digit runs, at most one optional group each, over 128 characters
  else if ((m = /^AlmaLinux ([0-9]{1,2})(\.[0-9]{1,2})?\b/.exec(c))) eco = `AlmaLinux:${m[1]}`;
  // eslint-disable-next-line security/detect-unsafe-regex -- anchored, bounded digit runs, at most one optional group each, over 128 characters
  else if ((m = /^Rocky Linux ([0-9]{1,2})(\.[0-9]{1,2})?\b/.exec(c))) eco = `Rocky Linux:${m[1]}`;
  return eco && OSV_ECOSYSTEM_RE.test(eco) ? eco : null;
}

export interface DistroPackage { ecosystem: string; name: string; version: string; key: string }

/** A package as asked: the name without `:arch`, the full installed version, each in its closed charset; null otherwise. */
export function distroPackage(ecosystem: string | null, rawName: unknown, rawVersion: unknown): DistroPackage | null {
  if (!ecosystem || !OSV_ECOSYSTEM_RE.test(ecosystem) || typeof rawName !== 'string' || typeof rawVersion !== 'string') return null;
  const name = rawName.trim().replace(/:[a-z0-9_]{1,16}$/i, '');
  const version = rawVersion.trim();
  if (!DISTRO_NAME_RE.test(name) || !DISTRO_VERSION_RE.test(version)) return null;
  return { ecosystem, name, version, key: [ecosystem, name, version].join(DISTRO_SEP) };
}

/** A stored key back into its parts, only when every part is well formed. */
export function parseDistroKey(key: unknown): DistroPackage | null {
  if (typeof key !== 'string' || key.length > 260) return null;
  const parts = key.split(DISTRO_SEP);
  if (parts.length !== 3) return null;
  const p = distroPackage(parts[0], parts[1], parts[2]);
  return p && p.key === key && p.name === parts[1] ? p : null;
}

/**
 * The exact body OSV.dev's `/v1/query` is sent: the package (ecosystem and
 * name) and, for the version query, the full version. Nothing else.
 */
export function osvQueryBody(p: DistroPackage, withVersion: boolean): string {
  const pkg = { ecosystem: p.ecosystem, name: p.name };
  return JSON.stringify(withVersion ? { package: pkg, version: p.version } : { package: pkg });
}

/**
 * The Linux packages behind each guessed product on one computer: for every
 * program the inventory lists, the product key (vuln-apps.ts appKey) and the
 * package as the distribution names it, the first one per product.
 */
export function distroPackagesOf(software: unknown, ecosystem: string | null): Map<string, DistroPackage> {
  const out = new Map<string, DistroPackage>();
  if (!ecosystem || !Array.isArray(software)) return out;
  for (const raw of software.slice(0, APPS_PER_DEVICE_MAX)) {
    const p = raw && typeof raw === 'object' ? raw as Record<string, unknown> : {};
    const k = appKey(p, 'linux');
    if (!k.ok || out.has(k.app.key)) continue;
    const d = distroPackage(ecosystem, p.name, p.version);
    if (d) out.set(k.app.key, d);
  }
  return out;
}

// ── OSV's answer ────────────────────────────────────────────────────────────

/** One advisory: its id, the CVEs it names (its id, aliases, upstream and related), and whether it records a fixed version for this package. */
export interface OsvRecord { id: string; cves: string[]; fixed: boolean }
export type OsvParsed = { ok: true; records: OsvRecord[]; complete: boolean; dropped: number } | { ok: false; code: 'BAD_FEED' };

const strings = (v: unknown, max: number): string[] => (Array.isArray(v) ? v.slice(0, max).filter((x): x is string => typeof x === 'string' && x.length <= 64) : []);

/**
 * One OSV `/v1/query` answer. OSV answers `{}` when nothing matches. Strict:
 * anything but an object, a `vulns` that is not a list or longer than
 * OSV_RECORDS_MAX, or a page token that is not a short string is refused
 * whole. A record whose id fails ADVISORY_RE is dropped and counted. A CVE
 * is read only where it passes CVE_RE. `fixed` is read only from an
 * `affected` entry naming exactly this ecosystem and package. `complete` is
 * false when OSV says there is another page: what is not on this one is
 * never read as "not listed".
 */
export function parseOsv(raw: unknown, asked: DistroPackage): OsvParsed {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, code: 'BAD_FEED' };
  const doc = raw as Record<string, unknown>;
  const list = doc.vulns === undefined ? [] : doc.vulns;
  const token = doc.next_page_token;
  if (!Array.isArray(list) || list.length > OSV_RECORDS_MAX) return { ok: false, code: 'BAD_FEED' };
  if (token !== undefined && (typeof token !== 'string' || token.length > 1024)) return { ok: false, code: 'BAD_FEED' };
  const records: OsvRecord[] = [];
  let dropped = 0;
  for (const it of list) {
    const v = it && typeof it === 'object' && !Array.isArray(it) ? it as Record<string, unknown> : null;
    if (!v || typeof v.id !== 'string' || !ADVISORY_RE.test(v.id)) { dropped++; continue; }
    const named = new Set<string>();
    const fromId = /(CVE-[0-9]{4}-[0-9]{4,7})$/.exec(v.id);
    if (fromId && CVE_RE.test(fromId[1])) named.add(fromId[1]);
    for (const c of [...strings(v.aliases, 50), ...strings(v.upstream, 50), ...strings(v.related, 50)]) if (CVE_RE.test(c)) named.add(c);
    const affected = Array.isArray(v.affected) ? v.affected.slice(0, 200) : [];
    const fixed = affected.some((a) => {
      const e = a && typeof a === 'object' ? a as Record<string, unknown> : null;
      const pkg = e && e.package && typeof e.package === 'object' ? e.package as Record<string, unknown> : null;
      if (!pkg || pkg.ecosystem !== asked.ecosystem || pkg.name !== asked.name || !Array.isArray(e!.ranges)) return false;
      return (e!.ranges as unknown[]).slice(0, 50).some((r) => {
        const events = r && typeof r === 'object' && Array.isArray((r as Record<string, unknown>).events) ? (r as Record<string, unknown>).events as unknown[] : [];
        return events.slice(0, 100).some((ev) => !!ev && typeof ev === 'object' && typeof (ev as Record<string, unknown>).fixed === 'string' && ((ev as Record<string, unknown>).fixed as string).length > 0);
      });
    });
    records.push({ id: v.id, cves: [...named].sort(), fixed });
  }
  return { ok: true, records, complete: token === undefined || token === '', dropped };
}

export interface DistroVerdict { cveId: string; state: DistroVerdictState; advisory: string }

/**
 * The distribution's word on each of a product's possible CVEs, from the two
 * answers: `affecting` (asked with the full version, so OSV compared it) and
 * `all` (asked without, every advisory for the package). In order:
 *   1. an affecting advisory names the CVE → `affected` (stays possible);
 *   2. the affecting answer is complete, and an advisory for this package
 *      names the CVE and records a fixed version → `fixed` (withdrawn);
 *   3. otherwise no verdict: the possible match is unchanged.
 * The advisory is the first id in order, so the same answers give the same verdicts.
 */
export function decideDistro(cves: readonly string[], affecting: Extract<OsvParsed, { ok: true }>, all: Extract<OsvParsed, { ok: true }>): DistroVerdict[] {
  const by = (recs: readonly OsvRecord[], c: string, need: (r: OsvRecord) => boolean) => recs.filter((r) => need(r) && r.cves.includes(c)).map((r) => r.id).sort()[0] ?? null;
  const out: DistroVerdict[] = [];
  for (const c of [...new Set(cves)].filter((x) => CVE_RE.test(x)).sort()) {
    const a = by(affecting.records, c, () => true);
    if (a) { out.push({ cveId: c, state: 'affected', advisory: a }); continue; }
    if (!affecting.complete) continue;
    const f = by(all.records, c, (r) => r.fixed);
    if (f) out.push({ cveId: c, state: 'fixed', advisory: f });
  }
  return out;
}

/** One stored distribution answer for a package. `ok` false is a refused answer: no verdict, asked again after a day. */
export interface DistroAnswer { ok: boolean; fetchedAt: number; verdicts: ReadonlyMap<string, { state: DistroVerdictState; advisory: string }> }

/**
 * The packages to ask OSV about this pass: well formed, once each, never
 * asked first, then the oldest; an answered one after OSV_REFRESH_MS, a
 * refused one after OSV_REFUSED_RETRY_MS, and any one whose product the NVD
 * answered again since (new CVEs to decide); at most OSV_MAX_PACKAGES.
 */
export function distroDue(
  cands: readonly { key: string; appFetchedAt: number }[],
  have: ReadonlyMap<string, { fetchedAt: number; ok: boolean }>,
  now: number,
): string[] {
  const seen = new Set<string>();
  const due: { key: string; at: number }[] = [];
  for (const c of cands) {
    if (!c || !parseDistroKey(c.key) || seen.has(c.key)) continue;
    seen.add(c.key);
    const h = have.get(c.key);
    if (!h) { due.push({ key: c.key, at: -1 }); continue; }
    if (now - h.fetchedAt >= (h.ok ? OSV_REFRESH_MS : OSV_REFUSED_RETRY_MS) || c.appFetchedAt > h.fetchedAt) due.push({ key: c.key, at: h.fetchedAt });
  }
  return due.sort((a, b) => a.at - b.at || a.key.localeCompare(b.key)).slice(0, OSV_MAX_PACKAGES).map((d) => d.key);
}

// ── One computer ────────────────────────────────────────────────────────────

/** Why the distribution's word was, or was not, applied to a device. */
export const DISTRO_STATES = ['applied', 'not_linux', 'feed_off', 'feed_not_fresh', 'unrecognised_release'] as const;
export type DistroState = (typeof DISTRO_STATES)[number];
export const DISTRO_STATE_LABEL: Readonly<Record<DistroState, string>> = {
  applied: 'Checked against the distribution\'s own advisories.',
  not_linux: 'Distribution advisories apply only to Linux packages.',
  feed_off: 'The distribution advisory feed is off, so a fix a distribution backported is not seen: every possible match stays as the NVD gave it.',
  feed_not_fresh: 'The distribution advisory feed has not been fetched in the last three days, so its answers are not used: every possible match stays as the NVD gave it.',
  unrecognised_release: 'This Linux release is not one the distribution advisory feed asks about (Debian, Ubuntu, AlmaLinux and Rocky Linux), so every possible match stays as the NVD gave it.',
};

export interface DistroCve { cve: string; advisory: string }
export interface DistroMatch extends AppMatch {
  /** The package as the distribution names it, when one was found for this product. */
  package: { name: string; version: string } | null;
  /** Whether the distribution answered for this package (a refused or missing answer is not an answer). */
  distroAnswered: boolean;
  /** CVEs the distribution says affect this exact version: still possible, never exposed. */
  distroAffected: DistroCve[];
  /** CVEs the distribution says are fixed in this version: withdrawn from `cves`. */
  distroFixed: DistroCve[];
}
export interface DistroExposure extends Omit<AppExposure, 'matches'> {
  matches: DistroMatch[];
  /** Products whose every possible CVE the distribution fixed: shown as "Fixed by the distribution", never as possible. */
  withdrawn: DistroMatch[];
  /** CVEs withdrawn on this device, across products. */
  fixedByDistribution: number;
  distro: { state: DistroState; ecosystem: string | null };
}

export interface DistroDeviceInput { platform: string | null; software: unknown; osCaption: unknown }

/**
 * The distribution's word applied to one computer's possible matches. Only a
 * Linux computer of a recognised release, with the feed fresh, is changed,
 * and only by a stored verdict: `fixed` withdraws that CVE (a product left
 * with none moves to `withdrawn`), `affected` is noted and stays possible.
 * Nothing is added and nothing becomes exposed. When every possible match
 * was withdrawn the state is decided again: Unknown (`not_yet_asked`) while
 * products are unanswered, and `none_found` only after that, never before.
 */
export function applyDistro(x: AppExposure, d: DistroDeviceInput, answers: ReadonlyMap<string, DistroAnswer>, feed: 'off' | 'empty' | 'fresh' | 'stale'): DistroExposure {
  const plain = (m: AppMatch): DistroMatch => ({ ...m, package: null, distroAnswered: false, distroAffected: [], distroFixed: [] });
  const keep = (state: DistroState, ecosystem: string | null): DistroExposure => ({ ...x, matches: x.matches.map(plain), withdrawn: [], fixedByDistribution: 0, distro: { state, ecosystem } });
  if (appPlatform(d.platform) !== 'linux') return keep('not_linux', null);
  if (feed === 'off') return keep('feed_off', null);
  if (feed !== 'fresh') return keep('feed_not_fresh', null);
  const ecosystem = distroEcosystem(d.osCaption);
  if (!ecosystem) return keep('unrecognised_release', null);
  const pkgs = distroPackagesOf(d.software, ecosystem);
  const matches: DistroMatch[] = [];
  const withdrawn: DistroMatch[] = [];
  let fixedByDistribution = 0;
  for (const m of x.matches) {
    const p = pkgs.get(m.key) ?? null;
    const ans = p ? answers.get(p.key) : undefined;
    if (!p || !ans || !ans.ok) { matches.push({ ...plain(m), package: p ? { name: p.name, version: p.version } : null }); continue; }
    const distroFixed: DistroCve[] = [];
    const distroAffected: DistroCve[] = [];
    const left: string[] = [];
    for (const c of m.cves) {
      const v = ans.verdicts.get(c);
      if (v?.state === 'fixed' && ADVISORY_RE.test(v.advisory)) { distroFixed.push({ cve: c, advisory: v.advisory }); continue; }
      if (v?.state === 'affected' && ADVISORY_RE.test(v.advisory)) distroAffected.push({ cve: c, advisory: v.advisory });
      left.push(c);
    }
    fixedByDistribution += distroFixed.length;
    const dm: DistroMatch = { ...m, cves: left, package: { name: p.name, version: p.version }, distroAnswered: true, distroAffected, distroFixed };
    if (left.length) matches.push(dm); else withdrawn.push(dm);
  }
  let state: AppState = x.state;
  let reason: AppReason | null = x.reason;
  if (x.state === 'possible' && !matches.length) {
    if (x.pending) { state = 'unknown'; reason = 'not_yet_asked'; } else { state = 'none_found'; reason = null; }
  }
  return { ...x, state, reason, matches, withdrawn, fixedByDistribution, distro: { state: 'applied', ecosystem } };
}

/** Said wherever the distribution's word is shown. */
export const DISTRO_STATEMENT =
  'For Debian, Ubuntu, AlmaLinux and Rocky Linux packages the distribution\'s own advisories are asked too, with the full installed version: a possible match the distribution says is fixed in that version (a backported fix) is withdrawn and shown as fixed by the distribution, with its advisory; one it says still affects that version stays possible and is never counted as exposed. With no answer, the feed off or its data stale, the match stays as the NVD gave it: no answer is never "not vulnerable".';

export interface WithdrawnRow { vendor: string; product: string; version: string; key: string; names: string[]; fixes: DistroCve[]; devices: number }

/**
 * Products the distribution fixed across devices, one row per product and
 * version: every CVE withdrawn on some device with its advisory, the most
 * devices first. A product here is never counted as possible on that device.
 */
export function tallyWithdrawn(xs: readonly DistroExposure[]): WithdrawnRow[] {
  const by = new Map<string, WithdrawnRow>();
  for (const x of xs) {
    for (const m of [...x.matches, ...x.withdrawn]) {
      if (!m.distroFixed.length) continue;
      const r = by.get(m.key) ?? { vendor: m.vendor, product: m.product, version: m.version, key: m.key, names: [], fixes: [], devices: 0 };
      r.devices++;
      for (const n of m.names) if (r.names.length < 3 && !r.names.includes(n)) r.names.push(n);
      for (const f of m.distroFixed) if (!r.fixes.some((g) => g.cve === f.cve)) r.fixes.push(f);
      by.set(m.key, r);
    }
  }
  for (const r of by.values()) r.fixes.sort((a, b) => b.cve.localeCompare(a.cve, 'en', { numeric: true }));
  return [...by.values()].sort((a, b) => b.devices - a.devices || b.fixes.length - a.fixes.length || a.key.localeCompare(b.key));
}
