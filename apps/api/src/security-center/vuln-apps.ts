/**
 * Possible CVEs for third-party applications (0.148, sec.vuln-third-party,
 * §140; the rules in words: docs/vulnerabilities.md, "Third-party
 * applications").
 *
 * Pure: one import (./vulnerabilities, itself import-free), no clock (every
 * time is epoch milliseconds passed in), no database, no network. The unit
 * test (scripts/unit-vuln-apps.mjs) runs exactly what the API runs.
 *
 * What it does, and nothing more: it turns a program in a computer's stored
 * software inventory (0.29 on Windows, 0.119 on Linux and macOS: a name, a
 * version and a publisher) into a guessed CPE product — a vendor, a product
 * and a numeric version — and asks the NVD which CVEs list that product at
 * that version. Every step of the guess is a heuristic, so a CVE found this
 * way is only ever **possible**:
 *
 *   - the vendor and product are guessed from a display name and a
 *     publisher, which the NVD's dictionary does not use, so a CVE may be
 *     about another product of the same name, and a real one may be missed;
 *   - a Linux distribution often fixes a CVE without changing the upstream
 *     version (a backport), so its package can be listed and not vulnerable;
 *   - nothing is read from the program itself (no hash, no file, no
 *     configuration).
 *
 * A possible match is never "exposed" (Windows Update's own answer,
 * vulnerabilities.ts), never a build match, never counted in a score and
 * never a KEV exposure. **Unknown is never "not vulnerable"**: a device whose
 * inventory is missing or stale, whose programs have not all been asked about
 * yet, or for which the feed is off or not fresh, is `unknown` with its
 * reason; `none_found` says only that no possible match was found for the
 * programs that could be named.
 *
 * Programs published by Microsoft are left to Windows Update (and the
 * Security Update Guide feed): they are never asked about here.
 */
import { CVE_RE, compareVersions, type FeedState } from './vulnerabilities';

export const APPS_VERSION = 1;

/** A CPE vendor or product as asked: lower-case letters, digits, `_`, `.` and `-`, 1–64 characters. */
export const APP_NAME_RE = /^[a-z0-9][a-z0-9_.-]{0,63}$/;
/** A numeric dotted version, at most six parts: the only kind the NVD's ranges can be compared against here. */
// eslint-disable-next-line security/detect-unsafe-regex -- anchored, bounded repetitions of a literal dot and digits
export const APP_VERSION_RE = /^[0-9]{1,9}(\.[0-9]{1,9}){0,5}$/;
/** The stored query key, `vendor:product:version`, each part as above. */
// eslint-disable-next-line security/detect-unsafe-regex -- anchored, bounded, each part separated by a literal colon the parts exclude
export const APP_KEY_RE = /^[a-z0-9][a-z0-9_.-]{0,63}:[a-z0-9][a-z0-9_.-]{0,63}:[0-9]{1,9}(\.[0-9]{1,9}){0,5}$/;

/** At most this many products are asked a pass without an NVD API key (about five and a half minutes at its public rate)... */
export const APPS_MAX_REQUESTS = 50;
/** ...and with one (about six minutes at its keyed rate). */
export const APPS_KEYED_MAX_REQUESTS = 500;
/** An answered product is asked again after a week; one whose answer was refused (malformed, too large), after a day. */
export const APPS_REFRESH_MS = 7 * 24 * 3_600_000;
export const APPS_REFUSED_RETRY_MS = 24 * 3_600_000;
/** CVEs asked of the NVD per product (`resultsPerPage`), and kept per product. */
export const APPS_PAGE = 100;
/** Inventory rows read a pass, and distinct products kept from them, at most. */
export const APPS_CANDIDATE_ROWS_MAX = 50_000;
export const APPS_KEYS_MAX = 5_000;
/** Programs read from one stored inventory (the server keeps at most 500). */
export const APPS_PER_DEVICE_MAX = 500;
/** A software inventory older than this is stale: three missed six-hourly passes and more. */
export const APPS_INVENTORY_STALE_MS = 36 * 3_600_000;

export const APP_PLATFORMS = ['windows', 'linux', 'macos'] as const;
export type AppPlatform = (typeof APP_PLATFORMS)[number];

/** The platform family of an endpoint's platform string, or null (not assessed). */
export function appPlatform(platform: string | null | undefined): AppPlatform | null {
  if (!platform) return null;
  if (/windows/i.test(platform)) return 'windows';
  if (/mac|darwin|os x/i.test(platform)) return 'macos';
  if (/linux|ubuntu|debian|centos|rhel|fedora|rocky|alma|suse/i.test(platform)) return 'linux';
  return null;
}

export interface AppKey { vendor: string; product: string; version: string; key: string }
export type AppKeyResult = { ok: true; app: AppKey } | { ok: false; why: AppSkip };
/** Why a program is not asked about: Microsoft's (Windows Update's), no numeric version, or no usable name. */
export const APP_SKIPS = ['microsoft', 'no_version', 'unrecognised'] as const;
export type AppSkip = (typeof APP_SKIPS)[number];

/** Words that say nothing about which product it is. */
const NAME_NOISE = new Set([
  'x64', 'x86', 'x86_64', 'amd64', 'arm64', 'aarch64', 'ia32', 'win64', 'win32', '64-bit', '32-bit', '64bit', '32bit', 'bit',
  'en-us', 'en-gb', 'en', 'us', 'version', 'edition', 'for', 'windows', 'the', 'and', 'machine-wide', 'installer', 'setup', 'x64-based', 'x86-based',
]);
/** Corporate words a publisher carries that are not the vendor. */
const PUBLISHER_NOISE = new Set([
  'inc', 'llc', 'ltd', 'limited', 'corporation', 'corp', 'co', 'company', 'gmbh', 'ag', 'sa', 'sas', 'srl', 'bv', 'nv', 'oy', 'ab', 'as', 'pty', 'plc', 'kg',
  'the', 'software', 'technologies', 'technology', 'foundation', 'project', 'group', 'systems', 'labs', 'team', 'international', 'holdings',
  'contributors', 'developers', 'community', 'and', 'of', 'by',
]);

function words(s: string): string[] {
  return s.toLowerCase()
    .replace(/\([^)]{0,80}\)|\[[^\]]{0,80}\]/g, ' ')
    .replace(/[^a-z0-9._-]+/g, ' ')
    .split(' ')
    .map((w) => w.replace(/^[._-]+|[._-]+$/g, ''))
    .filter((w) => w.length > 0);
}

/**
 * The numeric version the NVD's ranges are compared with. On Linux an epoch
 * (`1:`) and the distribution's revision (after `-`, `+` or `~`) are left
 * out, so a backported fix is not seen (one reason a match is only
 * possible). Letters and anything after the numeric part are left out.
 */
export function appVersion(raw: unknown, platform: AppPlatform): string | null {
  if (typeof raw !== 'string') return null;
  let v = raw.trim().toLowerCase().slice(0, 64);
  if (platform === 'linux') v = v.replace(/^[0-9]{1,4}:/, '').split(/[-+~]/)[0];
  // The leading dotted digits, read part by part (no nested quantifier): at
  // most six parts of at most nine digits; a longer first part is no version.
  const head = (/^v?([0-9.]{1,64})/.exec(v) ?? [])[1];
  if (!head) return null;
  const parts: string[] = [];
  for (const p of head.split('.')) {
    if (!p || p.length > 9 || parts.length === 6) break;
    parts.push(p);
  }
  const out = parts.join('.');
  return parts.length && APP_VERSION_RE.test(out) ? out : null;
}

/**
 * One program's guessed CPE product. Windows: the vendor is the first word
 * of the publisher that is not a corporate word (Microsoft's programs are
 * skipped); the product is the display name without bracketed text,
 * versions, architectures and locales, with the vendor's word dropped from
 * its front. Linux and macOS: the package or bundle name, and the vendor is
 * the product (a Linux package's publisher is its packager, and a bundle
 * names none). Anything that does not fit APP_NAME_RE / APP_VERSION_RE is
 * not asked about.
 */
export function appKey(program: { name?: unknown; version?: unknown; publisher?: unknown }, platform: AppPlatform): AppKeyResult {
  const name = typeof program.name === 'string' ? program.name.slice(0, 200) : '';
  const publisher = typeof program.publisher === 'string' ? program.publisher.slice(0, 128) : '';
  if (platform === 'windows' && (/\bmicrosoft\b/i.test(publisher) || /^microsoft\b/i.test(name.trim()))) return { ok: false, why: 'microsoft' };
  const version = appVersion(program.version, platform);
  if (!version) return { ok: false, why: 'no_version' };
  let tokens = words(platform === 'linux' ? name.replace(/:[a-z0-9_]+$/i, '') : name)
    .filter((w) => !NAME_NOISE.has(w) && !/^v?[0-9][0-9.]*$/.test(w));
  let vendor: string | null = null;
  if (platform === 'windows') {
    vendor = words(publisher.replace(/[,.]/g, ' ')).filter((w) => !PUBLISHER_NOISE.has(w))[0] ?? null;
    if (vendor && tokens.length > 1 && tokens[0] === vendor) tokens = tokens.slice(1);
  }
  const product = tokens.join('_').replace(/_{2,}/g, '_').slice(0, 64).replace(/[._-]+$/, '');
  if (!APP_NAME_RE.test(product)) return { ok: false, why: 'unrecognised' };
  if (!vendor || !APP_NAME_RE.test(vendor)) vendor = product;
  const key = `${vendor}:${product}:${version}`;
  return APP_KEY_RE.test(key) ? { ok: true, app: { vendor, product, version, key } } : { ok: false, why: 'unrecognised' };
}

export interface DeviceApp extends AppKey { names: string[] }
export interface AppKeysOf { apps: DeviceApp[]; programs: number; skipped: Record<AppSkip, number> }

/** Every program a stored inventory lists, as guessed products, once each (the names that gave each, at most three). */
export function appKeysOf(software: unknown, platform: AppPlatform): AppKeysOf {
  const skipped: Record<AppSkip, number> = { microsoft: 0, no_version: 0, unrecognised: 0 };
  if (!Array.isArray(software)) return { apps: [], programs: 0, skipped };
  const by = new Map<string, DeviceApp>();
  const list = software.slice(0, APPS_PER_DEVICE_MAX);
  for (const raw of list) {
    const p = raw && typeof raw === 'object' ? raw as Record<string, unknown> : {};
    const r = appKey(p, platform);
    if (!r.ok) { skipped[r.why]++; continue; }
    const name = typeof p.name === 'string' ? p.name.slice(0, 120) : r.app.product;
    const have = by.get(r.app.key);
    if (have) { if (have.names.length < 3 && !have.names.includes(name)) have.names.push(name); } else by.set(r.app.key, { ...r.app, names: [name] });
  }
  return { apps: [...by.values()].sort((a, b) => a.key.localeCompare(b.key)), programs: list.length, skipped };
}

/** The NVD's `virtualMatchString` for a product: application, vendor, product; the version goes in the range parameters. */
export function appCpe(a: AppKey): string {
  return `cpe:2.3:a:${a.vendor}:${a.product}`;
}

/** One stored NVD answer for a product. `ok` false is a refused answer (malformed or too large): asked again after a day. */
export interface AppAnswer { ok: boolean; cves: string[]; total: number; truncated: boolean; fetchedAt: number }

/**
 * The products to ask the NVD about this pass: well formed, once each, never
 * asked first, then the oldest; an answered one only after APPS_REFRESH_MS and
 * a refused one after APPS_REFUSED_RETRY_MS; at most APPS_MAX_REQUESTS, or
 * APPS_KEYED_MAX_REQUESTS with an NVD API key.
 */
export function appsDue(keys: readonly string[], have: ReadonlyMap<string, { fetchedAt: number; ok: boolean }>, now: number, keyed = false): string[] {
  const seen = new Set<string>();
  const due: { key: string; at: number }[] = [];
  for (const k of keys) {
    if (typeof k !== 'string' || !APP_KEY_RE.test(k) || seen.has(k)) continue;
    seen.add(k);
    const h = have.get(k);
    if (!h) { due.push({ key: k, at: -1 }); continue; }
    if (now - h.fetchedAt >= (h.ok ? APPS_REFRESH_MS : APPS_REFUSED_RETRY_MS)) due.push({ key: k, at: h.fetchedAt });
  }
  return due.sort((a, b) => a.at - b.at || a.key.localeCompare(b.key)).slice(0, keyed ? APPS_KEYED_MAX_REQUESTS : APPS_MAX_REQUESTS).map((d) => d.key);
}

/** A key back into its parts, only when it is well formed. */
export function parseAppKey(key: string): AppKey | null {
  if (typeof key !== 'string' || !APP_KEY_RE.test(key)) return null;
  const [vendor, product, version] = key.split(':');
  return { vendor, product, version, key };
}

// ── The NVD's answer, checked again here ───────────────────────────────────

const CPE_RE = /^cpe:2\.3:a:([^:]{1,100}):([^:]{1,100}):([^:]{1,60}):/;
const RANGE_KEYS = ['versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding'] as const;

/**
 * Whether one vulnerable cpeMatch entry covers this product at this version:
 * the same vendor and product, and either the exact version, or `*` with
 * every range bound it gives holding. A bound that is not a numeric version
 * cannot be compared and does not match. `-` (no version applies) never
 * matches.
 */
export function cpeMatchCovers(m: unknown, a: AppKey): boolean {
  if (!m || typeof m !== 'object' || Array.isArray(m)) return false;
  const o = m as Record<string, unknown>;
  if (o.vulnerable !== true || typeof o.criteria !== 'string' || o.criteria.length > 300) return false;
  const c = CPE_RE.exec(o.criteria);
  if (!c || c[1] !== a.vendor || c[2] !== a.product) return false;
  const bounds = RANGE_KEYS.filter((k) => o[k] !== undefined);
  if (c[3] === '-') return false;
  if (c[3] !== '*') return bounds.length === 0 && APP_VERSION_RE.test(c[3]) && compareVersions(c[3], a.version) === 0;
  for (const k of bounds) {
    const b = o[k];
    if (typeof b !== 'string' || !APP_VERSION_RE.test(b)) return false;
    const d = compareVersions(a.version, b);
    if (k === 'versionStartIncluding' && d < 0) return false;
    if (k === 'versionStartExcluding' && d <= 0) return false;
    if (k === 'versionEndIncluding' && d > 0) return false;
    if (k === 'versionEndExcluding' && d >= 0) return false;
  }
  return true;
}

export type AppsParsed = { ok: true; cves: string[]; total: number; truncated: boolean; dropped: number } | { ok: false; code: 'BAD_FEED' };

/**
 * One NVD CVE API 2.0 answer to a product query. Strict: a wrong shape is
 * refused whole; an entry whose id fails CVE_RE is dropped and counted.
 * Every CVE the NVD returned is checked again here (cpeMatchCovers over its
 * configurations): one whose vulnerable entries do not name this vendor,
 * product and version is left out, never kept on the NVD's word alone. At
 * most APPS_PAGE are kept; `truncated` says the NVD had more.
 */
export function parseAppCves(raw: unknown, asked: AppKey): AppsParsed {
  if (!APP_KEY_RE.test(asked.key)) return { ok: false, code: 'BAD_FEED' };
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, code: 'BAD_FEED' };
  const doc = raw as Record<string, unknown>;
  const list = doc.vulnerabilities;
  const total = doc.totalResults;
  if (!Array.isArray(list) || list.length > APPS_PAGE || typeof total !== 'number' || !Number.isInteger(total) || total < list.length) return { ok: false, code: 'BAD_FEED' };
  const out = new Set<string>();
  let dropped = 0;
  for (const it of list) {
    const cve = it && typeof it === 'object' && (it as Record<string, unknown>).cve && typeof (it as Record<string, unknown>).cve === 'object'
      ? (it as Record<string, unknown>).cve as Record<string, unknown> : null;
    if (!cve || typeof cve.id !== 'string' || !CVE_RE.test(cve.id)) { dropped++; continue; }
    const configs = Array.isArray(cve.configurations) ? cve.configurations.slice(0, 50) : [];
    const covered = configs.some((cfg) => {
      const nodes = cfg && typeof cfg === 'object' && Array.isArray((cfg as Record<string, unknown>).nodes) ? ((cfg as Record<string, unknown>).nodes as unknown[]).slice(0, 50) : [];
      return nodes.some((n) => {
        const node = n && typeof n === 'object' ? n as Record<string, unknown> : null;
        if (!node || node.negate === true || !Array.isArray(node.cpeMatch)) return false;
        return node.cpeMatch.slice(0, 500).some((m) => cpeMatchCovers(m, asked));
      });
    });
    if (covered) out.add(cve.id);
  }
  const cves = [...out].sort((a, b) => b.localeCompare(a, 'en', { numeric: true })).slice(0, APPS_PAGE);
  return { ok: true, cves, total, truncated: total > list.length, dropped };
}

// ── One computer ────────────────────────────────────────────────────────────

export const APP_STATES = ['possible', 'none_found', 'unknown', 'not_applicable'] as const;
export type AppState = (typeof APP_STATES)[number];
export const APP_REASONS = ['feed_off', 'feed_not_fresh', 'no_inventory', 'stale_inventory', 'nothing_recognised', 'not_yet_asked'] as const;
export type AppReason = (typeof APP_REASONS)[number];

export const APP_STATE_LABEL: Readonly<Record<AppState, string>> = {
  possible: 'Possible matches',
  none_found: 'No possible match found',
  unknown: 'Unknown',
  not_applicable: 'Not assessed',
};
export const APP_REASON_LABEL: Readonly<Record<AppReason, string>> = {
  feed_off: 'The third-party application feed is off.',
  feed_not_fresh: 'The third-party application feed has not been fetched in the last three days.',
  no_inventory: 'This device has not reported its installed software.',
  stale_inventory: `The device's software inventory is older than ${APPS_INVENTORY_STALE_MS / 3_600_000} hours.`,
  nothing_recognised: 'None of the installed programs could be named as a product (or each is Microsoft\'s, left to Windows Update).',
  not_yet_asked: 'Some installed programs have not been asked about yet; they are asked over the next passes.',
};

/** Said on every view: what a possible match is, and what it is not. */
export const APPS_STATEMENT =
  'A possible match means the NVD lists a CVE for a product whose vendor, name and version were guessed from the program\'s name, publisher and version as installed. It is a lead to check, not a confirmed vulnerability: the name may be another product\'s, and a Linux distribution often fixes a CVE without changing the version. It is never counted as exposed and changes no score. Programs published by Microsoft are left to Windows Update. A device with no recent software inventory, programs not yet asked about, or the feed off is Unknown, never "not vulnerable".';

export interface AppDeviceInput {
  platform: string | null;
  /** EndpointInventory.software, as stored. */
  software: unknown;
  /** EndpointInventory.collectedAt (epoch ms): when the last inventory pass landed. */
  inventoryAt: number | null;
}
export interface AppMatch { vendor: string; product: string; version: string; key: string; names: string[]; cves: string[]; truncated: boolean }
export interface AppExposure {
  state: AppState;
  reason: AppReason | null;
  inventoryAt: number | null;
  programs: number;
  /** Distinct guessed products. */
  products: number;
  /** Products not answered yet (never asked, or the answer refused). */
  pending: number;
  skipped: Record<AppSkip, number>;
  /** Possible matches: when `possible`, and (unconfirmed) when the inventory is stale. Empty otherwise. */
  matches: AppMatch[];
}

/**
 * One computer's possible third-party CVEs. Order: a platform with no
 * software inventory is not assessed; then the feed (off, not fresh); then
 * the inventory (none, stale); then the products. Only then: `possible` when
 * an answered product lists a CVE, `unknown` (not_yet_asked) when some are
 * not answered yet, `unknown` (nothing_recognised) when no program could be
 * named, and only last `none_found`.
 */
export function deviceAppExposure(d: AppDeviceInput, answers: ReadonlyMap<string, AppAnswer>, feed: FeedState, now: number): AppExposure {
  const plat = appPlatform(d.platform);
  const k = plat ? appKeysOf(d.software, plat) : { apps: [], programs: 0, skipped: { microsoft: 0, no_version: 0, unrecognised: 0 } };
  const matches: AppMatch[] = [];
  let pending = 0;
  for (const a of k.apps) {
    const ans = answers.get(a.key);
    if (!ans || !ans.ok) { pending++; continue; }
    if (ans.cves.length) matches.push({ ...a, cves: ans.cves, truncated: ans.truncated });
  }
  matches.sort((x, y) => y.cves.length - x.cves.length || x.key.localeCompare(y.key));
  const out = (state: AppState, reason: AppReason | null): AppExposure => ({
    state, reason, inventoryAt: d.inventoryAt, programs: k.programs, products: k.apps.length, pending, skipped: k.skipped,
    matches: state === 'possible' || reason === 'stale_inventory' ? matches : [],
  });
  if (!plat) return { ...out('not_applicable', null), programs: 0, products: 0, pending: 0 };
  if (feed === 'off') return out('unknown', 'feed_off');
  if (feed !== 'fresh') return out('unknown', 'feed_not_fresh');
  if (!Array.isArray(d.software) || d.inventoryAt === null) return out('unknown', 'no_inventory');
  if (now - d.inventoryAt > APPS_INVENTORY_STALE_MS) return out('unknown', 'stale_inventory');
  if (matches.length) return out('possible', null);
  if (pending) return out('unknown', 'not_yet_asked');
  if (!k.apps.length) return out('unknown', 'nothing_recognised');
  return out('none_found', null);
}

export interface AppSummary {
  devices: number;
  possible: number;
  noneFound: number;
  unknown: number;
  unknownBy: Record<AppReason, number>;
  notAssessed: number;
}

/** Devices by state. A possible match is counted only here, never as exposed. */
export function summariseApps(xs: readonly AppExposure[]): AppSummary {
  const unknownBy = Object.fromEntries(APP_REASONS.map((r) => [r, 0])) as Record<AppReason, number>;
  const s: AppSummary = { devices: xs.length, possible: 0, noneFound: 0, unknown: 0, unknownBy, notAssessed: 0 };
  for (const x of xs) {
    if (x.state === 'possible') s.possible++;
    else if (x.state === 'none_found') s.noneFound++;
    else if (x.state === 'unknown') { s.unknown++; if (x.reason) s.unknownBy[x.reason]++; } else s.notAssessed++;
  }
  return s;
}

export interface AppRow { vendor: string; product: string; version: string; key: string; names: string[]; cves: string[]; truncated: boolean; devices: number }

/** Possible matches across devices, one row per product and version: the most devices first, then the most CVEs. Only `possible` devices count. */
export function tallyApps(xs: readonly AppExposure[]): AppRow[] {
  const by = new Map<string, AppRow>();
  for (const x of xs) {
    if (x.state !== 'possible') continue;
    for (const m of x.matches) {
      const r = by.get(m.key);
      // 0.157 (§149): a distribution may withdraw some of a product's CVEs on one device and not another, so a row's CVEs are the union.
      if (r) {
        r.devices++;
        for (const n of m.names) if (r.names.length < 3 && !r.names.includes(n)) r.names.push(n);
        if (m.cves.some((c) => !r.cves.includes(c))) r.cves = [...new Set([...r.cves, ...m.cves])].sort((a, b) => b.localeCompare(a, 'en', { numeric: true }));
        r.truncated = r.truncated || m.truncated;
      } else by.set(m.key, { vendor: m.vendor, product: m.product, version: m.version, key: m.key, names: [...m.names], cves: [...m.cves], truncated: m.truncated, devices: 1 });
    }
  }
  return [...by.values()].sort((a, b) => b.devices - a.devices || b.cves.length - a.cves.length || a.key.localeCompare(b.key));
}
