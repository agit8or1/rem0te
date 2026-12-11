#!/usr/bin/env node
// Tests for 0.148 (Inkling, §140): possible CVEs for third-party applications
// (sec.vuln-third-party), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-vuln-apps.mjs
//
// Pure: vuln-apps.ts takes `now` and every time as epoch milliseconds.
// Covered: the guessed product (Windows publisher → vendor, the name cleaned of
// versions, architectures and brackets, Microsoft's programs skipped; Linux
// epochs and revisions left out of the version; macOS bundles); the key's
// form, so nothing but [a-z0-9_.-] and digits ever reaches a URL; which
// products are due and the bound per pass, keyed and not; the NVD answer
// parsed strictly and every CVE checked again against the version (exact,
// ranges, `-`, a bound that is not numeric, another vendor); the device's
// order of unknowns (the feed, the inventory, unasked products, nothing
// recognised) before "no possible match found"; a stale inventory's matches
// only unconfirmed; the tally counts only possible devices; the client asks
// one well-formed key with the version as both bounds and the key only in
// the header; the pure module's imports; migration 0137's CHECKs; the catalog
// key. No database, no network.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const src = (...p) => readFileSync(join(here, '..', 'src', ...p), 'utf8');
const A = dist('security-center', 'vuln-apps.js');
const V = dist('security-center', 'vulnerabilities.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const NOW = Date.parse('2026-12-08T12:00:00.000Z');

// ── The guessed product ────────────────────────────────────────────────────
{
  const k = (name, version, publisher, plat = 'windows') => { const r = A.appKey({ name, version, publisher }, plat); return r.ok ? r.app.key : `!${r.why}`; };
  check('windows: Firefox with its architecture and locale', k('Mozilla Firefox (x64 en-US)', '115.0.2', 'Mozilla') === 'mozilla:firefox:115.0.2', k('Mozilla Firefox (x64 en-US)', '115.0.2', 'Mozilla'));
  check('windows: a corporate suffix is not the vendor', k('Google Chrome', '120.0.6099.130', 'Google LLC') === 'google:chrome:120.0.6099.130');
  check('windows: a version in the name is left out', k('7-Zip 23.01 (x64)', '23.01', 'Igor Pavlov') === 'igor:7-zip:23.01', k('7-Zip 23.01 (x64)', '23.01', 'Igor Pavlov'));
  check('windows: a vendor word repeated in the name is dropped from its front', k('Oracle VM VirtualBox 7.0.12', '7.0.12', 'Oracle Corporation') === 'oracle:vm_virtualbox:7.0.12');
  check('windows: a product named only by its vendor keeps it', k('Zoom', '5.16.10', 'Zoom Video Communications, Inc.') === 'zoom:zoom:5.16.10');
  check('windows: Microsoft\'s programs are left to Windows Update', k('Microsoft Edge', '120.0.1', 'Microsoft Corporation') === '!microsoft' && k('Microsoft Visual C++ 2015 Redistributable', '14.0', '') === '!microsoft');
  check('windows: no publisher: the vendor is the product', k('PuTTY release 0.79 (64-bit)', '0.79.0.0', null) === 'putty_release:putty_release:0.79.0.0', k('PuTTY release 0.79 (64-bit)', '0.79.0.0', null));
  check('no numeric version: not asked', k('Some Tool', 'beta', 'X') === '!no_version' && k('Some Tool', null, 'X') === '!no_version' && k('Some Tool', '', 'X') === '!no_version');
  check('nothing nameable: not asked', k('(x64)', '1.0', 'Y') === '!unrecognised' && k('   ', '1.0', 'Y') === '!unrecognised' && k(42, '1.0', 'Y') === '!unrecognised');
  check('a name of other characters never reaches the key', k('Notepad++ (64-bit x64)', '8.6', 'Notepad++ Team') === 'notepad:notepad:8.6', k('Notepad++ (64-bit x64)', '8.6', 'Notepad++ Team'));
  check('linux: epoch and Debian revision left out, the packager never the vendor', k('openssl', '3.0.2-0ubuntu1.15', 'Ubuntu Developers', 'linux') === 'openssl:openssl:3.0.2' && k('curl', '1:7.81.0-1ubuntu1.16', 'Ubuntu Developers', 'linux') === 'curl:curl:7.81.0');
  check('linux: an rpm release and a multi-arch suffix left out', k('libssl3:amd64', '3.0.13-1~deb12u1', 'Debian OpenSSL Team', 'linux') === 'libssl3:libssl3:3.0.13' && k('nginx', '1.20.1-14.el9', 'Red Hat, Inc.', 'linux') === 'nginx:nginx:1.20.1');
  check('macos: the bundle name, no publisher', k('Google Chrome', '120.0.6099.129', null, 'macos') === 'google_chrome:google_chrome:120.0.6099.129' && k('zoom.us', '5.16.10 (26186)', null, 'macos') === 'zoom.us:zoom.us:5.16.10');
  check('a version is at most six numeric parts', A.appVersion('1.2.3.4.5.6.7', 'windows') === '1.2.3.4.5.6' && A.appVersion('v2.0', 'windows') === '2.0' && A.appVersion('1234567890', 'windows') === null);
  const odd = ['a:b', 'a b', 'A', '-x', 'x'.repeat(65), 'café', 'x;rm', 'x%2f', 'x/..', 'x*'];
  check('every key part is [a-z0-9_.-] only: nothing to escape in a URL', odd.every((s) => !A.APP_NAME_RE.test(s)) && A.APP_NAME_RE.test('7-zip') && A.APP_NAME_RE.test('zoom.us'));
  check('the key pattern refuses anything else', !A.APP_KEY_RE.test('a:b:1.x') && !A.APP_KEY_RE.test('a:b') && !A.APP_KEY_RE.test('a:b:c:1') && A.APP_KEY_RE.test('a:b:1.2'));
  check('platforms: Windows, Linux and macOS; anything else is not assessed', A.appPlatform('Windows 11 Pro') === 'windows' && A.appPlatform('linux') === 'linux' && A.appPlatform('Ubuntu 22.04') === 'linux' && A.appPlatform('macos') === 'macos' && A.appPlatform('android') === null && A.appPlatform(null) === null);
  const ks = A.appKeysOf([
    { name: 'Mozilla Firefox (x64 en-US)', version: '115.0.2', publisher: 'Mozilla' },
    { name: 'Mozilla Firefox (x86 en-US)', version: '115.0.2', publisher: 'Mozilla' },
    { name: 'Microsoft Edge', version: '120.0', publisher: 'Microsoft Corporation' },
    { name: 'Thing', version: null, publisher: 'X' },
    { name: '(x64)', version: '1.0', publisher: 'Y' },
  ], 'windows');
  check('appKeysOf: once per product, the names that gave it, and every skip counted', ks.apps.length === 1 && ks.apps[0].names.length === 2 && ks.programs === 5 && j(ks.skipped) === j({ microsoft: 1, no_version: 1, unrecognised: 1 }), j(ks));
  check('appKeysOf: not a list is nothing', A.appKeysOf(null, 'windows').apps.length === 0 && A.appKeysOf({}, 'linux').programs === 0);
  check('appKeysOf: at most 500 programs read', A.appKeysOf(Array.from({ length: 900 }, (_, i) => ({ name: `tool${i}`, version: '1.0' })), 'linux').programs === 500);
}

// ── Due, and the bound per pass ────────────────────────────────────────────
{
  const keys = Array.from({ length: 700 }, (_, i) => `v${i}:p${i}:1.0`);
  check('due: at most 50 a pass without a key, 500 with one', A.appsDue(keys, new Map(), NOW).length === 50 && A.appsDue(keys, new Map(), NOW, true).length === 500);
  check('the bounds are 50 and 500', A.APPS_MAX_REQUESTS === 50 && A.APPS_KEYED_MAX_REQUESTS === 500);
  const have = new Map([
    ['a:a:1.0', { fetchedAt: NOW - 8 * DAY, ok: true }], ['b:b:1.0', { fetchedAt: NOW - DAY / 2, ok: true }],
    ['c:c:1.0', { fetchedAt: NOW - 2 * DAY, ok: false }], ['d:d:1.0', { fetchedAt: NOW - HOUR, ok: false }],
  ]);
  const due = A.appsDue(['b:b:1.0', 'a:a:1.0', 'c:c:1.0', 'd:d:1.0', 'e:e:1.0', 'e:e:1.0', 'bad key', 'x:y:z'], have, NOW);
  check('due: never asked first, then the oldest; answered after a week, refused after a day; once each; malformed never', j(due) === j(['e:e:1.0', 'a:a:1.0', 'c:c:1.0']), j(due));
  check('the CPE asked is the application, vendor and product', A.appCpe(A.parseAppKey('mozilla:firefox:115.0')) === 'cpe:2.3:a:mozilla:firefox' && A.parseAppKey('../x:y:1') === null);
}

// ── The NVD's answer ───────────────────────────────────────────────────────
{
  const ff = A.parseAppKey('mozilla:firefox:115.0.2');
  const cm = (criteria, o = {}) => ({ vulnerable: true, criteria, matchCriteriaId: 'X', ...o });
  const doc = (items, total = items.length) => ({ resultsPerPage: items.length, startIndex: 0, totalResults: total, format: 'NVD_CVE', version: '2.0', vulnerabilities: items });
  const item = (id, matches) => ({ cve: { id, configurations: [{ nodes: [{ operator: 'OR', negate: false, cpeMatch: matches }] }] } });
  const p = A.parseAppCves(doc([
    item('CVE-2026-1001', [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*', { versionEndExcluding: '116.0' })]),
    item('CVE-2026-1002', [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*', { versionEndExcluding: '115.0.2' })]),
    item('CVE-2026-1003', [cm('cpe:2.3:a:mozilla:firefox:115.0.2:*:*:*:*:*:*:*')]),
    item('CVE-2026-1004', [cm('cpe:2.3:a:mozilla:thunderbird:*:*:*:*:*:*:*:*', { versionEndExcluding: '200' })]),
    item('CVE-2026-1005', [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*', { versionStartIncluding: '115.0', versionEndIncluding: '115.0.2' })]),
    item('CVE-2026-1006', [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*', { versionEndExcluding: '116.0', vulnerable: false })]),
    item('CVE-2026-1007', [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*', { versionEndExcluding: 'next' })]),
    item('CVE-2026-1008', [cm('cpe:2.3:a:mozilla:firefox:-:*:*:*:*:*:*:*')]),
    item('CVE-2026-1009', [cm('cpe:2.3:a:other:firefox:*:*:*:*:*:*:*:*')]),
    item('CVE-2026-1010', [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*', { versionStartExcluding: '115.0.2' })]),
    item('CVE-2026-1011', [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*')]),
    item('not-a-cve', [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*')]),
    { cve: { id: 'CVE-2026-1012', configurations: [{ nodes: [{ negate: true, cpeMatch: [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*')] }] }] } },
  ], 40), ff);
  check('parse: only CVEs whose vulnerable entries name this vendor, product and version are kept', p.ok && j(p.cves) === j(['CVE-2026-1011', 'CVE-2026-1005', 'CVE-2026-1003', 'CVE-2026-1001']), j(p));
  check('parse: a bad id is dropped and counted; the NVD had more, so it says truncated', p.ok && p.dropped === 1 && p.truncated === true && p.total === 40, j(p));
  check('parse: the wrong shape is refused whole', [null, [], {}, { totalResults: 1 }, { totalResults: 'x', vulnerabilities: [] }, doc([], -1), { totalResults: 0, vulnerabilities: Array.from({ length: 101 }, () => ({})) }].every((x) => A.parseAppCves(x, ff).ok === false));
  check('parse: nothing listed is an answer with no CVE', j(A.parseAppCves(doc([]), ff)) === j({ ok: true, cves: [], total: 0, truncated: false, dropped: 0 }));
  check('parse: a malformed key asked is refused', A.parseAppCves(doc([]), { vendor: 'a', product: 'b', version: 'x', key: 'a:b:x' }).ok === false);
  check('a version range compares numerically', A.cpeMatchCovers(cm('cpe:2.3:a:mozilla:firefox:*:*', { versionStartIncluding: '9.0', versionEndExcluding: '115.0.10' }), ff) && !A.cpeMatchCovers(cm('cpe:2.3:a:mozilla:firefox:*:*', { versionEndExcluding: '115.0.1' }), ff));
}

// ── One device ─────────────────────────────────────────────────────────────
{
  const sw = [
    { name: 'Mozilla Firefox (x64 en-US)', version: '115.0.2', publisher: 'Mozilla' },
    { name: 'Google Chrome', version: '120.0.1', publisher: 'Google LLC' },
    { name: 'Microsoft Edge', version: '120.0', publisher: 'Microsoft Corporation' },
  ];
  const d = (o = {}) => ({ platform: 'Windows 11 Pro', software: sw, inventoryAt: NOW - HOUR, ...o });
  const ans = (o) => new Map(Object.entries(o).map(([k, cves]) => [k, cves === null ? { ok: false, cves: [], total: 0, truncated: false, fetchedAt: NOW } : { ok: true, cves, total: cves.length, truncated: false, fetchedAt: NOW }]));
  const both = ans({ 'mozilla:firefox:115.0.2': ['CVE-2026-1001'], 'google:chrome:120.0.1': [] });
  const x = (o, a = both, f = 'fresh') => A.deviceAppExposure(d(o), a, f, NOW);
  check('not Windows, Linux or macOS: not assessed', x({ platform: 'android' }).state === 'not_applicable');
  check('the feed off: Unknown, never "none found"', x({}, both, 'off').state === 'unknown' && x({}, both, 'off').reason === 'feed_off' && x({}, both, 'off').matches.length === 0);
  check('the feed not fresh (stale or never fetched): Unknown', x({}, both, 'stale').reason === 'feed_not_fresh' && x({}, both, 'empty').reason === 'feed_not_fresh');
  check('no software inventory: Unknown', x({ software: null }).reason === 'no_inventory' && x({ inventoryAt: null }).reason === 'no_inventory');
  const stale = x({ inventoryAt: NOW - 37 * HOUR });
  check('a stale inventory: Unknown, its matches kept only as unconfirmed', stale.state === 'unknown' && stale.reason === 'stale_inventory' && stale.matches.length === 1);
  const pos = x({});
  check('an answered product listing a CVE: possible', pos.state === 'possible' && pos.matches.length === 1 && pos.matches[0].key === 'mozilla:firefox:115.0.2' && pos.products === 2 && pos.skipped.microsoft === 1, j(pos));
  check('a product not yet answered, nothing found: Unknown (not yet asked)', x({}, ans({ 'google:chrome:120.0.1': [] })).reason === 'not_yet_asked');
  check('a refused answer counts as not yet asked', x({}, ans({ 'google:chrome:120.0.1': [], 'mozilla:firefox:115.0.2': null })).reason === 'not_yet_asked');
  check('a possible match with others pending is still possible, with the pending count', (() => { const r = x({}, ans({ 'mozilla:firefox:115.0.2': ['CVE-2026-1'] })); return r.state === 'possible' && r.pending === 1; })());
  check('nothing nameable: Unknown (nothing recognised), never "none found"', x({ software: [{ name: 'Microsoft Edge', version: '1.0', publisher: 'Microsoft' }] }).reason === 'nothing_recognised' && x({ software: [] }).reason === 'nothing_recognised');
  const none = x({}, ans({ 'mozilla:firefox:115.0.2': [], 'google:chrome:120.0.1': [] }));
  check('only when every product was answered with nothing: no possible match found', none.state === 'none_found' && none.reason === null);
  const s = A.summariseApps([pos, none, stale, x({ platform: 'android' }), x({}, both, 'off')]);
  check('summary: each state counted, unknowns by reason', s.devices === 5 && s.possible === 1 && s.noneFound === 1 && s.unknown === 2 && s.unknownBy.stale_inventory === 1 && s.unknownBy.feed_off === 1 && s.notAssessed === 1, j(s));
  const t = A.tallyApps([pos, pos, stale]);
  check('tally: one row per product, counting only possible devices (a stale one\'s unconfirmed matches never)', t.length === 1 && t[0].devices === 2 && j(t[0].cves) === j(['CVE-2026-1001']), j(t));
  const fn = src('security-center', 'vuln-apps.ts');
  const body = fn.slice(fn.indexOf('export function deviceAppExposure('));
  const order = ["out('not_applicable', null)", "out('unknown', 'feed_off')", "out('unknown', 'feed_not_fresh')", "out('unknown', 'no_inventory')", "out('unknown', 'stale_inventory')", "out('possible', null)", "out('unknown', 'not_yet_asked')", "out('unknown', 'nothing_recognised')", "out('none_found', null)"].map((o) => body.indexOf(o));
  check('source: every Unknown is decided before "no possible match found", which is the last return', order.every((i, n) => i > 0 && (n === 0 || i > order[n - 1])), j(order));
}

// ── The client, the module, the migration, the catalog ─────────────────────
{
  const cl = src('security-center', 'feeds', 'client.ts');
  check('client: a malformed key is refused before any request, a key goes only in the apiKey header',
    /export function fetchNvdApps\(key: string, apiKey: string \| null = null\): Promise<FeedFetch> \{\s*const a = parseAppKey\(key\);\s*if \(!a\) return Promise\.resolve\(\{ ok: false, code: 'BAD_BATCH' \}\);/.test(cl)
      && /, APPS_MAX_BYTES, apiKey === null \? \{\} : \{ apiKey \}\);/.test(cl) && !/[?&]apiKey=/.test(cl));
  check('client: the NVD\'s own URL, the CPE as virtualMatchString, the version as both bounds, a page of 100',
    /virtualMatchString=\$\{encodeURIComponent\(appCpe\(a\)\)\}&versionStart=\$\{v\}&versionStartType=including&versionEnd=\$\{v\}&versionEndType=including&resultsPerPage=\$\{APPS_PAGE\}/.test(cl)
      && /return getJson\(`\$\{t \? `\$\{t\}\/nvd` : NVD_URL\}\$\{q\}`/.test(cl) && /export const APPS_MAX_BYTES = 8 \* 1024 \* 1024;/.test(cl) && A.APPS_PAGE === 100);
  const imports = [...src('security-center', 'vuln-apps.ts').matchAll(/^import [^;]*? from '([^']+)';/gm)].map((m) => m[1]);
  const code = src('security-center', 'vuln-apps.ts').replace(/\/\*[\s\S]*?\*\/|(?<!:)\/\/.*$/gm, '');
  check('vuln-apps.ts imports only ./vulnerabilities and reads no clock or environment', j(imports) === j(['./vulnerabilities']) && !/Date\.now\(|new Date\b|Date\.parse\(|process\.|require\(|import\(/.test(code), j(imports));
  // 0.157 (§149): osv follows it.
  check('FEEDS gains apps fifth', j(V.FEEDS.slice(0, 5)) === j(['kev', 'epss', 'nvd', 'msrc', 'apps']));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0137_third_party_vulnerabilities', 'migration.sql'), 'utf8');
  check('0137: the feed CHECK is FEEDS in order, and apps is made off', /CHECK \("feed" IN \('kev', 'epss', 'nvd', 'msrc', 'apps'\)\)/.test(sql) && /VALUES \('apps', false\) ON CONFLICT \("feed"\) DO NOTHING;/.test(sql));
  const re = (name) => new RegExp(sql.match(new RegExp(`"${name}" CHECK \\("\\w+" ~ '([^']+)'\\)`))[1]);
  check('0137: the vendor, product and version CHECKs are the module\'s patterns', re('VulnAppQuery_vendor_check').source === A.APP_NAME_RE.source && re('VulnAppQuery_product_check').source === A.APP_NAME_RE.source && re('VulnAppQuery_version_check').source === A.APP_VERSION_RE.source);
  check('0137: the CVE CHECK is CVE_RE, the key is its parts, a refused answer keeps no match', re('VulnAppMatch_cveId_check').source === V.CVE_RE.source
    && /CHECK \("key" = "vendor" \|\| ':' \|\| "product" \|\| ':' \|\| "version"\)/.test(sql) && /CREATE TRIGGER vuln_app_match_ok BEFORE INSERT OR UPDATE ON "VulnAppMatch"/.test(sql));
  check('0137: nothing about a computer is stored', !/endpoint|customer|hostname|tenant/i.test(sql.replace(/^--.*$/gm, '')));
  const cat = src('security-controls', 'confirm-catalog.ts');
  check('catalog: security.appfeed, default off', /\{ key: 'security\.appfeed', group: 'Security & access', label: 'Third-party application feed', default: 'off',/.test(cat));
  check('statement: a lead, never exposed, never a score, unknown never "not vulnerable"', /never counted as exposed and changes no score/.test(A.APPS_STATEMENT) && /never "not vulnerable"/.test(A.APPS_STATEMENT));
}

if (failures.length) {
  console.error(`unit-vuln-apps: ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  FAIL ${f}`);
  process.exit(1);
}
console.log(`unit-vuln-apps: ${passed} passed`);
