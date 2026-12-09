#!/usr/bin/env node
// Tests for 0.157 (§149): distribution advisories for Linux packages
// (sec.vuln-third-party-backports), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-vuln-distro.mjs
//
// Pure: vuln-distro.ts takes `now` and every time as epoch milliseconds.
// Covered: the release recognised from os-release's PRETTY_NAME (Debian,
// Ubuntu LTS and not, AlmaLinux, Rocky Linux; anything else none); the
// package as asked (closed charsets, `:arch` dropped, the full version kept);
// the exact query body (ecosystem, name, version, nothing else); OSV's answer
// parsed strictly (`{}` is nothing, a wrong shape refused whole, a bad id
// dropped, CVEs only where CVE_RE passes, `fixed` only for this ecosystem
// and package, a page token makes it incomplete); the verdict order
// (affected before fixed, fixed only from a complete version answer, no
// verdict otherwise); which packages are due; a device's matches (only Linux,
// only a recognised release, only a fresh feed; fixed withdraws, affected
// stays possible and never exposed, no answer unchanged, and every Unknown
// before "none found"); the tallies; the client's one POST to one fixed URL
// against a loopback stand-in; the module's imports; migration 0144; the
// catalog key. No database, and never the real OSV.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import http from 'node:http';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const src = (...p) => readFileSync(join(here, '..', 'src', ...p), 'utf8');
const D = dist('security-center', 'vuln-distro.js');
const A = dist('security-center', 'vuln-apps.js');
const V = dist('security-center', 'vulnerabilities.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const NOW = Date.parse('2026-12-09T12:00:00.000Z');

// ── The release and the package ─────────────────────────────────────────────
{
  const e = D.distroEcosystem;
  check('Debian by its major release', e('Debian GNU/Linux 12 (bookworm)') === 'Debian:12' && e('Debian GNU/Linux 11 (bullseye)') === 'Debian:11');
  check('Ubuntu LTS carries :LTS, a point release names its release, an interim release has none', e('Ubuntu 22.04.4 LTS') === 'Ubuntu:22.04:LTS' && e('Ubuntu 24.04 LTS') === 'Ubuntu:24.04:LTS' && e('Ubuntu 23.10') === 'Ubuntu:23.10');
  check('AlmaLinux and Rocky Linux by their major release', e('AlmaLinux 9.3 (Shamrock Pampas Cat)') === 'AlmaLinux:9' && e('Rocky Linux 8.9 (Green Obsidian)') === 'Rocky Linux:8');
  check('anything else is no release: Debian testing, Fedora, RHEL, macOS, Windows, junk', [
    'Debian GNU/Linux trixie/sid', 'Fedora Linux 39 (Workstation Edition)', 'Red Hat Enterprise Linux 9.3 (Plow)', 'macOS 14.2', 'Windows 11 Pro', 'linux', '', null, 7, 'Ubuntu 22.04.4 LTS; rm -rf',
  ].every((c) => (c === 'Ubuntu 22.04.4 LTS; rm -rf' ? e(c) === 'Ubuntu:22.04:LTS' : e(c) === null)));
  check('every recognised release passes OSV_ECOSYSTEM_RE', ['Debian:12', 'Ubuntu:22.04:LTS', 'Ubuntu:23.10', 'AlmaLinux:9', 'Rocky Linux:9'].every((x) => D.OSV_ECOSYSTEM_RE.test(x)) && !D.OSV_ECOSYSTEM_RE.test('Debian:12|x') && !D.OSV_ECOSYSTEM_RE.test('PyPI'));

  const p = D.distroPackage('Debian:12', 'libssl3:amd64', '3.0.11-1~deb12u2');
  check('a package keeps the full version and drops the :arch qualifier', p?.name === 'libssl3' && p.version === '3.0.11-1~deb12u2' && p.key === 'Debian:12|libssl3|3.0.11-1~deb12u2', j(p));
  check('an epoch is kept (the distribution compares it)', D.distroPackage('Ubuntu:22.04:LTS', 'openssh-server', '1:8.9p1-3ubuntu0.6')?.version === '1:8.9p1-3ubuntu0.6');
  check('an rpm version-release is kept as reported', D.distroPackage('AlmaLinux:9', 'openssl', '3.0.7-24.el9')?.key === 'AlmaLinux:9|openssl|3.0.7-24.el9');
  check('a name or version outside the charset is never asked', [
    ['Debian:12', 'open ssl', '1.0'], ['Debian:12', 'openssl', '1.0 && x'], ['Debian:12', 'openssl', '1|2'], ['Debian:12', '-openssl', '1'], ['Debian:12', 'openssl', ''],
    ['PyPI', 'openssl', '1.0'], [null, 'openssl', '1.0'], ['Debian:12', 'openssl', 'x'.repeat(101)], ['Debian:12', { a: 1 }, '1.0'],
  ].every(([a, b, c]) => D.distroPackage(a, b, c) === null));
  check('a key goes back into its parts only when every part is well formed', D.parseDistroKey('Debian:12|curl|7.88.1-10+deb12u5')?.name === 'curl'
    && D.parseDistroKey('Debian:12|curl') === null && D.parseDistroKey('Debian:12|curl|7|8') === null && D.parseDistroKey('Debian:12|curl:amd64|7.88') === null && D.parseDistroKey(42) === null);
  const body = JSON.parse(D.osvQueryBody(p, true));
  const bare = JSON.parse(D.osvQueryBody(p, false));
  check('the version query is exactly the package (ecosystem and name) and the version', j(body) === j({ package: { ecosystem: 'Debian:12', name: 'libssl3' }, version: '3.0.11-1~deb12u2' }), j(body));
  check('the package query is exactly the package, no version', j(bare) === j({ package: { ecosystem: 'Debian:12', name: 'libssl3' } }), j(bare));
  const pk = D.distroPackagesOf([
    { name: 'openssl', version: '3.0.11-1~deb12u2', publisher: 'Debian OpenSSL Team' },
    { name: 'curl:amd64', version: '7.88.1-10+deb12u5', publisher: 'Alessandro Ghedini' },
    { name: 'curl:i386', version: '7.88.1-10+deb12u5', publisher: 'Alessandro Ghedini' },
    { name: 'noversion', version: null },
  ], 'Debian:12');
  check('per product key, the first package behind it', pk.size === 2 && pk.get('openssl:openssl:3.0.11')?.version === '3.0.11-1~deb12u2' && pk.get('curl:curl:7.88.1')?.name === 'curl', j([...pk]));
  check('no release, no packages', D.distroPackagesOf([{ name: 'openssl', version: '3.0.2-0ubuntu1.15' }], null).size === 0);
}

// ── OSV's answer and the verdicts ──────────────────────────────────────────
const P = D.distroPackage('Ubuntu:22.04:LTS', 'openssl', '3.0.2-0ubuntu1.15');
const rec = (id, o = {}) => ({ id, modified: '2026-12-01T00:00:00Z', ...o });
const aff = (fixed, eco = 'Ubuntu:22.04:LTS', name = 'openssl') => [{ package: { ecosystem: eco, name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, ...(fixed ? [{ fixed }] : [])] }] }];
{
  const pr = D.parseOsv;
  check('OSV answers {} for nothing: kept, complete, no record', j(pr({}, P)) === j({ ok: true, records: [], complete: true, dropped: 0 }));
  check('a wrong shape is refused whole', [null, [], 'x', { vulns: {} }, { vulns: 'a' }, { vulns: [], next_page_token: 5 }, { vulns: Array(D.OSV_RECORDS_MAX + 1).fill(rec('USN-1-1')) }].every((x) => pr(x, P).ok === false));
  const r = pr({ vulns: [
    rec('UBUNTU-CVE-2026-0001', { upstream: ['CVE-2026-0001'], affected: aff('3.0.2-0ubuntu1.14') }),
    rec('USN-7001-1', { aliases: ['CVE-2026-0002', 'not-a-cve', 'CVE-26-1'], related: ['CVE-2026-0003'], affected: aff('3.0.2-0ubuntu1.13') }),
    rec('UBUNTU-CVE-2026-0004', { affected: aff(null) }),
    rec('UBUNTU-CVE-2026-0005', { affected: aff('3.0.2-0ubuntu1.20', 'Ubuntu:20.04:LTS') }),
    rec('UBUNTU-CVE-2026-0006', { affected: aff('1.0', 'Ubuntu:22.04:LTS', 'libssl3') }),
    rec('bad id; drop table'), { id: 7 }, null,
  ] }, P);
  const by = (id) => r.records.find((x) => x.id === id);
  check('a record whose id fails ADVISORY_RE is dropped and counted', r.ok && r.records.length === 5 && r.dropped === 3, j(r));
  check('CVEs from the id, upstream, aliases and related, only where CVE_RE passes', j(by('UBUNTU-CVE-2026-0001').cves) === j(['CVE-2026-0001']) && j(by('USN-7001-1').cves) === j(['CVE-2026-0002', 'CVE-2026-0003']));
  check('fixed only from an affected entry naming exactly this ecosystem and package with a fixed event', by('UBUNTU-CVE-2026-0001').fixed && by('USN-7001-1').fixed && !by('UBUNTU-CVE-2026-0004').fixed && !by('UBUNTU-CVE-2026-0005').fixed && !by('UBUNTU-CVE-2026-0006').fixed);
  check('a page token means the list is not whole', pr({ vulns: [], next_page_token: 'abc' }, P).complete === false && pr({ vulns: [], next_page_token: '' }, P).complete === true);

  const ok = (records, complete = true) => ({ ok: true, records, complete, dropped: 0 });
  const affecting = ok([{ id: 'UBUNTU-CVE-2026-0010', cves: ['CVE-2026-0010'], fixed: true }]);
  const all = ok([
    { id: 'UBUNTU-CVE-2026-0010', cves: ['CVE-2026-0010'], fixed: true },
    { id: 'USN-7002-1', cves: ['CVE-2026-0011', 'CVE-2026-0012'], fixed: true },
    { id: 'UBUNTU-CVE-2026-0011', cves: ['CVE-2026-0011'], fixed: true },
    { id: 'UBUNTU-CVE-2026-0013', cves: ['CVE-2026-0013'], fixed: false },
  ]);
  const v = D.decideDistro(['CVE-2026-0010', 'CVE-2026-0011', 'CVE-2026-0012', 'CVE-2026-0013', 'CVE-2026-0014', 'junk'], affecting, all);
  check('affecting names it: affected, with its advisory', v.find((x) => x.cveId === 'CVE-2026-0010')?.state === 'affected' && v.find((x) => x.cveId === 'CVE-2026-0010').advisory === 'UBUNTU-CVE-2026-0010', j(v));
  check('not affecting, an advisory for the package records a fix: fixed, the first advisory in order', v.find((x) => x.cveId === 'CVE-2026-0011')?.state === 'fixed' && v.find((x) => x.cveId === 'CVE-2026-0011').advisory === 'UBUNTU-CVE-2026-0011' && v.find((x) => x.cveId === 'CVE-2026-0012')?.advisory === 'USN-7002-1');
  check('an advisory with no fixed version, or no advisory at all: no verdict (unchanged)', !v.some((x) => x.cveId === 'CVE-2026-0013' || x.cveId === 'CVE-2026-0014' || x.cveId === 'junk') && v.length === 3);
  const cut = D.decideDistro(['CVE-2026-0010', 'CVE-2026-0011'], ok(affecting.records, false), all);
  check('a version answer that is not whole never gives "fixed" (affected still does)', j(cut.map((x) => x.state)) === j(['affected']), j(cut));
  check('the same answers give the same verdicts', j(D.decideDistro(['CVE-2026-0012', 'CVE-2026-0011'], affecting, all)) === j(D.decideDistro(['CVE-2026-0011', 'CVE-2026-0012', 'CVE-2026-0011'], affecting, all)));
}

// ── What is due ─────────────────────────────────────────────────────────────
{
  const k1 = 'Debian:12|openssl|3.0.11-1~deb12u2', k2 = 'Debian:12|curl|7.88.1-10+deb12u5', k3 = 'AlmaLinux:9|openssl|3.0.7-24.el9', k4 = 'Rocky Linux:9|zlib|1.2.11-40.el9';
  const have = new Map([[k1, { fetchedAt: NOW - 8 * DAY, ok: true }], [k2, { fetchedAt: NOW - HOUR, ok: true }], [k3, { fetchedAt: NOW - 25 * HOUR, ok: false }], [k4, { fetchedAt: NOW - HOUR, ok: true }]]);
  const due = D.distroDue([{ key: 'Debian:12|new|1.0-1', appFetchedAt: 0 }, { key: k1, appFetchedAt: 0 }, { key: k2, appFetchedAt: 0 }, { key: k3, appFetchedAt: 0 }, { key: k4, appFetchedAt: NOW - 10 * 60_000 }, { key: 'bad key', appFetchedAt: 0 }, { key: k1, appFetchedAt: 0 }], have, NOW);
  check('never asked first, then the oldest; a week for an answer, a day for a refusal; a product the NVD answered since is asked again; malformed and repeated keys never', j(due) === j(['Debian:12|new|1.0-1', k1, k3, k4]), j(due));
  const many = Array.from({ length: 250 }, (_, i) => ({ key: `Debian:12|p${i}|1.0-${i}`, appFetchedAt: 0 }));
  check('at most OSV_MAX_PACKAGES a pass', D.distroDue(many, new Map(), NOW).length === D.OSV_MAX_PACKAGES && D.OSV_MAX_PACKAGES === 100);
}

// ── One computer ────────────────────────────────────────────────────────────
{
  const soft = [
    { name: 'openssl', version: '3.0.2-0ubuntu1.15', publisher: 'Ubuntu Developers' },
    { name: 'curl', version: '7.81.0-1ubuntu1.16', publisher: 'Ubuntu Developers' },
    { name: 'zlib1g', version: '1:1.2.11.dfsg-2ubuntu9.2', publisher: 'Ubuntu Developers' },
  ];
  const appAns = new Map([
    ['openssl:openssl:3.0.2', { ok: true, cves: ['CVE-2026-0021', 'CVE-2026-0020'], total: 2, truncated: false, fetchedAt: NOW - HOUR }],
    ['curl:curl:7.81.0', { ok: true, cves: ['CVE-2026-0030'], total: 1, truncated: false, fetchedAt: NOW - HOUR }],
    ['zlib1g:zlib1g:1.2.11', { ok: true, cves: [], total: 0, truncated: false, fetchedAt: NOW - HOUR }],
  ]);
  const base = (software = soft, platform = 'linux', answers = appAns, inventoryAt = NOW - HOUR) => A.deviceAppExposure({ platform, software, inventoryAt }, answers, 'fresh', NOW);
  const dAns = new Map([
    ['Ubuntu:22.04:LTS|openssl|3.0.2-0ubuntu1.15', { ok: true, fetchedAt: NOW - HOUR, verdicts: new Map([['CVE-2026-0020', { state: 'fixed', advisory: 'UBUNTU-CVE-2026-0020' }], ['CVE-2026-0021', { state: 'affected', advisory: 'USN-7010-1' }]]) }],
    ['Ubuntu:22.04:LTS|curl|7.81.0-1ubuntu1.16', { ok: true, fetchedAt: NOW - HOUR, verdicts: new Map([['CVE-2026-0030', { state: 'fixed', advisory: 'USN-7011-1' }]]) }],
  ]);
  const ub = { platform: 'linux', software: soft, osCaption: 'Ubuntu 22.04.4 LTS' };
  const x0 = base();
  check('before: two possible products', x0.state === 'possible' && x0.matches.length === 2, j(x0.matches.map((m) => m.key)));
  const x = D.applyDistro(x0, ub, dAns, 'fresh');
  const ossl = x.matches.find((m) => m.product === 'openssl');
  check('fixed in this version: withdrawn, with the advisory; affected: stays possible, with its advisory', x.distro.state === 'applied' && x.distro.ecosystem === 'Ubuntu:22.04:LTS'
    && j(ossl?.cves) === j(['CVE-2026-0021']) && j(ossl?.distroFixed) === j([{ cve: 'CVE-2026-0020', advisory: 'UBUNTU-CVE-2026-0020' }]) && j(ossl?.distroAffected) === j([{ cve: 'CVE-2026-0021', advisory: 'USN-7010-1' }]), j(ossl));
  check('a product with every CVE fixed moves to withdrawn, never possible; the device stays possible for the rest', x.state === 'possible' && x.matches.length === 1 && x.withdrawn.length === 1 && x.withdrawn[0].product === 'curl' && x.fixedByDistribution === 2, j(x));
  check('nothing is ever exposed: the states are the third-party ones', A.APP_STATES.includes(x.state) && !j(x).includes('exposed'));
  const allFixed = new Map([...dAns, ['Ubuntu:22.04:LTS|openssl|3.0.2-0ubuntu1.15', { ok: true, fetchedAt: NOW, verdicts: new Map([['CVE-2026-0020', { state: 'fixed', advisory: 'USN-7012-1' }], ['CVE-2026-0021', { state: 'fixed', advisory: 'USN-7012-1' }]]) }]]);
  const y = D.applyDistro(x0, ub, allFixed, 'fresh');
  check('every possible CVE fixed and nothing pending: no possible match found, with the withdrawn products shown', y.state === 'none_found' && y.reason === null && y.matches.length === 0 && y.withdrawn.length === 2, j(y));
  const pend = new Map(appAns); pend.delete('zlib1g:zlib1g:1.2.11');
  const y2 = D.applyDistro(base(soft, 'linux', pend), ub, allFixed, 'fresh');
  check('every possible CVE fixed but a product not answered yet: Unknown (not yet asked), never "none found"', y2.state === 'unknown' && y2.reason === 'not_yet_asked', j(y2));
  for (const [feed, st] of [['off', 'feed_off'], ['stale', 'feed_not_fresh'], ['empty', 'feed_not_fresh']]) {
    const z = D.applyDistro(x0, ub, dAns, feed);
    check(`feed ${feed}: unchanged (${st})`, z.distro.state === st && j(z.matches.map((m) => m.cves)) === j(x0.matches.map((m) => m.cves)) && z.withdrawn.length === 0 && z.state === 'possible');
  }
  const deb = D.applyDistro(x0, { ...ub, osCaption: 'Fedora Linux 39' }, dAns, 'fresh');
  check('a release not asked about: unchanged (unrecognised_release)', deb.distro.state === 'unrecognised_release' && deb.matches.length === 2 && deb.fixedByDistribution === 0);
  const noAns = D.applyDistro(x0, ub, new Map([['Ubuntu:22.04:LTS|openssl|3.0.2-0ubuntu1.15', { ok: false, fetchedAt: NOW, verdicts: new Map() }]]), 'fresh');
  check('a refused or missing answer: unchanged, the package named, distroAnswered false', noAns.matches.length === 2 && noAns.matches.every((m) => !m.distroAnswered && m.distroFixed.length === 0) && noAns.matches.find((m) => m.product === 'openssl').package?.version === '3.0.2-0ubuntu1.15');
  const winSoft = [{ name: 'Mozilla Firefox (x64 en-US)', version: '115.0.2', publisher: 'Mozilla' }];
  const win = D.applyDistro(base(winSoft, 'Windows 11 Pro', new Map([['mozilla:firefox:115.0.2', { ok: true, cves: ['CVE-2026-0040'], total: 1, truncated: false, fetchedAt: NOW }]])), { platform: 'Windows 11 Pro', software: winSoft, osCaption: 'Ubuntu 22.04 LTS' }, dAns, 'fresh');
  check('Windows and macOS are never touched (not_linux)', win.distro.state === 'not_linux' && win.matches.length === 1 && j(win.matches[0].cves) === j(['CVE-2026-0040']));
  const stale = D.applyDistro(base(soft, 'linux', appAns, NOW - 40 * HOUR), ub, dAns, 'fresh');
  check('a stale inventory stays Unknown; its unconfirmed matches are reduced the same way', stale.state === 'unknown' && stale.reason === 'stale_inventory' && stale.matches.length === 1 && stale.withdrawn.length === 1);
  const forged = D.applyDistro(x0, ub, new Map([['Ubuntu:22.04:LTS|curl|7.81.0-1ubuntu1.16', { ok: true, fetchedAt: NOW, verdicts: new Map([['CVE-2026-0030', { state: 'fixed', advisory: 'bad advisory' }]]) }]]), 'fresh');
  check('a verdict whose advisory fails ADVISORY_RE withdraws nothing', forged.withdrawn.length === 0 && forged.matches.find((m) => m.product === 'curl')?.cves.length === 1);

  const t = D.tallyWithdrawn([x, y, win]);
  check('withdrawn tally: one row per product with every fix and its advisory, the most devices then the most fixes first', t.length === 2 && t.every((r) => r.devices === 2) && t[0].product === 'openssl' && t[0].fixes.length === 2 && t[1].product === 'curl' && t[1].fixes[0].advisory === 'USN-7011-1', j(t));
  const tally = A.tallyApps([x, D.applyDistro(x0, { ...ub, osCaption: 'Fedora Linux 39' }, dAns, 'fresh')]);
  const tOssl = tally.find((r) => r.product === 'openssl');
  check('product tally: a row\'s CVEs are the union across devices (one device fixed one, another did not)', tOssl?.devices === 2 && j(tOssl.cves) === j(['CVE-2026-0021', 'CVE-2026-0020']), j(tally));
  check('statement: withdrawn means fixed by the distribution, affected never exposed, no answer never "not vulnerable"', /fixed by the distribution/.test(D.DISTRO_STATEMENT) && /never counted as exposed/.test(D.DISTRO_STATEMENT) && /never "not vulnerable"/.test(D.DISTRO_STATEMENT));
}

// ── The client: one POST to one fixed URL, against a loopback stand-in ────
{
  const cl = src('security-center', 'feeds', 'client.ts');
  check('client: OSV_QUERY_URL is the one fixed URL on api.osv.dev, which is in FEED_HOSTS and FEED_HOST_OF',
    /^export const OSV_QUERY_URL = 'https:\/\/api\.osv\.dev\/v1\/query';$/m.test(cl) && /'api\.osv\.dev'\] as const;/.test(cl) && /osv: 'api\.osv\.dev',/.test(cl));
  check('client: exactly one safePost and one safeGet, both bounded by FEED_TIMEOUT_MS and a cap',
    (cl.match(/\bsafePost\(/g) ?? []).length === 1 && (cl.match(/\bsafeGet\(/g) ?? []).length === 1 && /safePost\(url, \{[^}]*\}, body, \{ timeoutMs: FEED_TIMEOUT_MS, maxBytes \}\)/.test(cl) && /export const OSV_MAX_BYTES = 8 \* 1024 \* 1024;/.test(cl));
  check('client: fetchOsv refuses a key that fails parseDistroKey before any request, and sends osvQueryBody',
    /export function fetchOsv\(key: string, withVersion: boolean\): Promise<FeedFetch> \{\s*const p = parseDistroKey\(key\);\s*if \(!p\) return Promise\.resolve\(\{ ok: false, code: 'BAD_BATCH' \}\);/.test(cl) && /osvQueryBody\(p, withVersion === true\)/.test(cl));

  process.env.NODE_ENV = 'test';
  const seen = [];
  const server = http.createServer((req, res) => {
    let b = '';
    req.on('data', (c) => { b += c; });
    req.on('end', () => { seen.push({ method: req.method, url: req.url, type: req.headers['content-type'], body: b }); res.writeHead(200, { 'content-type': 'application/json' }); res.end('{}'); });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  process.env.VULN_FEED_TEST_BASE_URL = `http://127.0.0.1:${server.address().port}`;
  const C = dist('security-center', 'feeds', 'client.js');
  const bad = await C.fetchOsv('Debian:12|open ssl|1.0', true);
  const r1 = await C.fetchOsv('Debian:12|openssl|3.0.11-1~deb12u2', true);
  const r2 = await C.fetchOsv('Debian:12|openssl|3.0.11-1~deb12u2', false);
  server.close();
  check('a malformed key is refused with nothing sent', bad.ok === false && bad.code === 'BAD_BATCH');
  check('two POSTs to the stand-in\'s /osv/v1/query, JSON bodies, the answers kept', r1.ok && r2.ok && seen.length === 2 && seen.every((s) => s.method === 'POST' && s.url === '/osv/v1/query' && s.type === 'application/json'), j(seen));
  check('the bodies are exactly the package and (once) the version', seen[0]?.body === '{"package":{"ecosystem":"Debian:12","name":"openssl"},"version":"3.0.11-1~deb12u2"}' && seen[1]?.body === '{"package":{"ecosystem":"Debian:12","name":"openssl"}}', j(seen.map((s) => s.body)));
}

// ── The module, the migration, the catalog ──────────────────────────────────
{
  const code = src('security-center', 'vuln-distro.ts').replace(/\/\*[\s\S]*?\*\/|(?<!:)\/\/.*$/gm, '');
  const imports = [...src('security-center', 'vuln-distro.ts').matchAll(/^import [^;]*? from '([^']+)';/gm)].map((m) => m[1]);
  check('vuln-distro.ts imports only ./vulnerabilities and ./vuln-apps and reads no clock, environment or network', j(imports) === j(['./vulnerabilities', './vuln-apps']) && !/Date\.now\(|new Date\b|Date\.parse\(|process\.|require\(|import\(|fetch\(/.test(code), j(imports));
  check('FEEDS gains osv last', j(V.FEEDS) === j(['kev', 'epss', 'nvd', 'msrc', 'apps', 'osv']));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0144_distribution_advisories', 'migration.sql'), 'utf8');
  check('0144: the feed CHECK is FEEDS in order, and osv is made off', /CHECK \("feed" IN \('kev', 'epss', 'nvd', 'msrc', 'apps', 'osv'\)\)/.test(sql) && /VALUES \('osv', false\) ON CONFLICT \("feed"\) DO NOTHING;/.test(sql));
  const re = (name) => new RegExp(sql.match(new RegExp(`"${name}" CHECK \\("\\w+" ~ '([^']+)'\\)`))[1]);
  check('0144: the ecosystem, name, version, CVE and advisory CHECKs are the module\'s patterns',
    re('VulnDistroQuery_ecosystem_check').source === D.OSV_ECOSYSTEM_RE.source && re('VulnDistroQuery_name_check').source === D.DISTRO_NAME_RE.source
      && re('VulnDistroQuery_version_check').source === D.DISTRO_VERSION_RE.source && re('VulnDistroVerdict_cveId_check').source === V.CVE_RE.source
      && re('VulnDistroVerdict_advisory_check').source === D.ADVISORY_RE.source);
  check('0144: the verdicts are DISTRO_VERDICTS, the key is its parts, a refused answer keeps none and "fixed" needs a whole answer',
    /CHECK \("state" IN \('affected', 'fixed'\)\)/.test(sql) && j(D.DISTRO_VERDICTS) === j(['affected', 'fixed'])
      && /CHECK \("key" = "ecosystem" \|\| '\|' \|\| "name" \|\| '\|' \|\| "version"\)/.test(sql)
      && /CREATE TRIGGER vuln_distro_verdict_ok BEFORE INSERT OR UPDATE ON "VulnDistroVerdict"/.test(sql) && /NEW\."state" = 'fixed' AND NOT EXISTS \(SELECT 1 FROM "VulnDistroQuery" q WHERE q\."key" = NEW\."key" AND q\."complete"\)/.test(sql));
  check('0144: nothing about a computer is stored', !/endpoint|customer|hostname|tenant/i.test(sql.replace(/^--.*$/gm, '')));
  const cat = src('security-controls', 'confirm-catalog.ts');
  check('catalog: security.osvfeed, default off', /\{ key: 'security\.osvfeed', group: 'Security & access', label: 'Distribution advisory feed', default: 'off',/.test(cat));
}

if (failures.length) {
  console.error(`unit-vuln-distro: ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  FAIL ${f}`);
  process.exit(1);
}
console.log(`unit-vuln-distro: ${passed} passed`);
