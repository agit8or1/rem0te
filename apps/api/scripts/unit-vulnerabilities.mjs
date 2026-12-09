#!/usr/bin/env node
// Tests for vulnerability exposure and the feed parsers (0.125,
// sec.vulnerabilities, §118), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-vulnerabilities.mjs
//
// Pure: vulnerabilities.ts takes `now` and every time as epoch milliseconds.
// Covered: exposure per computer (exposed, none reported, unknown for each
// reason, not assessed off Windows), Unknown never counted as none reported
// or as exposed, a stale scan's CVEs kept as unconfirmed only; malformed CVE
// ids dropped from stored scans; the ranking (KEV, then EPSS, then CVSS,
// then computers); strict KEV and EPSS parsing (every bad row dropped and
// counted, a wrong document refused whole); EPSS batches; the feed state and
// when a feed is due; the CVE pattern and stale window agree with the
// patching module; the module is pure; the feed client's URLs; and
// migration 0116's lists. No database, no network.

import { join, dirname } from 'node:path';
import { URL, fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const V = dist('security-center', 'vulnerabilities.js');
const REF = dist('patching', 'references.js');
const SUM = dist('patching', 'summary.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const HOUR = 3_600_000;
const NOW = Date.parse('2026-12-04T12:00:00.000Z');
const upd = (cves, o = {}) => ({ title: 'Cumulative update', kb: 'KB5050001', severity: 'Critical', sizeBytes: 1, cves, ...o });
const dev = (o = {}) => ({ platform: 'windows', agentVersion: '0.125.0', scannedAt: NOW - HOUR, pendingUpdates: [upd(['CVE-2026-0001', 'CVE-2026-0002'])], ...o });

// ── Exposure per computer ────────────────────────────────────────────────────
{
  const e = V.deviceExposure(dev(), NOW);
  check('a fresh scan from a current agent naming CVEs is exposed', e.state === 'exposed' && e.reason === null && j(e.cves.map((c) => c.cve)) === j(['CVE-2026-0001', 'CVE-2026-0002']), j(e));
  const n = V.deviceExposure(dev({ pendingUpdates: [upd([])] }), NOW);
  check('a fresh scan whose pending updates name no CVE is none reported (not "not vulnerable")', n.state === 'none_reported' && n.cves.length === 0 && n.pendingUpdates === 1);
  check('an empty pending list from a fresh scan is none reported', V.deviceExposure(dev({ pendingUpdates: [] }), NOW).state === 'none_reported');
  const cases = [
    ['agent version unknown', dev({ agentVersion: null }), 'agent_version_unknown'],
    ['agent older than 0.118', dev({ agentVersion: '0.117.9' }), 'agent_too_old'],
    ['agent 0.99 (numeric compare, not string)', dev({ agentVersion: '0.99.0' }), 'agent_too_old'],
    ['never scanned', dev({ scannedAt: null }), 'no_scan'],
    ['scan time but no list', dev({ pendingUpdates: null }), 'no_scan'],
    ['scan past 36 hours', dev({ scannedAt: NOW - 37 * HOUR }), 'stale_scan'],
  ];
  for (const [label, d, reason] of cases) {
    const x = V.deviceExposure(d, NOW);
    check(`unknown: ${label}`, x.state === 'unknown' && x.reason === reason, j(x));
  }
  check('agent exactly 0.118.0 is current', V.deviceExposure(dev({ agentVersion: '0.118.0' }), NOW).state === 'exposed');
  check('a scan exactly 36 hours old is still fresh', V.deviceExposure(dev({ scannedAt: NOW - 36 * HOUR }), NOW).state === 'exposed');
  check('an old agent or a list with no scan time carries no CVE at all', V.deviceExposure(dev({ agentVersion: '0.110.0' }), NOW).cves.length === 0 && V.deviceExposure(dev({ scannedAt: null }), NOW).cves.length === 0);
  check('a stale scan keeps its CVEs (to be shown as unconfirmed)', V.deviceExposure(dev({ scannedAt: NOW - 40 * HOUR }), NOW).cves.length === 2);
  for (const p of ['linux', 'macos', null]) {
    const x = V.deviceExposure(dev({ platform: p }), NOW);
    check(`not Windows (${p}) is not assessed, with nothing listed`, x.state === 'not_applicable' && x.cves.length === 0 && x.reason === null);
  }
  check('Windows Server counts as Windows', V.deviceExposure(dev({ platform: 'Windows Server 2022' }), NOW).state === 'exposed');
}

// ── Stored data read strictly ────────────────────────────────────────────────
{
  const x = V.cvesOf([
    upd(['CVE-2026-0001', 'cve-2026-0002', 'CVE-26-1', 'CVE-2026-0001', 'CVE-2026-12345678', 42, null, 'CVE-2026-0003 ']),
    upd('CVE-2026-0009'), null, 'x', { title: 'no cves' }, upd(['CVE-2026-0001'], { kb: 'KB5050002' }),
  ]);
  check('malformed, duplicate and non-string ids are dropped, never repaired', j(x.cves.map((c) => c.cve)) === j(['CVE-2026-0001']), j(x));
  check('one CVE named by two updates lists both', x.cves[0].updates.length === 2 && x.cves[0].updates[1].kb === 'KB5050002');
  check('not an array is nothing', V.cvesOf({ a: 1 }).cves.length === 0 && V.cvesOf(null).updates === 0);
  const many = Array.from({ length: 150 }, (_, i) => upd([`CVE-2026-${String(1000 + i)}`]));
  check('at most 100 updates are read', V.cvesOf(many).cves.length === 100 && V.cvesOf(many).updates === 100);
}

// ── Unknown is never zero ────────────────────────────────────────────────────
{
  const list = [
    V.deviceExposure(dev(), NOW),
    V.deviceExposure(dev({ pendingUpdates: [] }), NOW),
    V.deviceExposure(dev({ scannedAt: null }), NOW),
    V.deviceExposure(dev({ agentVersion: '0.100.0' }), NOW),
    V.deviceExposure(dev({ scannedAt: NOW - 50 * HOUR }), NOW),
    V.deviceExposure(dev({ platform: 'linux' }), NOW),
  ];
  const s = V.summarise(list);
  check('the summary counts unknown apart, by reason', s.devices === 6 && s.exposed === 1 && s.noneReported === 1 && s.unknown === 3 && s.notApplicable === 1
    && s.unknownBy.no_scan === 1 && s.unknownBy.agent_too_old === 1 && s.unknownBy.stale_scan === 1, j(s));
  check('none reported is never total minus exposed', s.noneReported !== s.devices - s.exposed);
  check('the summary has no "not exposed" figure', !('notExposed' in s) && !('safe' in s));
  const t = V.tallyCves(list);
  const c1 = t.find((r) => r.cve === 'CVE-2026-0001');
  check('a CVE counts a fresh scan as exposed and a stale one as unconfirmed, never both', c1.exposed === 1 && c1.unconfirmed === 1 && j(c1.kbs) === j(['KB5050001']), j(c1));
  check('a CVE only a stale scan names is listed with 0 exposed, never dropped',
    V.tallyCves([V.deviceExposure(dev({ scannedAt: NOW - 50 * HOUR }), NOW)]).every((r) => r.exposed === 0 && r.unconfirmed === 1));
  check('nothing at all from no-scan and old-agent computers', V.tallyCves([V.deviceExposure(dev({ scannedAt: null, pendingUpdates: null }), NOW), V.deviceExposure(dev({ agentVersion: '0.100.0', pendingUpdates: [] }), NOW)]).length === 0);
}

// ── Ranking ──────────────────────────────────────────────────────────────────
{
  const row = (cve, o = {}) => ({ cve, exposed: 1, unconfirmed: 0, kbs: [], kev: null, epss: null, cvss: null, ...o });
  const kev = { dateAdded: '2026-01-01', dueDate: '2026-01-22', ransomware: false };
  const ep = (score) => ({ score, percentile: score, scoreDate: '2026-12-03' });
  const r = V.rankCves([
    row('CVE-2026-0001', { exposed: 90 }),
    row('CVE-2026-0002', { epss: ep(0.2) }),
    row('CVE-2026-0003', { kev }),
    row('CVE-2026-0004', { epss: ep(0.9) }),
    row('CVE-2026-0005', { kev, epss: ep(0.01) }),
    row('CVE-2026-0006', { kev, epss: ep(0.5) }),
    row('CVE-2026-0007', { cvss: { score: 9.8, version: '3.1', severity: 'CRITICAL' } }),
    row('CVE-2026-0008', { cvss: { score: 5, version: '3.1', severity: 'MEDIUM' }, exposed: 200 }),
  ]).map((x) => x.cve);
  check('KEV first (by EPSS within), then EPSS, then CVSS, then computers', j(r) === j(['CVE-2026-0006', 'CVE-2026-0005', 'CVE-2026-0003', 'CVE-2026-0004', 'CVE-2026-0002', 'CVE-2026-0007', 'CVE-2026-0008', 'CVE-2026-0001']), j(r));
  const plain = V.rankCves([row('CVE-2026-0001', { exposed: 2 }), row('CVE-2026-0002', { exposed: 7 }), row('CVE-2026-0003', { exposed: 7, unconfirmed: 3 })]).map((x) => x.cve);
  check('with no feed data, by computers exposed then unconfirmed', j(plain) === j(['CVE-2026-0003', 'CVE-2026-0002', 'CVE-2026-0001']), j(plain));
  check('ties break on the newer id, numerically', j(V.rankCves([row('CVE-2026-9999'), row('CVE-2026-10000')]).map((x) => x.cve)) === j(['CVE-2026-10000', 'CVE-2026-9999']));
  check('ranking does not change its input', (() => { const a = [row('CVE-2026-0001'), row('CVE-2026-0002', { kev })]; V.rankCves(a); return a[0].cve === 'CVE-2026-0001'; })());
}

// ── KEV parsing ──────────────────────────────────────────────────────────────
{
  const k = (o = {}) => ({ cveID: 'CVE-2024-21351', vendorProject: 'Microsoft', product: 'Windows', dateAdded: '2024-02-13', dueDate: '2024-03-05', knownRansomwareCampaignUse: 'Unknown', notes: 'x', ...o });
  const p = V.parseKev({ catalogVersion: '2026.12.03', count: 9, vulnerabilities: [
    k(), k({ cveID: 'CVE-2023-1111', knownRansomwareCampaignUse: 'Known' }),
    k({ cveID: 'cve-2023-2222' }), k({ cveID: 'CVE-2023-3333', dateAdded: '2023-02-30' }), k({ cveID: 'CVE-2023-4444', dueDate: undefined }),
    k({ cveID: 'CVE-2023-5555', knownRansomwareCampaignUse: 'yes' }), k(), null, 'CVE-2023-6666',
  ] });
  check('KEV: valid rows kept with four fields only', p.ok && p.rows.length === 2 && j(Object.keys(p.rows[0]).sort()) === j(['cveId', 'dateAdded', 'dueDate', 'ransomware']), j(p));
  check('KEV: ransomware is true only for exactly "Known"', p.ok && p.rows[0].ransomware === false && p.rows[1].ransomware === true);
  check('KEV: bad id, impossible date, missing due date, unknown ransomware value, duplicate and non-objects dropped and counted', p.ok && p.dropped === 7, String(p.dropped));
  check('KEV: the catalogue version is kept only in its charset', p.ok && p.version === '2026.12.03' && V.parseKev({ catalogVersion: '<script>', vulnerabilities: [k()] }).version === null);
  check('KEV: the wrong shape is refused whole', [null, [], 'x', {}, { vulnerabilities: {} }, { vulnerabilities: [] }, { vulnerabilities: [k({ cveID: 'nope' })] }].every((d) => V.parseKev(d).ok === false));
  check('KEV: more than KEV_MAX_ROWS entries is refused whole', V.parseKev({ vulnerabilities: Array.from({ length: V.KEV_MAX_ROWS + 1 }, () => k()) }).ok === false);
  check('dates: leap days only in leap years', V.cleanDay('2024-02-29') === '2024-02-29' && V.cleanDay('2023-02-29') === null && V.cleanDay('2100-02-29') === null && V.cleanDay('2000-02-29') === '2000-02-29' && V.cleanDay('2024-13-01') === null && V.cleanDay('2024-1-01') === null);
}

// ── EPSS parsing ─────────────────────────────────────────────────────────────
{
  const asked = new Set(['CVE-2024-21351', 'CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003', 'CVE-2024-0004', 'CVE-2024-0005']);
  const e = (o = {}) => ({ cve: 'CVE-2024-21351', epss: '0.012340000', percentile: '0.851230000', date: '2026-12-03', ...o });
  const p = V.parseEpss({ status: 'OK', 'status-code': 200, version: '1.0', total: 8, data: [
    e(), e({ cve: 'CVE-2024-0001', epss: '1.5' }), e({ cve: 'CVE-2024-0002', percentile: '-0.1' }), e({ cve: 'CVE-2024-0003', epss: 'NaN' }),
    e({ cve: 'CVE-2099-0001' }), e({ cve: 'CVE-2024-0004', date: '2026-02-31' }), e(), e({ cve: 'CVE-2024-0005', date: undefined, epss: '1', percentile: '0' }),
  ] }, asked);
  check('EPSS: valid rows kept', p.ok && p.rows.length === 2 && p.rows[0].score === 0.01234 && p.rows[0].percentile === 0.85123 && p.rows[0].scoreDate === '2026-12-03', j(p));
  check('EPSS: a missing date is allowed, 0 and 1 are in range', p.ok && p.rows[1].scoreDate === null && p.rows[1].score === 1 && p.rows[1].percentile === 0);
  check('EPSS: out of range, not a number, not asked for, impossible date and duplicate dropped and counted', p.ok && p.dropped === 6, String(p.dropped));
  check('EPSS: a status other than OK, or no data array, is refused whole', [{ status: 'ERROR', data: [] }, { status: 'OK' }, null, [], { status: 'OK', data: {} }].every((d) => V.parseEpss(d, asked).ok === false));
  check('EPSS: far more rows than asked is refused whole', V.parseEpss({ status: 'OK', data: Array.from({ length: asked.size + 51 }, () => e()) }, asked).ok === false);
  check('EPSS numbers: strings only in the decimal form, numbers only in range', V.cleanUnit('0.5') === 0.5 && V.cleanUnit('.5') === 0.5 && V.cleanUnit('1e-3') === null && V.cleanUnit('0x1') === null && V.cleanUnit(' 0.5') === null && V.cleanUnit(0.25) === 0.25 && V.cleanUnit(2) === null && V.cleanUnit(Infinity) === null);
  const b = V.epssBatches([...Array.from({ length: 100 }, (_, i) => `CVE-2026-${1000 + i}`), 'bad', 'CVE-2026-1000']);
  check('EPSS batches: well formed, once each, EPSS_BATCH to a request', b.length === 3 && b[0].length === V.EPSS_BATCH && b.flat().length === 100 && !b.flat().includes('bad'));
  check('EPSS batches: at most EPSS_MAX_REQUESTS requests', V.epssBatches(Array.from({ length: 5000 }, (_, i) => `CVE-2026-${10000 + i}`)).length === V.EPSS_MAX_REQUESTS);
  const longest = 'CVE-2026-1234567';
  check('EPSS: one full batch of the longest ids fits the test stand-in\'s 800-character query', `cve=${encodeURIComponent(Array(V.EPSS_BATCH).fill(longest).join(','))}`.length <= 800);
}

// ── Feed state ───────────────────────────────────────────────────────────────
{
  check('a feed that is off is off, whatever it holds', V.feedState({ enabled: false, lastSuccessAt: NOW }, NOW) === 'off');
  check('on and never fetched is empty', V.feedState({ enabled: true, lastSuccessAt: null }, NOW) === 'empty');
  check('fetched within 72 hours is fresh, after it stale', V.feedState({ enabled: true, lastSuccessAt: NOW - 72 * HOUR }, NOW) === 'fresh' && V.feedState({ enabled: true, lastSuccessAt: NOW - 73 * HOUR }, NOW) === 'stale');
  check('a feed that is off is never due', V.feedDue({ enabled: false, lastAttemptAt: null, lastResult: null }, NOW) === false);
  check('on and never tried is due', V.feedDue({ enabled: true, lastAttemptAt: null, lastResult: null }, NOW) === true);
  check('after a success, due a day later', !V.feedDue({ enabled: true, lastAttemptAt: NOW - 23 * HOUR, lastResult: 'OK' }, NOW) && V.feedDue({ enabled: true, lastAttemptAt: NOW - 24 * HOUR, lastResult: 'OK' }, NOW));
  check('after a failure, due an hour later', !V.feedDue({ enabled: true, lastAttemptAt: NOW - HOUR + 1, lastResult: 'TIMEOUT' }, NOW) && V.feedDue({ enabled: true, lastAttemptAt: NOW - HOUR, lastResult: 'TIMEOUT' }, NOW));
  check('VULN_FEED_SWEEP=off is exact', V.vulnFeedSweepEnabled({ VULN_FEED_SWEEP: 'off' }) === false && V.vulnFeedSweepEnabled({ VULN_FEED_SWEEP: 'OFF' }) === true && V.vulnFeedSweepEnabled({}) === true);
}

// ── Agreement with the patching module, purity, client and migration ────────
{
  check('CVE_RE is patching/references.ts\'s, the same source', V.CVE_RE.source === REF.CVE_RE.source);
  check('the stale window is patching/summary.ts\'s STALE_AFTER_MS', V.SCAN_STALE_MS === SUM.STALE_AFTER_MS);
  check('the minimum agent is 0.118.0, the first with CVE ids', V.MIN_CVE_AGENT === '0.118.0');
  const src = readFileSync(join(here, '..', 'src', 'security-center', 'vulnerabilities.ts'), 'utf8');
  const code = src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  check('vulnerabilities.ts is pure: no import, no clock, no environment', !/^import\b/m.test(src) && !/Date\.now\(|new Date\b|Date\.parse\(|performance\.now|process\.|require\(|import\(/.test(code));
  check('the statement says what exposed means and that unknown is never not exposed', /names that CVE/.test(V.STATEMENT) && /never counted as not exposed/.test(V.STATEMENT) && /not a vulnerability scan/.test(V.STATEMENT));
  const cl = readFileSync(join(here, '..', 'src', 'security-center', 'feeds', 'client.ts'), 'utf8');
  const urls = [...cl.matchAll(/'(https:\/\/[^']+)'/g)].map((m) => new URL(m[1]).hostname);
  // 0.143 (§135) added the NVD and the Security Update Guide (two URLs on one host): five fixed URLs on four hosts.
  // 0.157 (§149) added OSV.dev's query URL: six fixed URLs on five hosts.
  check('the client\'s fixed URLs are on its five hosts only', urls.length === 6 && urls.every((h) => ['www.cisa.gov', 'api.first.org', 'services.nvd.nist.gov', 'api.msrc.microsoft.com', 'api.osv.dev'].includes(h)), j(urls));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0116_vulnerability_feeds', 'migration.sql'), 'utf8');
  const list = (re) => [...(re.exec(sql)?.[1] ?? '').matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
  // 0116 made the first two; 0132 (0.143) re-makes the CHECK with all four (unit-vuln-sentry.mjs).
  check('0116: the feeds agree with FEEDS\' first two, in order', j(list(/"VulnFeedSetting_feed_check" CHECK \("feed" IN \(([^)]*)\)\)/)) === j(V.FEEDS.slice(0, 2)));
  check('0116: both feeds are made off', /INSERT INTO "VulnFeedSetting" \("feed", "enabled"\) VALUES \('kev', false\), \('epss', false\);/.test(sql) && /"enabled" BOOLEAN NOT NULL DEFAULT false/.test(sql));
  const cveChecks = [...sql.matchAll(/"cveId" ~ '([^']+)'/g)].map((m) => m[1]);
  check('0116: every CVE column CHECKs CVE_RE\'s pattern', cveChecks.length === 2 && cveChecks.every((p) => p === V.CVE_RE.source), j(cveChecks));
  check('0116: EPSS score and percentile are CHECKed to [0, 1]', /"score" BETWEEN 0 AND 1 AND "percentile" BETWEEN 0 AND 1/.test(sql));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-vulnerabilities: ${passed} passed`);
