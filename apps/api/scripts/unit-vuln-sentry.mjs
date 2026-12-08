#!/usr/bin/env node
// Tests for 0.143 (Sentry, §135): CVSS from the NVD (sec.vuln-cvss), Windows
// builds matched against the Microsoft Security Update Guide
// (sec.vuln-msrc-builds) and vulnerability exceptions (sec.vuln-exceptions),
// run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-vuln-sentry.mjs
//
// Pure: vuln-cvss.ts, vuln-msrc.ts and vuln-exceptions.ts take `now` and every
// time as epoch milliseconds. Covered: strict NVD parsing (another id, a bad
// vector, a score off its band, CVSS 2 never read, the preference order),
// which ids are due and the request bound; strict MSRC parsing (non-Windows
// products skipped, bad builds dropped and counted, the lowest fixed
// revision kept, the newest six months); the build match's order of
// unknowns (a stale feed, an old agent, no revision, a stale inventory, a
// build the guide does not list are never "no match"); the ranking reads
// CVSS and build matches; exceptions (fingerprint, KEV acknowledgement,
// standing, precedence, what ends one, never on undecided evidence); the
// pure modules' imports; the client's hosts; and migration 0132's lists.
// No database, no network.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const src = (...p) => readFileSync(join(here, '..', 'src', ...p), 'utf8');
const V = dist('security-center', 'vulnerabilities.js');
const C = dist('security-center', 'vuln-cvss.js');
const M = dist('security-center', 'vuln-msrc.js');
const X = dist('security-center', 'vuln-exceptions.js');
const EX = dist('security-center', 'exceptions.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const NOW = Date.parse('2026-12-08T12:00:00.000Z');

// ── NVD ──────────────────────────────────────────────────────────────────────
{
  const metric = (version, score, o = {}) => ({
    source: 'nvd@nist.gov', type: 'Primary',
    cvssData: { version, baseScore: score, baseSeverity: C.severityFor(score), vectorString: `CVSS:${version}/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, ...o.data },
    ...o.top,
  });
  const nvd = (id, metrics, total = 1) => ({ totalResults: total, vulnerabilities: [{ cve: { id, metrics } }] });
  const id = 'CVE-2024-21351';
  const ok = C.parseNvd(nvd(id, { cvssMetricV31: [metric('3.1', 9.8)] }), id);
  check('NVD: a v3.1 Primary score is kept with its band, vector and source', ok.ok && ok.found && ok.row.score === 9.8 && ok.row.severity === 'CRITICAL' && ok.row.version === '3.1' && ok.row.source === 'primary', j(ok));
  check('NVD: an answer about another id is refused whole', C.parseNvd(nvd('CVE-2024-99999', { cvssMetricV31: [metric('3.1', 9.8)] }), id).ok === false);
  check('NVD: an id that fails CVE_RE is refused before parsing', C.parseNvd(nvd(id, {}), 'cve-2024-1').ok === false);
  check('NVD: two records in one answer are refused', C.parseNvd({ totalResults: 2, vulnerabilities: [{ cve: { id } }, { cve: { id } }] }, id).ok === false);
  const none = C.parseNvd({ totalResults: 0, vulnerabilities: [] }, id);
  check('NVD: an unknown id is found: false, no row', none.ok && none.found === false && none.row === null);
  check('NVD: totalResults 1 with no record is refused', C.parseNvd({ totalResults: 1, vulnerabilities: [] }, id).ok === false);
  const awaiting = C.parseNvd(nvd(id, {}), id);
  check('NVD: a known id with no score yet is found with no row', awaiting.ok && awaiting.found && awaiting.row === null);
  const v2only = C.parseNvd(nvd(id, { cvssMetricV2: [{ type: 'Primary', cvssData: { version: '2.0', baseScore: 10, vectorString: 'AV:N/AC:L/Au:N/C:C/I:C/A:C' } }] }), id);
  check('NVD: CVSS 2 is never read', v2only.ok && v2only.row === null);
  const offBand = C.parseNvd(nvd(id, { cvssMetricV31: [metric('3.1', 9.8, { data: { baseSeverity: 'LOW' } })] }), id);
  check('NVD: a severity that disagrees with the score is dropped and counted', offBand.ok && offBand.row === null && offBand.dropped === 1);
  const badVec = C.parseNvd(nvd(id, { cvssMetricV31: [metric('3.1', 7.5, { data: { vectorString: 'CVSS:3.1/<script>' } })] }), id);
  check('NVD: a malformed vector is dropped', badVec.ok && badVec.row === null && badVec.dropped === 1);
  const wrongVer = C.parseNvd(nvd(id, { cvssMetricV31: [metric('3.1', 7.5, { data: { vectorString: 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } })] }), id);
  check('NVD: a vector of another version is dropped', wrongVer.ok && wrongVer.row === null);
  check('NVD: a score with two decimals or out of range is not a score', C.cleanScore(7.55) === null && C.cleanScore(11) === null && C.cleanScore(-1) === null && C.cleanScore('9.8') === null && C.cleanScore(7.5) === 7.5);
  const pref = C.parseNvd(nvd(id, {
    cvssMetricV40: [metric('4.0', 9.3, { data: { vectorString: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H' } })],
    cvssMetricV31: [metric('3.1', 8.1, { top: { type: 'Secondary' } }), metric('3.1', 7.5)],
  }), id);
  check('NVD: Primary before Secondary, and 3.1 before 4.0', pref.ok && pref.row.score === 7.5 && pref.row.source === 'primary', j(pref));
  const sec = C.parseNvd(nvd(id, { cvssMetricV31: [metric('3.1', 8.1, { top: { type: 'Secondary' } })] }), id);
  check('NVD: a Secondary score is kept when there is no Primary', sec.ok && sec.row.source === 'secondary' && sec.row.score === 8.1);
  check('NVD: bands', ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].every((b, i) => C.severityFor([0, 3.9, 4, 7, 9][i]) === b));

  const ids = Array.from({ length: 150 }, (_, i) => `CVE-2026-${String(1000 + i)}`);
  const due = C.nvdDue(ids, new Map(), NOW);
  check('NVD: at most NVD_MAX_REQUESTS ids a pass', due.length === C.NVD_MAX_REQUESTS && C.NVD_MAX_REQUESTS === 100);
  const have = new Map([
    ['CVE-2026-0001', { fetchedAt: NOW - HOUR, scored: true }],
    ['CVE-2026-0002', { fetchedAt: NOW - 8 * DAY, scored: true }],
    ['CVE-2026-0003', { fetchedAt: NOW - 2 * DAY, scored: false }],
    ['CVE-2026-0004', { fetchedAt: NOW - HOUR, scored: false }],
  ]);
  const d2 = C.nvdDue(['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003', 'CVE-2026-0004', 'CVE-2026-0005', 'bad', 'CVE-2026-0005'], have, NOW);
  check('NVD: never asked first, then the oldest; fresh ones wait; bad and repeated ids are skipped', j(d2) === j(['CVE-2026-0005', 'CVE-2026-0002', 'CVE-2026-0003']), j(d2));
  check('NVD: the pace is under the public rate (5 in 30 s)', C.NVD_PACE_MS >= 6000);
}

// ── MSRC ─────────────────────────────────────────────────────────────────────
{
  const up = M.parseMsrcUpdates({ value: [
    { ID: '2026-Jun', CurrentReleaseDate: '2026-06-09T07:00:00Z' }, { ID: '2026-Jul', CurrentReleaseDate: '2026-07-14T07:00:00Z' },
    { ID: '2026-Aug', CurrentReleaseDate: '2026-08-11T07:00:00Z' }, { ID: '2026-Sep', CurrentReleaseDate: '2026-09-08T07:00:00Z' },
    { ID: '2026-Oct', CurrentReleaseDate: '2026-10-13T07:00:00Z' }, { ID: '2026-Nov', CurrentReleaseDate: '2026-11-10T07:00:00Z' },
    { ID: '2026-Dec', CurrentReleaseDate: '2026-12-08T08:00:00Z' }, { ID: '../etc', CurrentReleaseDate: '2026-12-08T08:00:00Z' },
    { ID: '2026-May', CurrentReleaseDate: 'yesterday' },
  ] });
  check('MSRC: the newest six months, newest first; bad rows dropped and counted', up.ok && j(up.docs.map((d) => d.id)) === j(['2026-Dec', '2026-Nov', '2026-Oct', '2026-Sep', '2026-Aug', '2026-Jul']) && up.dropped === 2, j(up));
  check('MSRC: a list with no monthly id is refused', M.parseMsrcUpdates({ value: [{ ID: 'x', CurrentReleaseDate: '2026-12-08T08:00:00Z' }] }).ok === false);
  check('MSRC: a document id is a month, nothing else', M.MSRC_DOC_RE.test('2026-Dec') && !M.MSRC_DOC_RE.test('2026-Dec/../x') && !M.MSRC_DOC_RE.test('2026-December'));

  const doc = {
    ProductTree: { FullProductName: [
      { ProductID: '12001', Value: 'Windows 11 Version 23H2 for x64-based Systems' },
      { ProductID: '12002', Value: 'Windows Server 2022' },
      { ProductID: '9001', Value: 'Microsoft Office 2019' },
    ] },
    Vulnerability: [
      { CVE: 'CVE-2026-1000', Remediations: [
        { Type: 2, FixedBuild: '10.0.22631.4602', ProductID: ['12001'], Description: { Value: '5048685' } },
        { Type: 2, FixedBuild: '10.0.22631.4500', ProductID: ['12001'], Description: { Value: '5048000' } },
        { Type: 2, FixedBuild: '10.0.20348.2966', ProductID: ['12002'], Description: { Value: '5048654' } },
        { Type: 2, FixedBuild: '16.0.1', ProductID: ['9001'] },
        { Type: 5, FixedBuild: '10.0.22631.1', ProductID: ['12001'] },
      ] },
      { CVE: 'CVE-2026-1001', Remediations: [{ Type: 2, FixedBuild: 'https://example.com', ProductID: ['12001'] }] },
      { CVE: 'not-a-cve', Remediations: [] },
    ],
  };
  const p = M.parseMsrcDoc(doc);
  check('MSRC: Windows fixes kept, the lowest fixed revision per CVE, build and family', p.ok && p.rows.length === 2
    && p.rows.some((r) => r.build === '22631' && r.family === 'client' && r.fixedRevision === 4500 && r.kb === 'KB5048000')
    && p.rows.some((r) => r.build === '20348' && r.family === 'server' && r.fixedRevision === 2966), j(p));
  check('MSRC: Office and non-fix remediations skipped; a bad build and a bad CVE dropped and counted', p.ok && p.dropped === 2, j(p));
  check('MSRC: a document with no Windows row is refused', M.parseMsrcDoc({ ProductTree: { FullProductName: [] }, Vulnerability: [] }).ok === false);
  check('MSRC: families', M.familyOf('Microsoft Windows Server 2022 Standard') === 'server' && M.familyOf('Microsoft Windows 11 Pro') === 'client' && M.familyOf('') === null);

  const rows = p.rows;
  const dev = (o = {}) => ({ platform: 'windows', agentVersion: '0.143.0', osCaption: 'Microsoft Windows 11 Pro', osBuild: '22631', osRevision: 4317, inventoryAt: NOW - HOUR, ...o });
  const be = (o, feed = 'fresh', r = rows) => M.buildExposure(dev(o), r, feed, NOW);
  const m = be({});
  check('build: a revision below the fix is a match with the CVE and its KB', m.state === 'matched' && m.cves.length === 1 && m.cves[0].cve === 'CVE-2026-1000' && m.cves[0].kb === 'KB5048000', j(m));
  check('build: at or above the fix is no match', be({ osRevision: 4500 }).state === 'no_match' && be({ osRevision: 9999 }).state === 'no_match');
  const order = [
    [be({ platform: 'linux' }), 'not_applicable', null],
    [be({}, 'off'), 'unknown', 'feed_off'],
    [be({}, 'stale'), 'unknown', 'feed_not_fresh'],
    [be({}, 'empty'), 'unknown', 'feed_not_fresh'],
    [be({ agentVersion: null }), 'unknown', 'agent_version_unknown'],
    [be({ agentVersion: '0.142.9' }), 'unknown', 'agent_too_old'],
    [be({ osRevision: null }), 'unknown', 'no_build'],
    [be({ osBuild: null }), 'unknown', 'no_build'],
    [be({ inventoryAt: NOW - 37 * HOUR }), 'unknown', 'stale_inventory'],
    [be({ osBuild: '26100' }), 'unknown', 'build_not_in_guide'],
    [be({ osCaption: 'Microsoft Windows Server 2022' , osBuild: '22631' }), 'unknown', 'build_not_in_guide'],
  ];
  order.forEach(([r, s, why], i) => check(`build: unknown order ${i} is ${s}/${why}`, r.state === s && r.reason === why, j(r)));
  check('build: unknown is never no match', order.every(([r]) => r.state !== 'no_match'));
  const sum = M.summariseBuilds([m, be({ osRevision: 4500 }), be({}, 'off'), be({ platform: 'mac' })]);
  check('build: the summary counts unknown apart, by reason', sum.matched === 1 && sum.noMatch === 1 && sum.unknown === 1 && sum.unknownBy.feed_off === 1 && sum.notApplicable === 1);

  // The ranking reads CVSS (the slot reserved in 0.125) and build matches; the scan's counts are untouched.
  const scan = V.deviceExposure({ platform: 'windows', agentVersion: '0.143.0', scannedAt: NOW - HOUR, pendingUpdates: [{ title: 'x', kb: 'KB1', severity: 'Critical', sizeBytes: 1, cves: ['CVE-2026-2000'] }] }, NOW);
  const t = V.tallyCves([scan], [m]);
  const t1000 = t.find((r) => r.cve === 'CVE-2026-1000');
  check('ranking: a build-matched CVE is counted as a build match, never as exposed', t1000 && t1000.exposed === 0 && t1000.buildMatched === 1, j(t));
  check('ranking: a scan CVE keeps its exposed count', t.find((r) => r.cve === 'CVE-2026-2000')?.exposed === 1);
  const row = (cve, o = {}) => ({ cve, exposed: 1, unconfirmed: 0, buildMatched: 0, kbs: [], kev: null, epss: null, cvss: null, ...o });
  const ranked = V.rankCves([row('CVE-2026-0001'), row('CVE-2026-0002', { cvss: { score: 9.8, version: '3.1', severity: 'CRITICAL' } }), row('CVE-2026-0003', { epss: { score: 0.1, percentile: 0.5, scoreDate: null } })]);
  check('ranking: EPSS, then CVSS, then the rest', j(ranked.map((r) => r.cve)) === j(['CVE-2026-0003', 'CVE-2026-0002', 'CVE-2026-0001']), j(ranked.map((r) => r.cve)));
}

// ── Exceptions ───────────────────────────────────────────────────────────────
{
  const fp = X.vulnFingerprint('CVE-2026-0001', 'windows_update', ['KB2', 'KB1', 'KB1', null]);
  check('exception: the fingerprint ignores order, repeats and blanks', fp === X.vulnFingerprint('CVE-2026-0001', 'windows_update', ['KB1', 'KB2']) && /^[0-9a-f]{64}$/.test(fp));
  check('exception: the fingerprint changes with the KBs and the source', fp !== X.vulnFingerprint('CVE-2026-0001', 'windows_update', ['KB1']) && fp !== X.vulnFingerprint('CVE-2026-0001', 'build_match', ['KB1', 'KB2']));
  check('exception: KEV acknowledgement for listed and for unknown, not for not listed', X.kevAckRequired('listed') && X.kevAckRequired('unknown') && !X.kevAckRequired('not_listed'));
  const e = (o = {}) => ({ id: 'e1', customerId: 'c1', cveId: 'CVE-2026-0001', source: 'windows_update', scopeKind: 'endpoint', endpointId: 'ep1', groupId: null, fingerprint: fp, kevAcknowledged: false, expiresAt: NOW + 10 * DAY, createdAt: NOW - DAY, endedAt: null, ...o });
  const v = (o = {}) => ({ endpointId: 'ep1', customerId: 'c1', cveId: 'CVE-2026-0001', source: 'windows_update', fingerprint: fp, groupIds: ['g1'], ...o });
  const st = (a, b, k = 'not_listed') => X.vulnStanding(a, b, k, NOW);
  check('exception: holds on its own evidence', st(e(), v()) === 'holds');
  check('exception: ended, expired, other CVE, other source, out of scope, changed evidence', st(e({ endedAt: NOW - 1 }), v()) === 'ended' && st(e({ expiresAt: NOW }), v()) === 'expired'
    && st(e(), v({ cveId: 'CVE-2026-0002' })) === 'other_cve' && st(e(), v({ source: 'build_match' })) === 'other_source'
    && st(e(), v({ endpointId: 'ep2' })) === 'out_of_scope' && st(e(), v({ customerId: 'c2' })) === 'out_of_scope' && st(e(), v({ fingerprint: 'f'.repeat(64) })) === 'evidence_changed');
  check('exception: a group exception holds only on its members, a customer one never across businesses', st(e({ scopeKind: 'group', endpointId: null, groupId: 'g1' }), v({ endpointId: 'ep9' })) === 'holds'
    && st(e({ scopeKind: 'group', endpointId: null, groupId: 'g2' }), v()) === 'out_of_scope'
    && st(e({ scopeKind: 'customer', endpointId: null }), v({ endpointId: 'ep9' })) === 'holds'
    && st(e({ scopeKind: 'customer', endpointId: null }), v({ customerId: 'c2' })) === 'out_of_scope');
  check('exception: a now-listed CVE never acknowledged stops holding; acknowledged holds', st(e(), v(), 'listed') === 'kev_unacknowledged' && st(e({ kevAcknowledged: true }), v(), 'listed') === 'holds');
  const pick = X.pickVulnException([e({ id: 'c', scopeKind: 'customer', endpointId: null, expiresAt: NOW + 100 * DAY }), e({ id: 'p' }), e({ id: 'q', expiresAt: NOW + 20 * DAY })], v(), 'not_listed', NOW);
  check('exception: the narrowest scope, then the latest expiry', pick?.id === 'q', j(pick));
  check('exception: none holds → null', X.pickVulnException([e({ endedAt: NOW })], v(), 'not_listed', NOW) === null);
  const end = (a, cur, k = 'not_listed') => X.vulnEndingFor(a, cur, k, NOW);
  check('exception: ends expired, kev_listed, evidence_changed (fixed or other KBs)', end(e({ expiresAt: NOW - 1 }), v()) === 'expired' && end(e(), v(), 'listed') === 'kev_listed'
    && end(e(), 'absent') === 'evidence_changed' && end(e(), v({ fingerprint: '0'.repeat(64) })) === 'evidence_changed');
  check('exception: undecided evidence ends nothing; the same evidence ends nothing', end(e(), null) === null && end(e(), v()) === null && end(e({ kevAcknowledged: true }), v(), 'listed') === null);
  check('exception: unknown KEV status ends nothing', end(e(), v(), 'unknown') === null);
  check('exception: a group or customer exception is never ended by one computer', end(e({ scopeKind: 'group', endpointId: null, groupId: 'g1' }), 'absent') === null && end(e({ scopeKind: 'customer', endpointId: null }), 'absent') === null);
  check('exception: states', X.vulnExceptionState({ endedAt: null, expiresAt: NOW + 1 }, NOW) === 'active' && X.vulnExceptionState({ endedAt: null, expiresAt: NOW }, NOW) === 'expired' && X.vulnExceptionState({ endedAt: 1, expiresAt: NOW + 1 }, NOW) === 'ended');
  check('exception: §117\'s reason and expiry rules are reused', EX.cleanReason('ok') === null && !!EX.cleanReason('Vendor fix not yet tested') && EX.expiryFor(0, NOW) === null && EX.expiryFor(366, NOW) === null && EX.expiryFor(365, NOW) === NOW + 365 * DAY);
}

// ── Purity, hosts, migration ─────────────────────────────────────────────────
{
  const imports = (s) => [...s.matchAll(/^import[^;]*?from '([^']+)'/gm)].map((m) => m[1]);
  check('vuln-cvss.ts imports only ./vulnerabilities', j(imports(src('security-center', 'vuln-cvss.ts'))) === j(['./vulnerabilities']), j(imports(src('security-center', 'vuln-cvss.ts'))));
  const mi = imports(src('security-center', 'vuln-msrc.ts'));
  check('vuln-msrc.ts imports only ./vulnerabilities', j(mi) === j(['./vulnerabilities']), j(mi));
  check('vuln-exceptions.ts imports only node:crypto and ./exceptions', j(imports(src('security-center', 'vuln-exceptions.ts')).sort()) === j(['./exceptions', 'node:crypto']), j(imports(src('security-center', 'vuln-exceptions.ts'))));
  for (const f of ['vuln-cvss.ts', 'vuln-msrc.ts', 'vuln-exceptions.ts']) {
    const s = src('security-center', f);
    check(`${f} reads no clock or environment`, !/Date\.now|new Date\(\)|process\.env/.test(s));
  }
  const client = src('security-center', 'feeds', 'client.ts');
  const hosts = [...new Set([...client.matchAll(/https:\/\/([a-z0-9.-]+)/g)].map((m) => m[1]))].sort();
  check('client: exactly the four fixed hosts', j(hosts) === j(['api.first.org', 'api.msrc.microsoft.com', 'services.nvd.nist.gov', 'www.cisa.gov']), j(hosts));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0132_vulnerability_sentry', 'migration.sql'), 'utf8');
  const list = (re) => { const m = re.exec(sql); return m ? m[1].split(',').map((x) => x.trim().replace(/'/g, '')) : null; };
  check('0132: the feeds agree with FEEDS, in order', j(list(/"VulnFeedSetting_feed_check" CHECK \("feed" IN \(([^)]*)\)\)/)) === j(V.FEEDS) && j(V.FEEDS) === j(['kev', 'epss', 'nvd', 'msrc']));
  check('0132: both new feeds are made off', /VALUES \('nvd', false\), \('msrc', false\)/.test(sql));
  check('0132: sources, end reasons and KEV statuses agree, in order', j(list(/"VulnException_source_check" CHECK \("source" IN \(([^)]*)\)\)/)) === j(X.VULN_SOURCES)
    && j(list(/"endReason" IN \(([^)]*)\)/)) === j(X.VULN_END_REASONS) && j(list(/"kevAtGrant" IN \(([^)]*)\)/)) === j(X.KEV_STATUSES));
  check('0132: CVSS versions, severities and sources agree, in order', j(list(/"version" IN \(([^)]*)\)/)) === j(C.CVSS_VERSIONS) && j(list(/"severity" IN \(([^)]*)\)/)) === j(C.CVSS_SEVERITIES) && j(list(/"source" IN \('primary'[^)]*\)/.exec(sql) ? /"source" IN \(('primary'[^)]*)\)/ : /x^/)) === j(C.CVSS_SOURCES));
  check('0132: families agree', j(list(/"VulnMsrcFix_family_check" CHECK \("family" IN \(([^)]*)\)\)/)) === j(M.FAMILIES));
  check('0132: an unacknowledged grant must be not_listed', /"kevAtGrant" = 'not_listed' OR "kevAcknowledged"/.test(sql));
  check('0132: 365 days at most; an exception is only ended', /INTERVAL '365 days'/.test(sql) && /an exception is only ended, never edited/.test(sql));
  check('0132: the vector CHECK is CVSS_VECTOR_RE', sql.includes(`"vector" ~ '${C.CVSS_VECTOR_RE.source.replace(/\\\//g, '/')}'`), C.CVSS_VECTOR_RE.source);
}

if (failures.length) {
  console.error(`unit-vuln-sentry: ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  FAIL ${f}`);
  process.exit(1);
}
console.log(`unit-vuln-sentry: ${passed} passed`);
