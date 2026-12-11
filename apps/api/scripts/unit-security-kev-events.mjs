#!/usr/bin/env node
// Tests for 0.136 (Beacon, §128): KEV exposure changes and the
// kev.exposure_changed security webhook event (sec.webhooks-kev-events), and
// a device's score band history on its Security tab
// (sec.score-band-history-view). Run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-kev-events.mjs
//
// No database and no network. Covered: when an exposure opens or ends (only
// with the KEV feed on and fresh, only from a decided scan; unknown, stale,
// not assessed and an off or stale feed hold, never end); the causes; the
// bound; what the event carries (ids, a CVE id, closed values, dates and
// times; a wider source object adds nothing; an inconsistent row is
// refused); the closed event list in webhooks.ts and migration 0125; the
// history's CHECKs and triggers; and the band history's words.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const src = (...p) => readFileSync(join(here, '..', 'src', ...p), 'utf8');
const W = dist('security-webhooks', 'webhooks.js');
const X = dist('security-center', 'kev-exposure.js');
const V = dist('security-center', 'vulnerabilities.js');
const B = dist('security-center', 'band-changes.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const HOUR = 3_600_000;
const T = Date.UTC(2026, 11, 7, 10, 0, 0);
const EP = 'cmendpoint00000001';
const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0125_kev_exposure_events', 'migration.sql'), 'utf8');
const list = (re, s = sql) => [...(re.exec(s)?.[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);

// A device's stored scan, as the API stores it, through vulnerabilities.ts's own deviceExposure.
const upd = (cves, kb = 'KB5000001') => ({ title: 'Cumulative update', kb, severity: 'Critical', cves });
const exposure = (pending, { scannedAt = T - HOUR, agentVersion = '0.136.0', platform = 'Windows 11 Pro' } = {}) =>
  V.deviceExposure({ platform, agentVersion, scannedAt, pendingUpdates: pending }, T);
const K1 = 'CVE-2024-21351', K2 = 'CVE-2024-30051', N1 = 'CVE-2024-11111';
const KEV = new Set([K1, K2]);
const changes = (o) => X.kevExposureChanges({ feed: 'fresh', kev: KEV, open: [], ...o });

// ── When an exposure opens and ends ─────────────────────────────────────────
{
  const e = exposure([upd([K1, N1])]);
  check('a fresh scan naming a KEV CVE opens one exposure, cause offered; a CVE the catalogue does not list opens nothing',
    e.state === 'exposed' && j(changes({ exposure: e }).changes) === j([{ cveId: K1, exposed: true, cause: 'offered' }]));
  check('an exposure already open is not opened again', changes({ exposure: e, open: [K1] }).changes.length === 0);
  check('a fresh scan no longer naming it ends it (not_offered)',
    j(changes({ exposure: exposure([upd([N1])]), open: [K1] }).changes) === j([{ cveId: K1, exposed: false, cause: 'not_offered' }]));
  const none = exposure([]);
  check('a fresh scan naming nothing (none reported) ends every open exposure', none.state === 'none_reported'
    && j(changes({ exposure: none, open: [K1, K2] }).changes.map((c) => [c.cveId, c.exposed, c.cause])) === j([[K1, false, 'not_offered'], [K2, false, 'not_offered']]));
  check('a CVE the catalogue no longer lists ends with kev_removed, though the scan still names it',
    j(X.kevExposureChanges({ feed: 'fresh', kev: new Set([K2]), open: [K1], exposure: e }).changes) === j([{ cveId: K1, exposed: false, cause: 'kev_removed' }]));
  check('ends come first, then opens, each in CVE order',
    j(changes({ exposure: exposure([upd([K2])]), open: [K1] }).changes.map((c) => `${c.exposed ? '+' : '-'}${c.cveId}`)) === j([`-${K1}`, `+${K2}`]));
  check('a malformed CVE id in the history or the scan is never recorded',
    changes({ exposure: exposure([upd(['CVE-24-1', 'cve-2024-21351'])]), open: ['not-a-cve'] }).changes.length === 0);
}

// ── Holds: nothing opens and nothing ends ──────────────────────────────────
{
  const e = exposure([upd([K1])]);
  for (const [feed, why] of [['off', 'feed_off'], ['empty', 'feed_not_fresh'], ['stale', 'feed_not_fresh']]) {
    const r = X.kevExposureChanges({ feed, kev: KEV, open: [K2], exposure: e });
    check(`the KEV feed ${feed}: held (${why}); nothing opens and nothing ends`, r.hold === why && r.changes.length === 0, j(r));
  }
  const stale = exposure([upd([K1])], { scannedAt: T - 37 * HOUR });
  check('a stale scan is unknown, and its CVEs (unconfirmed) never open one', stale.state === 'unknown' && stale.reason === 'stale_scan'
    && j(X.kevExposureChanges({ feed: 'fresh', kev: KEV, open: [], exposure: stale })) === j({ hold: 'unknown', changes: [] }));
  check('unknown is never "not exposed": a stale scan ends no open exposure', X.kevExposureChanges({ feed: 'fresh', kev: KEV, open: [K1, K2], exposure: stale }).changes.length === 0);
  for (const [o, why] of [[{ agentVersion: '0.117.9' }, 'agent_too_old'], [{ agentVersion: null }, 'agent_version_unknown'], [{ scannedAt: null }, 'no_scan']]) {
    const ex = exposure([upd([K1])], o);
    check(`unknown (${why}) holds: nothing opens or ends`, ex.reason === why && X.kevExposureChanges({ feed: 'fresh', kev: KEV, open: [K2], exposure: ex }).changes.length === 0);
  }
  const mac = exposure([upd([K1])], { platform: 'macOS 15' });
  check('not Windows is not assessed, and holds', X.kevExposureChanges({ feed: 'fresh', kev: KEV, open: [K1], exposure: mac }).hold === 'not_assessed');
  check('the feed is checked before the computer', X.kevHold('off', { state: 'unknown' }) === 'feed_off' && X.kevHold('stale', { state: 'not_applicable' }) === 'feed_not_fresh');
  check('only a fresh feed and a decided scan decide', X.kevHold('fresh', { state: 'exposed' }) === null && X.kevHold('fresh', { state: 'none_reported' }) === null);
  check('feed states are vulnerabilities.ts\'s: fresh only within 72 hours of a success, off when switched off',
    V.feedState({ enabled: true, lastSuccessAt: T - 71 * HOUR }, T) === 'fresh' && V.feedState({ enabled: true, lastSuccessAt: T - 73 * HOUR }, T) === 'stale'
      && V.feedState({ enabled: false, lastSuccessAt: T }, T) === 'off' && V.feedState({ enabled: true, lastSuccessAt: null }, T) === 'empty');
}

// ── Bounded ────────────────────────────────────────────────────────────────
{
  const many = Array.from({ length: 300 }, (_, i) => `CVE-2024-${String(10000 + i)}`);
  const r = X.kevExposureChanges({ feed: 'fresh', kev: new Set(many), open: [], exposure: { state: 'exposed', cves: many.map((cve) => ({ cve, updates: [] })) } });
  check('at most MAX_KEV_CHANGES (200) rows a visit; the rest on the next', X.MAX_KEV_CHANGES === 200 && r.changes.length === 200);
  check('closed lists', j(X.KEV_CAUSES) === j(['offered', 'not_offered', 'kev_removed']) && j(X.KEV_END_CAUSES) === j(['not_offered', 'kev_removed'])
    && j(X.KEV_HOLDS) === j(['feed_off', 'feed_not_fresh', 'not_assessed', 'unknown']) && X.CVE_RE === V.CVE_RE);
}

// ── The event ──────────────────────────────────────────────────────────────
{
  const at = new Date(T), scannedAt = new Date(T - HOUR);
  const open = { endpointId: EP, cveId: K1, exposed: true, cause: 'offered', scannedAt, kevDateAdded: '2024-02-13', kevDueDate: '2024-03-05', ransomware: true, at };
  const ev = W.eventData('kev.exposure_changed', { ...open, hostname: 'ALICE-PC', title: 'Cumulative update', kb: 'KB5000001', epss: 0.97 });
  check('kev.exposure_changed: exactly ids, the CVE id, closed values, dates and times',
    j(Object.keys(ev ?? {})) === j(['device_id', 'cve_id', 'exposed', 'cause', 'kev_date_added', 'kev_due_date', 'known_ransomware', 'scanned_at', 'changed_at']), j(ev));
  check('kev.exposure_changed: the values', ev?.device_id === EP && ev.cve_id === K1 && ev.exposed === true && ev.cause === 'offered'
    && ev.kev_date_added === '2024-02-13' && ev.known_ransomware === true && ev.scanned_at === scannedAt.toISOString() && ev.changed_at === at.toISOString());
  check('kev.exposure_changed: a wider source object adds nothing (no hostname, update title, KB or EPSS)', !/ALICE|Cumulative|KB5000001|0\.97/.test(j(ev)));
  const end = W.eventData('kev.exposure_changed', { endpointId: EP, cveId: K1, exposed: false, cause: 'not_offered', scannedAt, kevDateAdded: null, kevDueDate: null, ransomware: null, at });
  check('an end carries no catalogue facts', end?.exposed === false && end.cause === 'not_offered' && end.kev_date_added === null && end.known_ransomware === null);
  const bad = (o) => W.eventData('kev.exposure_changed', { ...open, ...o }) === null;
  check('a malformed CVE id refuses the row', bad({ cveId: 'CVE-24-1' }) && bad({ cveId: 'cve-2024-21351' }) && bad({ cveId: `${K1} ` }));
  check('an unlisted cause refuses the row', bad({ cause: 'patched' }) && bad({ cause: 'offered ' }));
  check('an open that is not `offered`, or an end that is, refuses the row', bad({ cause: 'not_offered' }) && W.eventData('kev.exposure_changed', { ...open, exposed: false, cause: 'offered', kevDateAdded: null, kevDueDate: null, ransomware: null }) === null);
  check('an open without its catalogue facts, or an end with them, refuses the row',
    bad({ kevDateAdded: null }) && bad({ ransomware: 'yes' }) && bad({ kevDueDate: '2024-3-5' })
      && W.eventData('kev.exposure_changed', { ...open, exposed: false, cause: 'kev_removed' }) === null);
  check('a bad device id or time refuses the row', bad({ endpointId: 'ALICE PC' }) && bad({ exposed: 'true' }) && (() => { try { return bad({ at: new Date(NaN) }); } catch { return true; } })());
}

// ── The closed event list ──────────────────────────────────────────────────
{
  const SEVEN = ['finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift', 'exception.expiring', 'score.band_changed', 'kev.exposure_changed'];
  // 0.156 (§148) appended remediation.closed; these seven keep their order.
  check('seven events, the first six unchanged and in order (an eighth after them from 0.156)', j(W.WEBHOOK_EVENTS.slice(0, 7)) === j(SEVEN) && j(W.WEBHOOK_EVENTS.slice(7)) === '["remediation.closed"]');
  check('kev.exposure_changed has its own source and label', W.SOURCE_EVENT.kev_exposure === 'kev.exposure_changed' && j(W.SOURCES.slice(6, 7)) === '["kev_exposure"]'
    && /known-exploited/.test(W.EVENT_LABEL['kev.exposure_changed']));
  check('the test event is still not subscribable', !W.WEBHOOK_EVENTS.includes('webhook.test') && W.parseEvents(['webhook.test']) === null && W.parseEvents(['kev.exposure_changed'])?.[0] === 'kev.exposure_changed');
  check('0125: subscriptions and deliveries name the seven, in order, never the test',
    j(list(/"events" <@ ARRAY\[([^\]]*)\]/)) === j(SEVEN) && /cardinality\("events"\) BETWEEN 1 AND 7/.test(sql)
      && j(list(/"SecurityWebhookDelivery_type" CHECK \(\s*"type" IN \(([^)]*)\)\s*\)/)) === j(SEVEN) && !/'webhook\.test'/.test(sql));
  check('0125: the source keys name the seven sources, twice',
    (sql.match(/\^\(finding\|exception_granted\|exception_ended\|drift\|exception_expiring\|score_band\|kev_exposure\):/g) ?? []).length === 2 && W.SOURCES.slice(0, 7).join('|') === 'finding|exception_granted|exception_ended|drift|exception_expiring|score_band|kev_exposure');
}

// ── 0125's history ─────────────────────────────────────────────────────────
{
  check('0125: CVE_RE\'s pattern, and the causes in order', (sql.match(/"cveId" ~ '([^']+)'/) ?? [])[1] === V.CVE_RE.source
    && j(list(/"SecurityKevExposureChange_cause" CHECK \("cause" IN \(([^)]*)\)\)/)) === j(X.KEV_CAUSES));
  check('0125: an open carries the catalogue\'s facts and an end none; an end follows an open',
    /\("exposed" AND "cause" = 'offered' AND "kevDateAdded" IS NOT NULL AND "kevDueDate" IS NOT NULL AND "ransomware" IS NOT NULL\)/.test(sql)
      && /"SecurityKevExposureChange_follows" CHECK \("exposed" OR "previousId" IS NOT NULL\)/.test(sql));
  check('0125: a chain per computer and CVE (unique previous, one first row), never edited, in its business, gone with a moved computer',
    /CREATE UNIQUE INDEX "SecurityKevExposureChange_previousId_key"/.test(sql) && /CREATE UNIQUE INDEX "SecurityKevExposureChange_first_key" ON "SecurityKevExposureChange"\("endpointId", "cveId"\) WHERE "previousId" IS NULL/.test(sql)
      && /NEW\."previousId" IS DISTINCT FROM last\.id OR NEW\."exposed" = last\."exposed" OR NEW\."at" <= last\."at"/.test(sql)
      && /BEFORE UPDATE ON "SecurityKevExposureChange"/.test(sql) && /BEFORE INSERT ON "SecurityKevExposureChange"\s+FOR EACH ROW EXECUTE FUNCTION security_finding_same_business\(\)/.test(sql)
      && /DELETE FROM "SecurityKevExposureChange" WHERE "endpointId" = NEW\.id;/.test(sql));
  check('0125 changes no other history and no 0123 rule', !/ALTER TABLE "(SecurityScoreBandChange|SecurityException|VulnKev|VulnFeedSetting|EndpointScoreDaily)"|security_webhook_delivery_same_business/.test(sql.replace(/^--.*$/gm, '')));
}

// ── Purity and the one writer ──────────────────────────────────────────────
{
  const code = (s) => s.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  const imports = (f) => [...f.matchAll(/^import\b[^;]*from '([^']+)';/gm)].map((m) => m[1]);
  const ke = src('security-center', 'kev-exposure.ts');
  check('kev-exposure.ts: one import (./vulnerabilities), no clock, no environment', j(imports(ke)) === j(['./vulnerabilities']) && !/Date\.now\(|new Date\(|process\.|require\(/.test(code(ke)));
  const svc = src('security-center', 'security-kev-exposure.service.ts');
  check('the service reads the feed and the catalogue, and writes only its own history', !/\.(vulnFeedSetting|vulnKev|vulnEpss|endpoint|endpointInventory)\.(create|createMany|update|updateMany|upsert|delete|deleteMany)\(/.test(svc)
    // 0.137 (§129): afterKevRefresh reads which computers' histories name a CVE that moved (a third call, a read).
    && (code(svc).match(/\.securityKevExposureChange\.(\w+)\(/g) ?? []).join() === '.securityKevExposureChange.findMany(,.securityKevExposureChange.create(,.securityKevExposureChange.findMany(');
  check('the service holds before reading the catalogue', code(svc).indexOf('kevHold(feed, exposure)') < code(svc).indexOf('vulnKev.findMany('));
}

// ── Band history, in words ─────────────────────────────────────────────────
{
  check('band words: null is not_enough_evidence', B.bandWord(null) === 'not_enough_evidence' && B.bandWord('good') === 'good');
  check('band direction: unknown whenever a side has no number', B.bandDirection(null, 'good') === 'unknown' && B.bandDirection('good', null) === 'unknown' && B.bandDirection('poor', 'good') === 'better');
  const svc = src('security-center', 'security-score-bands.service.ts');
  const fn = (svc.match(/\n {2}async forDevice\([\s\S]*?\n {2}\}\n/) ?? [''])[0];
  check('band history: computers:view, scope, visibility, then the read; bounded and newest first',
    /this\.acl\.assertCapability\(actor, 'computers:view'\);\s*await this\.acl\.assertEndpointInScope\(actor, endpointId, 'computers:view'\);\s*const ep = await this\.prisma\.endpoint\.findFirst\(\{ where: \{ AND: \[this\.acl\.endpointVisibilityWhere\(actor\), \{ id: endpointId \}\] \}/.test(fn)
      && /orderBy: \[\{ at: 'desc' \}, \{ id: 'desc' \}\], take: BAND_HISTORY_MAX \+ 1/.test(fn) && /export const BAND_HISTORY_MAX = 100;/.test(svc) && /export const BAND_HISTORY_DAYS = 90;/.test(svc)
      && !/\.(create|createMany|update|updateMany|upsert|delete|deleteMany)\(/.test(svc)
      && /from: bandWord\(fromBand\), to: bandWord\(toBand\), direction: bandDirection\(fromBand, toBand\)/.test(fn));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-kev-events: ${passed} passed`);
