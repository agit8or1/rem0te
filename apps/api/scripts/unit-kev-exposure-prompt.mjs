#!/usr/bin/env node
// Tests for 0.137 (Lookout, §129): KEV exposure recorded promptly
// (sec.kev-exposure-on-scan) and a device's KEV exposure history on its
// Security tab (sec.kev-exposure-history-view). Run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-kev-exposure-prompt.mjs
//
// No database and no network: SecurityKevExposureService runs against an
// in-memory stand-in for Prisma that records every call. Covered: which CVEs
// a KEV refresh moves (kevRefreshIds); a held computer takes no lock; every
// input is read again under the lock, so a newer scan stored by another path
// decides (the stale-input race); a row's time follows the row it follows;
// the scan path and the refresh path never throw, count failures and leave
// them to the sweep; the refresh asks at most KEV_REFRESH_MAX_COMPUTERS
// computers; migration 0126; the history route's scope and bound; and the
// console's words, which never say "not exposed".

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const src = (...p) => readFileSync(join(here, '..', 'src', ...p), 'utf8');
const X = dist('security-center', 'kev-exposure.js');
const { SecurityKevExposureService } = dist('security-center', 'security-kev-exposure.service.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const HOUR = 3_600_000;
const T = Date.UTC(2026, 11, 8, 10, 0, 0);
const K1 = 'CVE-2024-21351', K2 = 'CVE-2024-30051', K3 = 'CVE-2024-38063';
const code = (s) => s.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');

// ── kevRefreshIds: what a KEV refresh can have moved ───────────────────────
{
  check('fresh before: only the ids that entered or left, sorted',
    j(X.kevRefreshIds({ before: [K1, K2], after: [K2, K3], wasFresh: true })) === j([K1, K3].sort()));
  check('fresh before and nothing moved: nothing', X.kevRefreshIds({ before: [K1, K2], after: [K2, K1], wasFresh: true }).length === 0);
  check('not fresh before (every computer was held): every id on either side',
    j(X.kevRefreshIds({ before: [K1], after: [K2, K3], wasFresh: false })) === j([K1, K2, K3].sort())
      && j(X.kevRefreshIds({ before: [], after: [K2], wasFresh: false })) === j([K2]));
  check('a malformed id is never asked about', X.kevRefreshIds({ before: ['not-a-cve'], after: ['CVE-24-1', K1], wasFresh: true }).every((c) => X.CVE_RE.test(c)));
  check('the refresh bound is 500 computers', X.KEV_REFRESH_MAX_COMPUTERS === 500 && X.MAX_KEV_CHANGES === 200);
}

// ── An in-memory Prisma ───────────────────────────────────────────────────
function fakeDb(o = {}) {
  const calls = [];
  const state = {
    feed: o.feed ?? { enabled: true, lastSuccessAt: new Date(T - HOUR) },
    // What a read outside the lock sees, then what a read under it sees (another path stored a newer scan meanwhile).
    scans: o.scans ?? [[K1]],
    agent: o.agent ?? '0.136.0', platform: o.platform ?? 'Windows 11 Pro',
    kev: o.kev ?? [K1, K2],
    history: o.history ?? [],
    created: [],
  };
  let reads = 0;
  const endpointFindUnique = async () => {
    const cves = state.scans[Math.min(reads, state.scans.length - 1)];
    reads++;
    calls.push('endpoint.findUnique');
    return { tenantId: 't1', customerId: 'c1', platform: state.platform, agentVersion: state.agent, inventory: cves === null ? null : { pendingUpdates: [{ title: 'u', kb: 'KB1', severity: null, cves }], updatesCheckedAt: new Date(T - HOUR) } };
  };
  const client = (tag) => ({
    endpoint: { findUnique: endpointFindUnique },
    vulnFeedSetting: { findUnique: async () => { calls.push(`${tag}feed`); return state.feed; } },
    vulnKev: { findMany: async ({ where }) => { calls.push(`${tag}kev`); return state.kev.filter((c) => where.cveId.in.includes(c)).map((cveId) => ({ cveId, dateAdded: new Date('2024-02-13'), dueDate: new Date('2024-03-05'), ransomware: false })); } },
    securityKevExposureChange: {
      findMany: async (q) => {
        calls.push(`${tag}history`);
        if (q.distinct?.[0] === 'endpointId') return o.recordedIds ?? [];
        const byCve = new Map();
        for (const r of [...state.history].sort((a, b) => b.at - a.at)) if (!byCve.has(r.cveId)) byCve.set(r.cveId, r);
        return [...byCve.values()];
      },
      create: async ({ data }) => { calls.push(`${tag}create`); if (o.createThrows) throw o.createThrows; state.created.push(data); state.history.push(data); return data; },
    },
  });
  const db = client('');
  db.$transaction = async (fn) => { calls.push('$transaction'); return fn({ ...client('tx.'), $executeRaw: async (strings) => { calls.push(`lock:${strings.join('?').includes('pg_advisory_xact_lock') ? 'advisory' : '?'}`); return 1; } }); };
  db.$queryRaw = async () => { calls.push('$queryRaw'); if (o.queryThrows) throw new Error('db down'); return (o.scannedIds ?? []).map((id) => ({ id })); };
  return { db, calls, state };
}

// ── record: hold first, then everything again under the lock ────────────────
{
  const off = fakeDb({ feed: { enabled: false, lastSuccessAt: null } });
  check('a held computer (feed off) takes no lock and writes nothing', await new SecurityKevExposureService(off.db).record('e1', T) === 0 && !off.calls.includes('$transaction') && !off.calls.some((c) => /kev|create/.test(c)));
  const stale = fakeDb({ feed: { enabled: true, lastSuccessAt: new Date(T - 4 * 24 * HOUR) } });
  check('a stale feed holds too', await new SecurityKevExposureService(stale.db).record('e1', T) === 0 && !stale.calls.includes('$transaction'));
  const old = fakeDb({ agent: '0.117.0' });
  check('an agent older than 0.118 (unknown) holds', await new SecurityKevExposureService(old.db).record('e1', T) === 0 && !old.calls.includes('$transaction'));

  const ok = fakeDb();
  const n = await new SecurityKevExposureService(ok.db).record('e1', T);
  const lockAt = ok.calls.indexOf('lock:advisory');
  check('decided: the lock is taken before any input is read again, and the catalogue and history are read only under it',
    n === 1 && lockAt > ok.calls.indexOf('$transaction') && ok.calls.indexOf('tx.feed') > lockAt && ok.calls.indexOf('tx.kev') > lockAt && ok.calls.indexOf('tx.history') > lockAt
      && !ok.calls.includes('kev') && !ok.calls.includes('history'), j(ok.calls));
  check('the open is K1, offered, with the catalogue\'s facts', ok.state.created[0]?.cveId === K1 && ok.state.created[0].exposed && ok.state.created[0].cause === 'offered' && ok.state.created[0].kevDueDate instanceof Date);

  // The race the lock closes: the outer read saw a scan naming K1, but another path stored a newer scan naming nothing and
  // recorded the end before this caller got the lock. Deciding from the outer read would re-open K1.
  const race = fakeDb({ scans: [[K1], []], history: [
    { id: 'a', cveId: K1, exposed: true, at: new Date(T - 2 * HOUR) },
    { id: 'b', cveId: K1, exposed: false, at: new Date(T - 60_000) },
  ] });
  check('a newer scan stored by another path decides, not the one read before the lock: nothing re-opens',
    await new SecurityKevExposureService(race.db).record('e1', T - 120_000) === 0 && race.state.created.length === 0, j(race.state.created));
  const flip = fakeDb({ scans: [[K1], null] });
  check('a scan gone by the time the lock is held: nothing', await new SecurityKevExposureService(flip.db).record('e1', T) === 0 && flip.state.created.length === 0);

  // A row follows the row it follows in time, whichever clock wrote that one.
  const later = fakeDb({ scans: [[]], history: [{ id: 'a', cveId: K1, exposed: true, at: new Date(T + 5_000) }] });
  await new SecurityKevExposureService(later.db).record('e1', T);
  const end = later.state.created[0];
  check('an end recorded with an older clock is dated just after the open it follows', end && !end.exposed && end.previousId === 'a' && end.at.getTime() === T + 5_001, j(end));

  const dup = fakeDb({ createThrows: Object.assign(new Error('unique'), { code: 'P2002' }) });
  check('another writer recorded it first (unique): nothing, no error', await new SecurityKevExposureService(dup.db).record('e1', T) === 0);
}

// ── afterScan: never throws, counts, leaves the rest to the sweep ───────────
{
  const bad = fakeDb({ createThrows: new Error('boom') });
  const svc = new SecurityKevExposureService(bad.db);
  let threw = false;
  try { await new SecurityKevExposureService(bad.db).record('e1', T); } catch { threw = true; }
  check('record itself does throw on a database failure (the sweep counts it)', threw);
  check('afterScan returns 0 instead of throwing', await svc.afterScan('e1', T) === 0);
  const good = fakeDb();
  const svc2 = new SecurityKevExposureService(good.db);
  check('afterScan records like the sweep', await svc2.afterScan('e1', T) === 1);
  const t1 = svc.drainTally(), t2 = svc2.drainTally();
  check('the tally counts the failure and the recording, and is zeroed when drained',
    t1.scanFailed === 1 && t1.scanRecorded === 0 && t2.scanRecorded === 1 && j(svc.drainTally()) === j({ scanRecorded: 0, scanFailed: 0, refreshRecorded: 0, refreshFailed: 0, refreshDeferred: 0 }));
}

// ── afterKevRefresh: bounded, never throws ─────────────────────────────────
{
  const nothing = fakeDb();
  const r0 = await new SecurityKevExposureService(nothing.db).afterKevRefresh({ before: [K1], after: [K1], wasFresh: true }, T);
  check('nothing moved: no computer is read', r0.computers === 0 && !nothing.calls.includes('$queryRaw'));
  const many = fakeDb({ scannedIds: Array.from({ length: 501 }, (_, i) => `e${String(i).padStart(4, '0')}`), recordedIds: [{ endpointId: 'e9999' }] });
  const svc = new SecurityKevExposureService(many.db);
  const asked = [];
  svc.record = async (id) => { asked.push(id); if (id === 'e0003') throw new Error('one failed'); return 1; };
  const r = await svc.afterKevRefresh({ before: [K1], after: [K1, K2], wasFresh: true }, T);
  check('at most KEV_REFRESH_MAX_COMPUTERS asked, in id order; the rest deferred to the sweep', asked.length === 500 && r.computers === 500 && r.deferred === true && asked[0] === 'e0000' && !asked.includes('e9999'), j({ n: asked.length, r }));
  check('one computer failing is counted and the rest are still asked', r.failed === 1 && r.recorded === 499);
  const t = svc.drainTally();
  check('the refresh tally', t.refreshRecorded === 499 && t.refreshFailed === 1 && t.refreshDeferred === 1);
  const down = fakeDb({ queryThrows: true });
  const rd = await new SecurityKevExposureService(down.db).afterKevRefresh({ before: [], after: [K1], wasFresh: false }, T);
  check('the database down: no throw, counted', rd.failed === 1 && rd.computers === 0);
  const both = fakeDb({ scannedIds: ['e2'], recordedIds: [{ endpointId: 'e1' }, { endpointId: 'e2' }] });
  const svc3 = new SecurityKevExposureService(both.db);
  const asked3 = [];
  svc3.record = async (id) => { asked3.push(id); return 0; };
  await svc3.afterKevRefresh({ before: [K1, K2], after: [K2], wasFresh: true }, T);
  check('a computer named by its scan or by its history (an exposure the catalogue dropped) is asked once', j(asked3) === j(['e1', 'e2']));
}

// ── The service's source: one writing method, three ways in ───────────────
{
  const svc = code(src('security-center', 'security-kev-exposure.service.ts'));
  check('one writing method: create only inside record', (svc.match(/\.securityKevExposureChange\.create\(/g) ?? []).length === 1
    && svc.indexOf('tx.securityKevExposureChange.create(') > svc.indexOf('async record(') && svc.indexOf('tx.securityKevExposureChange.create(') < svc.indexOf('async afterScan('));
  check('afterScan and afterKevRefresh reach the history only through record', (svc.match(/this\.record\(/g) ?? []).length === 2);
  check('no logger, audit or outbound call in the service', !/Logger|console\.|AuditService|activityLog|safeGet|safePost|fetch\(/.test(svc));
  const inv = code(src('endpoint-inventory', 'endpoint-inventory.service.ts'));
  check('the inventory service asks after both scan writers, after the store', (inv.match(/this\.kevExposure\.afterScan\(endpointId\)/g) ?? []).length === 2
    && inv.indexOf('this.kevExposure.afterScan(endpointId)') > inv.indexOf('updatesCheckedAt: new Date(),')
    && /if \(!p\.data\.error\) await this\.kevExposure\.afterScan\(endpointId\);/.test(inv));
  const feed = code(src('security-center', 'feeds', 'vuln-feed.service.ts'));
  check('the feed asks after the catalogue is replaced and the success recorded', feed.indexOf('this.kevExposure.afterKevRefresh(') > feed.indexOf("await this.record('kev', at, 'OK'"));
}

// ── Migration 0126 ──────────────────────────────────────────────────────────
{
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0126_kev_exposure_on_scan', 'migration.sql'), 'utf8');
  const s125 = readFileSync(join(here, '..', 'prisma', 'migrations', '0125_kev_exposure_events', 'migration.sql'), 'utf8');
  const body = (t) => (t.match(/security_kev_exposure_change_follows\(\) RETURNS trigger[\s\S]*?END \$\$;/) ?? [''])[0];
  check('0126 re-makes the chain check with the writers\' lock first, the same key as the service',
    /CREATE OR REPLACE FUNCTION security_kev_exposure_change_follows\(\)/.test(sql)
      && /BEGIN\s+PERFORM pg_advisory_xact_lock\(hashtext\('kev-exposure:' \|\| NEW\."endpointId"\)\);/.test(sql)
      && /hashtext\(\$\{`kev-exposure:\$\{endpointId\}`\}\)/.test(src('security-center', 'security-kev-exposure.service.ts')));
  check('the rest of the chain check is 0125\'s, unchanged', body(sql).replace(/\s*PERFORM pg_advisory_xact_lock\([^;]*;/, '') === body(s125));
  check('0126 adds the history\'s index and changes nothing else', /CREATE INDEX "SecurityKevExposureChange_endpointId_at_idx" ON "SecurityKevExposureChange"\("endpointId", "at"\);/.test(sql)
    && !/ALTER TABLE|DROP |INSERT INTO|UPDATE "|DELETE FROM/.test(sql.replace(/^--.*$/gm, '')));
}

// ── The history route ──────────────────────────────────────────────────────
{
  const svc = code(src('security-center', 'security-kev-history.service.ts'));
  const ctl = src('security-center', 'security-kev-history.controller.ts');
  check('one GET under computers:view, on its own controller', /@Controller\('endpoints\/:id\/security-vulnerabilities\/kev-history'\)/.test(ctl) && (code(ctl).match(/@(Get|Post|Put|Patch|Delete)\(/g) ?? []).length === 1
    && /@Get\(\)\s*@RequireCapability\(CAP\.COMPUTERS_VIEW\)/.test(ctl));
  check('scope, then visibility, then the read; bounded and newest first',
    /this\.acl\.assertCapability\(actor, 'computers:view'\);\s*await this\.acl\.assertEndpointInScope\(actor, endpointId, 'computers:view'\);\s*const ep = await this\.prisma\.endpoint\.findFirst\(\{\s*where: \{ AND: \[this\.acl\.endpointVisibilityWhere\(actor\), \{ id: endpointId \}\] \}/.test(svc)
      && /orderBy: \[\{ at: 'desc' \}, \{ id: 'desc' \}\], take: KEV_HISTORY_MAX \+ 1,/.test(svc) && /export const KEV_HISTORY_MAX = 100;/.test(svc) && /export const KEV_HISTORY_DAYS = 90;/.test(svc));
  check('it writes nothing and never reads the catalogue', !/\.(create|createMany|update|updateMany|upsert|delete|deleteMany|\$executeRaw|\$queryRaw|\$transaction)\(|vulnKev|AuditService/.test(svc));
  check('it says why recording is held, from kev-exposure.ts\'s own hold', /const recording: KevRecording = !ep\.tenantId \|\| !ep\.customerId \? 'unassigned' : kevHold\(feed, exposure\);/.test(svc));
}

// ── The console's words ────────────────────────────────────────────────────
{
  const lib = readFileSync(join(here, '..', '..', 'web', 'lib', 'kev-history.ts'), 'utf8');
  check('lib/kev-history.ts is pure', !/^import\b/m.test(lib) && !/Date\.now|new Date|fetch\(/.test(code(lib)));
  // The pure module itself, transpiled as the console's build does.
  const ts = require('typescript');
  const out = ts.transpileModule(lib, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  const mod = {};
  new Function('exports', out)(mod);
  const holds = ['feed_off', 'feed_not_fresh', 'not_assessed', 'unknown', 'unassigned'];
  check('every cause and every hold has its words', j(Object.keys(mod.CAUSE_WORD)) === j(X.KEV_CAUSES) && j(Object.keys(mod.RECORDING_WORD)) === j(holds));
  const lines = [...holds.map((r) => mod.recordingLine({ recording: r, exposureReason: r === 'unknown' ? 'stale_scan' : null })), ...holds.map((r) => mod.emptyLine({ days: 90, recording: r })), mod.emptyLine({ days: 90, recording: null })];
  check('a held device says it may be exposed; an empty list never says "not exposed" as a fact',
    holds.every((r) => /may be exposed now/.test(mod.recordingLine({ recording: r, exposureReason: null }))) && lines.every((l) => !/^(the device is )?not exposed/i.test(l))
      && holds.every((r) => /does not mean the device is not exposed/.test(mod.emptyLine({ days: 90, recording: r }))) && /not a statement that the device is not exposed/.test(mod.emptyLine({ days: 90, recording: null })));
  check('unknown names its reason', /36 hours/.test(mod.recordingLine({ recording: 'unknown', exposureReason: 'stale_scan' })));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-kev-exposure-prompt: ${passed} passed`);
