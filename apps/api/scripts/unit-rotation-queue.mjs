#!/usr/bin/env node
// Unit proof (0.205, §199, sec.rotation-queue-fairness) for the rotate-after-use
// queue's selection logic:
//
//   node apps/api/scripts/unit-rotation-queue.mjs     (after `npx nest build`)
//
// - remote-access/rotation-queue.ts is pure (no imports, no clock, no
//   environment);
// - runPass, over 3,000 synthetic computers of which 1,500 that will never be
//   staged (not due, policy off, held) sort ahead of 1,200 due ones: every due
//   computer is staged within passesToVisit(n) passes, the cursor wraps, at
//   most ROTATE_AFTER_USE_BATCH are staged in one pass and a pass stops on the
//   row that reached the cap (none is skipped), at most ROTATE_AFTER_USE_SCAN
//   rows are visited in one pass, and the 0.194 selection (the 200 oldest,
//   then filtered) stages none of them;
// - a failure backs off exponentially (5, 10, 20, 40 minutes, capped at six
//   hours), is given up after ROTATE_AFTER_USE_MAX_ATTEMPTS and is then never
//   tried again for that release; a new release starts again from nothing;
// - the database read and the guard after it agree (the SQL clauses named);
// - the sweep's switch and test-only retry base, and the lease.
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const Q = require(join(here, '..', 'dist', 'remote-access', 'rotation-queue.js'));
const S = require(join(here, '..', 'dist', 'endpoints', 'rotate-after-use.service.js'));
const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = JSON.stringify;
const MIN = 60_000, HOUR = 3_600_000;

// ── Pure ─────────────────────────────────────────────────────────────────────
{
  const s = read('apps', 'api', 'src', 'remote-access', 'rotation-queue.ts');
  check('rotation-queue.ts imports nothing', !/^import\s/m.test(s) && !/require\(/.test(s));
  check('it reads no clock or environment', !/Date\.now\(|new Date\(|process\.env/.test(s));
  check('the limits: 200 staged, pages of 200, 2,000 visited, 5 attempts, a two-minute lease',
    Q.ROTATE_AFTER_USE_BATCH === 200 && Q.ROTATE_AFTER_USE_PAGE === 200 && Q.ROTATE_AFTER_USE_SCAN === 2000 && Q.ROTATE_AFTER_USE_MAX_ATTEMPTS === 5 && Q.SWEEP_LEASE_MS === 120_000);
  check('the service re-exports the same batch', S.ROTATE_AFTER_USE_BATCH === Q.ROTATE_AFTER_USE_BATCH);
  check('0171 caps attempts at the same number', /CHECK \("attempts" >= 0 AND "attempts" <= 5\)/.test(read('apps', 'api', 'prisma', 'migrations', '0171_rotate_after_use_queue', 'migration.sql')));
}

// ── Back-off and the bound on retries ───────────────────────────────────────
{
  check('back-off: 5, 10, 20, 40 minutes', J([1, 2, 3, 4].map((n) => Q.retryDelayMs(n) / MIN)) === J([5, 10, 20, 40]));
  check('back-off: capped at six hours', Q.retryDelayMs(10) === 6 * HOUR && Q.retryDelayMs(100) === 6 * HOUR && Q.retryDelayMs(0) === 5 * MIN);
  check('a test base of one second doubles the same way', J([1, 2, 3, 4].map((n) => Q.retryDelayMs(n, 1000))) === J([1000, 2000, 4000, 8000]));
  const now = 1_000_000_000;
  const seq = [];
  let attempts = 0;
  for (let i = 0; i < 7; i++) {
    const f = Q.afterFailure(attempts, now, 1000);
    seq.push([f.attempts, f.state, f.nextAttemptAt === null ? null : f.nextAttemptAt - now]);
    attempts = f.attempts;
    if (f.state === 'failed') break;
  }
  check('failures: retrying with 1, 2, 4, 8 s, then failed at the fifth, with no next attempt',
    J(seq) === J([[1, 'retrying', 1000], [2, 'retrying', 2000], [3, 'retrying', 4000], [4, 'retrying', 8000], [5, 'failed', null]]), J(seq));
  check('attempts never pass the maximum', Q.afterFailure(5, now).attempts === 5 && Q.afterFailure(5, now).state === 'failed');
  const job = (state, disclosedAt, attemptsN, next = null) => ({ state, disclosedAt, attempts: attemptsN, nextAttemptAt: next });
  check('a failed job keeps that release out for good', Q.jobWaits(job('failed', 100, 5), 100, now));
  check('a retrying job waits out its back-off, then is visited', Q.jobWaits(job('retrying', 100, 2, now + 1), 100, now) && !Q.jobWaits(job('retrying', 100, 2, now), 100, now));
  check('held and staged jobs never keep a computer out', !Q.jobWaits(job('held', 100, 0), 100, now) && !Q.jobWaits(job('staged', 100, 1), 100, now));
  check('a job about an earlier release counts for nothing', !Q.jobWaits(job('failed', 99, 5), 100, now) && Q.attemptsFor(job('failed', 99, 5), 100) === 0);
  check('attempts carry over within one release (not after a success)', Q.attemptsFor(job('retrying', 100, 3, now), 100) === 3 && Q.attemptsFor(job('staged', 100, 1), 100) === 0);
  check('an error is recorded as one line of at most 200 characters', Q.errorText(new Error(`a\n  b ${'x'.repeat(400)}`)).length === 200 && !/\n/.test(Q.errorText(new Error('a\nb'))) && Q.errorText(null) === 'unknown error');
}

// ── Fairness: 3,000 computers, the ineligible sorting first ─────────────────
//
// A tiny model of the database and the sweep. `rows` is what the database
// lets through (§199's SQL): a staged row leaves it (pendingPassword), a row
// in back-off or given up leaves it (the job clause). `kind` is what only the
// application can decide: not_due (the hold, or the policy is off) or held
// (a pause); due ones are staged. Ids are zero-padded, so id order is the
// order they sort in; disclosedAt makes the ineligible the OLDEST too.
function world({ due = 1200, notDue = 1000, held = 500, other = 300, failing = new Set() } = {}) {
  const rows = [];
  let i = 0;
  const add = (kind, n) => { for (let k = 0; k < n; k++, i++) rows.push({ id: `n${String(i).padStart(5, '0')}`, kind, disclosedAt: i, job: null }); };
  add('not_due', notDue);
  add('held', held);
  add('due', due);
  add('not_due', other); // more that never rotate, after the due ones: the wrap goes past them
  for (const r of rows) if (failing.has(r.id)) r.failing = true;
  return rows;
}
function sweepModel(rows, { clock = { now: 0 }, baseMs = Q.RETRY_BASE_MS, opts = {} } = {}) {
  const live = new Map(rows.map((r) => [r.id, r]));
  const staged = new Map(); // id -> pass number
  const tries = new Map();
  let cursor = '';
  let pass = 0;
  const scannedPerPass = [], stagedPerPass = [];
  let wraps = 0;
  const deps = {
    async page(after, limit) {
      const out = [];
      for (const r of [...live.values()].sort((a, b) => (a.id < b.id ? -1 : 1))) {
        if (r.id <= after) continue;
        if (Q.jobWaits(r.job, r.disclosedAt, clock.now)) continue; // the job clause
        out.push(r);
        if (out.length === limit) break;
      }
      return out;
    },
    async classify(page) { return new Map(page.map((r) => [r.id, r.kind])); },
    async stage(r) {
      tries.set(r.id, (tries.get(r.id) ?? 0) + 1);
      if (r.failing) {
        const f = Q.afterFailure(Q.attemptsFor(r.job, r.disclosedAt), clock.now, baseMs);
        r.job = { state: f.state, disclosedAt: r.disclosedAt, attempts: f.attempts, nextAttemptAt: f.nextAttemptAt };
        return 'failed';
      }
      staged.set(r.id, pass);
      live.delete(r.id); // pendingPassword is set: the database no longer lets it through
      return 'staged';
    },
  };
  return {
    staged, tries, live,
    get cursor() { return cursor; }, get pass() { return pass; }, get wraps() { return wraps; }, scannedPerPass, stagedPerPass,
    async run() {
      pass++;
      const r = await Q.runPass(deps, { cursor, ...opts });
      cursor = r.cursor;
      if (r.wrapped) wraps++;
      scannedPerPass.push(r.scanned);
      stagedPerPass.push(r.staged);
      return r;
    },
  };
}

{
  const rows = world();
  const due = rows.filter((r) => r.kind === 'due');
  check('the world: 3,000 computers, 1,500 never-staged ahead of 1,200 due (and 300 after)', rows.length === 3000 && due.length === 1200 && rows.findIndex((r) => r.kind === 'due') === 1500);

  // The 0.194 selection: the 200 oldest releases, then filtered.
  const old = [...rows].sort((a, b) => a.disclosedAt - b.disclosedAt).slice(0, 200).filter((r) => r.kind === 'due');
  check('0.194\'s selection (200 oldest, then filtered) finds none of the due computers, on any pass', old.length === 0);

  const m = sweepModel(rows);
  const bound = Q.passesToVisit(rows.length);
  let first = null;
  while (m.staged.size < due.length && m.pass < bound + 10) { const r = await m.run(); if (first === null) first = r; }
  check(`every one of the 1,200 due computers is staged, within passesToVisit(3000) = ${bound} passes`, m.staged.size === 1200 && m.pass <= bound, `${m.staged.size} staged in ${m.pass} passes`);
  check('each staged exactly once', [...m.tries.values()].every((n) => n === 1) && m.tries.size === 1200);
  check('no pass stages more than ROTATE_AFTER_USE_BATCH', Math.max(...m.stagedPerPass) <= Q.ROTATE_AFTER_USE_BATCH, J(m.stagedPerPass));
  check('no pass visits more than ROTATE_AFTER_USE_SCAN', Math.max(...m.scannedPerPass) <= Q.ROTATE_AFTER_USE_SCAN, J(m.scannedPerPass));
  check('the first pass visits 2,000 and stages the first 200 due (the 1,500 ahead cannot hold them back)', first.scanned <= 2000 && first.staged === 200 && first.notDue === 1000 && first.held === 500, J(first));
  check('a pass stops on the row that reached the cap: the next starts right after it, so none is passed over', [...m.staged.entries()].every(([id, p]) => {
    const i = due.findIndex((r) => r.id === id); return p === Math.floor(i / 200) + 1;
  }));
  // Keep sweeping: the cursor reaches the end and wraps.
  const before = m.wraps;
  for (let k = 0; k < 3; k++) await m.run();
  check('the cursor wraps at the end and starts again from the beginning', m.wraps > before && m.wraps >= 1);

  // Due computers appearing BEHIND the cursor are reached after the wrap.
  const late = sweepModel(world({ due: 0, notDue: 2500, held: 0, other: 500 }));
  await late.run(); // cursor now part-way
  check('mid-way: the cursor stands after the 2,000th row', late.cursor === 'n01999', late.cursor);
  const behind = [...late.live.values()].slice(0, 5);
  for (const r of behind) r.kind = 'due'; // their hold passes now, behind the cursor
  let p = 0;
  while ([...behind].some((r) => !late.staged.has(r.id)) && p < Q.passesToVisit(3000)) { await late.run(); p++; }
  check(`computers due behind the cursor are staged after the wrap, within ${Q.passesToVisit(3000)} passes`, behind.every((r) => late.staged.has(r.id)), `${p} passes`);

  // Two hundred due that keep failing ahead of the rest cannot starve them.
  const failing = new Set(due.slice(0, 200).map((r) => r.id));
  const fw = world({ failing });
  const fm = sweepModel(fw, { clock: { now: 0 } });
  const clock = { now: 0 };
  const fm2 = sweepModel(fw, { clock, baseMs: 1000 });
  let passes = 0;
  while (fm2.staged.size < 1000 && passes < 50) { await fm2.run(); clock.now += 500; passes++; }
  check('200 failing stagings ahead of 1,000 others do not starve them (failures do not count towards the cap)', fm2.staged.size === 1000 && passes <= Q.passesToVisit(3000) + 1, `${fm2.staged.size} in ${passes}`);
  while (passes < 200) { await fm2.run(); clock.now += 500; passes++; }
  const failedJobs = fw.filter((r) => r.failing);
  check('each failing computer is tried exactly ROTATE_AFTER_USE_MAX_ATTEMPTS times, then given up', failedJobs.every((r) => fm2.tries.get(r.id) === 5 && r.job.state === 'failed' && r.job.nextAttemptAt === null),
    J([...new Set(failedJobs.map((r) => `${fm2.tries.get(r.id)}:${r.job.state}`))]));
  // A new release starts again.
  failedJobs[0].disclosedAt += 1_000_000; failedJobs[0].failing = false;
  await fm2.run(); await fm2.run();
  check('a new release of a given-up computer is tried again from nothing', fm2.staged.has(failedJobs[0].id));
  void fm;
}

// ── The database read and the guard after it agree ─────────────────────────
{
  const svc = read('apps', 'api', 'src', 'endpoints', 'rotate-after-use.service.ts');
  const sql = (svc.match(/\$queryRaw<[\s\S]*?>`([\s\S]*?)`;/) ?? ['', ''])[1];
  const has = (re) => re.test(sql);
  check('SQL: a release at least an hour old, none staged, a device secret', has(/n\."passwordDisclosedAt" IS NOT NULL AND n\."passwordDisclosedAt" <= \$\{releasedBefore\}/) && has(/n\."pendingPassword" IS NULL/) && has(/n\."agentSecretHash" IS NOT NULL/));
  check('SQL: no acknowledgement since the release', has(/\(n\."rotationAckAt" IS NULL OR n\."rotationAckAt" < n\."passwordDisclosedAt"\)/));
  check('SQL: assigned, not archived, not Managed Secure Access (any state)', has(/e\."status" <> 'ARCHIVED' AND e\."tenantId" IS NOT NULL AND e\."customerId" IS NOT NULL/) && has(/NOT EXISTS \(SELECT 1 FROM "MsaManagedComputer" m WHERE m\."endpointId" = e\."id"\)/));
  check('SQL: not Linux or macOS, and the standard-agent rule', has(/!~\* \$\{READ_ONLY_OS_SQL\}/) && has(/\$\{standardMayChange\}::boolean OR/));
  check('SQL: not in back-off and not given up, for this release only', has(/j\."disclosedAt" <> n\."passwordDisclosedAt"/) && has(/j\."state" = 'retrying' AND j\."nextAttemptAt" <= \$\{at\}/) && !/'failed'/.test(sql));
  check('SQL: keyset, in id order, limited', has(/WHERE n\."id" > \$\{after\}/) && has(/ORDER BY n\."id"\s+LIMIT \$\{limit\}/));
  // The regular expression lets through nothing readOnlyAgentOs would stage… and refuses only what it refuses.
  const P = require(join(here, '..', 'dist', 'common', 'platform.js'));
  const pg = /^\s*(linux|(macos|mac|darwin|osx|os x)([^a-z0-9_]|$))/i; // READ_ONLY_OS_SQL as JavaScript (~* is case-insensitive)
  check('the service\'s read-only pattern is the one tested here', svc.includes("const READ_ONLY_OS_SQL = '^\\\\s*(linux|(macos|mac|darwin|osx|os x)([^a-z0-9_]|$))';"));
  const names = ['Windows', 'windows 11', 'Win32', 'linux', 'Linux Mint', 'linuxish', 'macOS', 'mac', 'Mac OS X', 'macintosh', 'darwin', 'osx', 'OS X', ' macos', 'FreeBSD', '', 'machine'];
  check('the database never drops a platform the application would stage', names.every((n) => !pg.test(n) || !!P.readOnlyAgentOs(n)), names.filter((n) => pg.test(n) && !P.readOnlyAgentOs(n)).join());
  check('the guard still runs after the read (readOnlyAgentOs, the standard-agent rule, jobWaits)', /!readOnlyAgentOs\(n\.endpoint\.platform\)/.test(svc) && /!jobWaits\(n\.job, n\.passwordDisclosedAt\.getTime\(\), now\)/.test(svc));
}

// ── The switch, the retry base, the lease ───────────────────────────────────
{
  const c = S.rotateAfterUseSweepConfig;
  check('ROTATE_AFTER_USE_SWEEP is still exact', c({}).enabled && !c({ ROTATE_AFTER_USE_SWEEP: 'off' }).enabled && c({ ROTATE_AFTER_USE_SWEEP: 'OFF' }).enabled);
  check('the retry base is a test-only setting', c({ ROTATE_AFTER_USE_RETRY_BASE_SECONDS: '1' }).retryBaseMs === undefined
    && c({ NODE_ENV: 'test', ROTATE_AFTER_USE_RETRY_BASE_SECONDS: '1' }).retryBaseMs === 1000 && c({ NODE_ENV: 'test' }).retryBaseMs === undefined);
  const svc = read('apps', 'api', 'src', 'endpoints', 'rotate-after-use.service.ts');
  check('the lease is one conditional UPDATE on the database clock, renewed only by its owner', /WHERE "id" = \$\{SWEEP_ID\} AND \("leaseUntil" IS NULL OR "leaseUntil" < \(now\(\) AT TIME ZONE 'UTC'\)\)/.test(svc)
    && /WHERE "id" = \$\{SWEEP_ID\} AND "leaseOwner" = \$\{this\.owner\}/.test(svc));
  check('the cursor is saved only while the lease is ours', /where: \{ id: SWEEP_ID, leaseOwner: this\.owner \},\s*data: \{\s*cursor: result\.cursor/.test(svc));
  check('the sweep writes no RustdeskNode and no password itself', !/rustdeskNode\.(update|updateMany|create|upsert|delete|deleteMany)\(/.test(svc) && !/pendingPassword:/.test(svc));
}

console.log(`rotation queue: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);
