#!/usr/bin/env node
/**
 * Weekly quality report (0.233, §225): a check is PASS only when its job
 * succeeded and the check itself wrote PASS. Missing, cancelled, skipped and
 * failed jobs, a job that wrote nothing, and an unknown state never become
 * PASS, and the overall state is PASS only when every check is.
 *
 * Also the measuring script's pure parts: the suites it runs are exactly the
 * ones CI's check job runs, the count parser, and the baseline judgements
 * (coverage, duplication, complexity, bundle). No network, no build.
 */
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const R = await import(pathToFileURL(join(ROOT, 'scripts/quality-report.mjs')).href);
const M = await import(pathToFileURL(join(ROOT, 'scripts/quality-measure.mjs')).href);

let passed = 0, failed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log(`  ok  ${name}`); } catch (e) { failed++; console.log(`  FAIL ${name}\n       ${e.message.split('\n').join('\n       ')}`); }
}

const PASS_FILE = { check: 'x', state: 'PASS', summary: 'fine' };
const GOOD_STARTUP_METRICS = { environment: 'ci', medianMs: 900, listenMedianMs: 850, failedRuns: 0, migrate: 'ok', runs: [1, 2, 3].map((run) => ({ run, ok: true, healthyMs: 900, listenMs: 850 })) };

test('a job missing from needs is NOT RUN, even with a PASS file', () => {
  for (const r of [undefined, null, '']) assert.equal(R.resolveCheckState(r, PASS_FILE).state, 'NOT RUN');
});
test('a cancelled job is NOT RUN, even with a PASS file', () => {
  assert.equal(R.resolveCheckState('cancelled', PASS_FILE).state, 'NOT RUN');
  assert.equal(R.resolveCheckState('cancelled', undefined, { expectsFile: false }).state, 'NOT RUN');
});
test('a skipped job is NOT RUN, even with a PASS file', () => {
  assert.equal(R.resolveCheckState('skipped', PASS_FILE).state, 'NOT RUN');
  assert.equal(R.resolveCheckState('skipped', undefined, { expectsFile: false }).state, 'NOT RUN');
});
test('a failed job is FAIL, even with a PASS file or none', () => {
  assert.equal(R.resolveCheckState('failure', PASS_FILE).state, 'FAIL');
  assert.equal(R.resolveCheckState('failure', undefined).state, 'FAIL');
  assert.equal(R.resolveCheckState('failure', { state: 'WARNING' }).state, 'FAIL');
  assert.equal(R.resolveCheckState('failure', undefined, { expectsFile: false }).state, 'FAIL');
});
test('a successful job that wrote no result is UNAVAILABLE', () => {
  assert.equal(R.resolveCheckState('success', undefined).state, 'UNAVAILABLE');
});
test('an unknown job result or file state is UNAVAILABLE', () => {
  assert.equal(R.resolveCheckState('neutral', PASS_FILE).state, 'UNAVAILABLE');
  for (const s of ['pass', 'OK', 'passed', 'SUCCESS', '', undefined]) assert.equal(R.resolveCheckState('success', { state: s }).state, 'UNAVAILABLE', String(s));
});
test('success keeps the check\'s own state, every one of them', () => {
  for (const s of R.STATES) assert.equal(R.resolveCheckState('success', { state: s }).state, s);
});
test('a job judged only by its result is PASS only on success', () => {
  assert.equal(R.resolveCheckState('success', undefined, { expectsFile: false }).state, 'PASS');
});
test('no non-success job result maps to PASS, with any file', () => {
  for (const job of [undefined, null, '', 'cancelled', 'skipped', 'failure', 'neutral', 'timed_out']) {
    for (const file of [undefined, PASS_FILE, { state: 'NOT APPLICABLE' }]) {
      for (const expectsFile of [true, false]) assert.notEqual(R.resolveCheckState(job, file, { expectsFile }).state, 'PASS', `${job} ${JSON.stringify(file)}`);
    }
  }
});
test('overall: FAIL wins, PASS only when all are PASS or NOT APPLICABLE, nothing at all is NOT RUN', () => {
  assert.equal(R.overallState(['PASS', 'FAIL', 'NOT RUN']), 'FAIL');
  assert.equal(R.overallState(['PASS', 'NOT APPLICABLE']), 'PASS');
  for (const s of ['WARNING', 'NOT RUN', 'UNAVAILABLE']) assert.equal(R.overallState(['PASS', s]), 'WARNING', s);
  assert.equal(R.overallState([]), 'NOT RUN');
});
test('an empty run (no needs, no files) reports nothing as PASS', () => {
  const r = R.buildReport({});
  assert.equal(r.overall, 'WARNING');
  assert.ok(r.checks.length >= 10);
  assert.ok(r.checks.every((c) => c.state === 'NOT RUN'), JSON.stringify(r.checks.map((c) => c.state)));
  assert.notEqual(r.overall, 'PASS');
  assert.equal(r.notRun.length, r.checks.length);
  assert.equal(r.tests.passed, null);
});
test('a full successful run with PASS files is PASS; one cancelled job is not', () => {
  const needs = Object.fromEntries([...new Set(R.CHECKS.map((c) => c.job))].map((j) => [j, { result: 'success' }]));
  const results = Object.fromEntries(R.CHECKS.map((c) => [c.check, { check: c.check, state: 'PASS', summary: 'ok' }]));
  // 0.236.1: a start-up PASS must carry its runs (startupState); here it does.
  results.startup.metrics = GOOD_STARTUP_METRICS;
  assert.equal(R.buildReport({ needs, results }).overall, 'PASS');
  const r = R.buildReport({ needs: { ...needs, regression: { result: 'cancelled' } }, results });
  assert.equal(r.overall, 'WARNING');
  assert.deepEqual(r.checks.filter((c) => c.job === 'regression').map((c) => c.state), ['NOT RUN', 'NOT RUN', 'NOT RUN', 'NOT RUN', 'NOT RUN', 'NOT RUN']);
  assert.equal(r.tests.state, 'NOT RUN');
  const f = R.buildReport({ needs: { ...needs, scans: { result: 'failure' } }, results });
  assert.equal(f.overall, 'FAIL');
});
test('the report carries the required fields', () => {
  const r = R.buildReport({ meta: { repo: 'o/r', version: '1.2.3', commit: 'abc', date: '2026-12-17' } });
  for (const k of ['repo', 'version', 'commit', 'date', 'tools', 'tests', 'coverage', 'dependencyFindings', 'qualityWarnings', 'performance', 'notRun', 'limitations']) assert.ok(k in r, k);
  const md = R.markdown(r);
  assert.match(md, /Weekly quality report: WARNING/);
  assert.match(md, /Did not run or could not be measured/);
  assert.doesNotMatch(md, /\*\*PASS\*\*/);
});
test('result files are read from a directory tree, single and grouped', () => {
  const d = mkdtempSync(join(tmpdir(), 'qr-'));
  mkdirSync(join(d, 'a'));
  writeFileSync(join(d, 'a', 'one.json'), JSON.stringify({ check: 'duplication', state: 'PASS' }));
  writeFileSync(join(d, 'two.json'), JSON.stringify({ checks: [{ check: 'complexity', state: 'FAIL' }, { check: 'startup', state: 'NOT RUN' }] }));
  writeFileSync(join(d, 'bad.json'), '{not json');
  const r = R.readResults(d);
  assert.deepEqual(Object.keys(r).sort(), ['complexity', 'duplication', 'startup']);
});

// ── the measuring script ────────────────────────────────────────────────────

const ci = readFileSync(join(ROOT, '.github/workflows/ci.yml'), 'utf8');
test('the regression suites are every unit suite CI\'s check job runs, and none twice', () => {
  const suites = M.ciUnitSuites(ci).map((a) => a[a.length - 1]);
  const check = /\n {2}check:\n([\s\S]*?)(?=\n {2}[a-z][\w-]*:\n)/.exec(ci)[1];
  const named = new Set([...check.matchAll(/^\s+(?:run:\s+)?node (?:--[\w-]+\s+)*((?:apps\/(?:api|web)\/)?scripts\/unit-[\w-]+\.mjs)/gm)].map((m) => m[1]));
  for (const m of check.matchAll(/&& node ((?:apps\/(?:api|web)\/)?scripts\/unit-[\w-]+\.mjs)/g)) named.add(m[1]);
  assert.ok(suites.length > 150, `${suites.length}`);
  assert.equal(new Set(suites).size, suites.length);
  assert.deepEqual([...new Set(suites)].sort(), [...named].sort());
  assert.ok(suites.includes('apps/api/scripts/unit-quality-report.mjs'), 'this suite runs in CI');
});
test('flags before a suite are kept (strip-types suites)', () => {
  const s = M.ciUnitSuites(ci).find((a) => a[a.length - 1] === 'scripts/unit-security-scans.mjs');
  assert.deepEqual(s, ['--experimental-strip-types', '--no-warnings', 'scripts/unit-security-scans.mjs']);
});
test('counts: the last "N passed, M failed" line a suite prints, or null', () => {
  assert.deepEqual(M.parseCounts('a: 3 passed, 0 failed\nb: 12 passed, 1 failed'), { passed: 12, failed: 1, skipped: null });
  assert.deepEqual(M.parseCounts('7 passed, 0 failed, 2 skipped'), { passed: 7, failed: 0, skipped: 2 });
  assert.equal(M.parseCounts('all good'), null);
});

const base = {
  tolerances: { coveragePoints: 0.5, duplicationPoints: 0.25, bundleWarnPercent: 10 },
  targets: { coverageOverall: 80, coverageSecurity: 95, duplicationPercent: 5 },
  coverage: { overall: { lines: { pct: 40 } }, security: { lines: { pct: 50 } } },
  duplication: { percent: 3 },
  complexity: { functionsOverThreshold: 10, filesOverLines: 2 },
  bundle: { clientJsBytes: 1000 },
};
const cov = (o, s) => ({ overall: { lines: { pct: o } }, security: { lines: { pct: s } } });
test('coverage: a drop beyond the tolerance fails; within it warns for the unmet target; no baseline warns', () => {
  assert.equal(M.judgeCoverage(cov(39.4, 50), base).state, 'FAIL');
  assert.equal(M.judgeCoverage(cov(40, 49.4), base).state, 'FAIL');
  assert.equal(M.judgeCoverage(cov(39.6, 49.6), base).state, 'WARNING');
  assert.equal(M.judgeCoverage(cov(85, 96), base).state, 'PASS');
  assert.equal(M.judgeCoverage(cov(85, 96), {}).state, 'WARNING');
});
test('duplication: above baseline plus tolerance fails; at or over the target warns', () => {
  assert.equal(M.judgeDuplication(3.26, base).state, 'FAIL');
  assert.equal(M.judgeDuplication(3.25, base).state, 'PASS');
  assert.equal(M.judgeDuplication(5.1, { ...base, duplication: { percent: 5 } }).state, 'WARNING');
  assert.equal(M.judgeDuplication(1, {}).state, 'WARNING');
});
test('complexity: any increase in either count fails', () => {
  assert.equal(M.judgeComplexity({ functionsOverThreshold: 11, filesOverLines: 2 }, base).state, 'FAIL');
  assert.equal(M.judgeComplexity({ functionsOverThreshold: 10, filesOverLines: 3 }, base).state, 'FAIL');
  assert.equal(M.judgeComplexity({ functionsOverThreshold: 9, filesOverLines: 2 }, base).state, 'PASS');
  assert.equal(M.judgeComplexity({ functionsOverThreshold: 0, filesOverLines: 0 }, {}).state, 'WARNING');
});
test('bundle: warns above +10%, never fails', () => {
  assert.equal(M.judgeBundle(1101, base).state, 'WARNING');
  assert.equal(M.judgeBundle(1100, base).state, 'PASS');
  assert.equal(M.judgeBundle(5000, {}).state, 'WARNING');
});
test('security-sensitive files are chosen by API directory', () => {
  assert.ok(M.isSecurityFile('/x/apps/api/src/auth/auth.service.ts'));
  assert.ok(M.isSecurityFile('apps/api/src/msa/grants.ts'));
  assert.ok(!M.isSecurityFile('apps/api/src/dashboard/overview.service.ts'));
  assert.ok(!M.isSecurityFile('apps/api/src/authx/a.ts'));
});
test('toolchains: Node from the CI pins against the schedule; Go and Rust are UNAVAILABLE offline', () => {
  const rows = M.toolchainStatus({ ciYml: "node-version: 22\nnode-version: '20'\nnode-version: 19", goMod: 'go 1.27\ntoolchain go1.27.5\n', today: '2026-12-17' });
  const by = Object.fromEntries(rows.map((r) => [r.toolchain, r.state]));
  assert.equal(by['Node 20'], 'FAIL');
  assert.equal(by['Node 22'], 'PASS');
  assert.equal(by['Node 19'], 'UNAVAILABLE');
  assert.equal(by['Go 1.27.5'], 'UNAVAILABLE');
  assert.equal(by['Rust (launcher)'], 'UNAVAILABLE');
  assert.equal(M.toolchainStatus({ ciYml: 'node-version: 22', goMod: '', today: '2027-02-01' })[0].state, 'WARNING');
});
test('lifecycle tables: reviewed within 180 days PASS, older WARNING, past a year FAIL, unreadable UNAVAILABLE (0.302)', () => {
  const app = (d) => `export const LIFECYCLE_TABLE_REVIEWED = '${d}';`;
  const os = (d) => `export const OS_TABLE_REVIEWED = '${d}';`;
  const st = (a, o, today) => M.lifecycleTableStatus({ appSrc: app(a), osSrc: os(o), today }).map((r) => r.state);
  assert.deepEqual(st('2026-12-20', '2026-11-20', '2027-01-01'), ['PASS', 'PASS']);
  assert.deepEqual(st('2026-12-20', '2026-11-20', '2027-05-20'), ['PASS', 'WARNING']);
  assert.deepEqual(st('2026-12-20', '2025-11-20', '2027-01-01'), ['PASS', 'FAIL']);
  assert.equal(M.lifecycleTableStatus({ appSrc: 'nothing', osSrc: os('2026-11-20'), today: '2027-01-01' })[0].state, 'UNAVAILABLE');
  assert.equal(M.LIFECYCLE_REVIEW_DAYS, 180);
});
test('lifecycle tables: the real sources carry a readable review date', () => {
  const rows = M.lifecycleTableStatus({ appSrc: readFileSync(join(ROOT, 'apps/api/src/security-center/app-lifecycle.ts'), 'utf8'), osSrc: readFileSync(join(ROOT, 'apps/api/src/diagnostics-catalog/interpret.ts'), 'utf8'), today: '2026-12-27' });
  assert.ok(rows.every((r) => r.reviewed && r.state !== 'UNAVAILABLE'), JSON.stringify(rows));
  assert.ok(R.CHECKS.some((c) => c.check === 'lifecycle-tables' && c.job === 'dependencies'));
});
test('deprecated packages are read from the lockfile and marked production or not', () => {
  const lock = [
    'importers:', '', '  apps/api:', '    dependencies:', '      a:', '        specifier: ^1', '        version: 1.0.0', '', '  apps/web:', '    dependencies: {}', '',
    'packages:', '', '  a@1.0.0:', '    resolution: {integrity: x}', '    deprecated: use b', '', "  '@s/c@2.0.0':", '    resolution: {integrity: y}', "    deprecated: 'gone'", '',
    'snapshots:', '', '  a@1.0.0: {}', '', "  '@s/c@2.0.0': {}", '',
  ].join('\n');
  assert.deepEqual(M.lockDeprecations(lock), [{ package: 'a@1.0.0', message: 'use b', production: true }, { package: '@s/c@2.0.0', message: 'gone', production: false }]);
});
test('the committed baseline exists and holds measured figures with how they were measured', () => {
  const b = JSON.parse(readFileSync(join(ROOT, 'docs/quality-baseline.json'), 'utf8'));
  for (const k of ['coverage', 'duplication', 'complexity', 'bundle']) {
    assert.ok(b[k]?.measuredAt && b[k]?.commit && b[k]?.how, `${k} carries measuredAt, commit and how`);
  }
  assert.equal(typeof b.coverage.overall.lines.pct, 'number');
  assert.equal(typeof b.coverage.security.lines.pct, 'number');
  assert.equal(typeof b.duplication.percent, 'number');
  assert.equal(typeof b.complexity.functionsOverThreshold, 'number');
  assert.equal(typeof b.bundle.clientJsBytes, 'number');
  assert.equal(b.startup.state, 'NOT RUN');
  assert.ok(b.startup.reason.length > 20);
});

// ── API start-up time (0.236.1, §232) ──────────────────────────────────────

const runsOf = (...ms) => ms.map((v, i) => (v === null ? { run: i + 1, ok: false, healthyMs: null, error: 'the API exited (1) before it answered' } : { run: i + 1, ok: true, healthyMs: v, listenMs: v - 50 }));
const sBase = { tolerances: { startupWarnPercent: 50 }, startup: { environment: 'ci', medianMs: 1000 } };
test('start-up: a failed migration or any failed start is FAIL, however fast the others were', () => {
  assert.equal(M.judgeStartup({ migrate: 'failed', runs: [], environment: 'ci' }, sBase).state, 'FAIL');
  assert.equal(M.judgeStartup({ migrate: 'failed', runs: runsOf(500, 500, 500), environment: 'ci' }, sBase).state, 'FAIL');
  assert.equal(M.judgeStartup({ runs: runsOf(500, null, 500), environment: 'ci' }, sBase).state, 'FAIL');
  assert.equal(M.judgeStartup({ runs: runsOf(null), environment: 'ci' }, sBase).state, 'FAIL');
  assert.match(M.judgeStartup({ runs: runsOf(500, null, 500, null), environment: 'ci' }, sBase).notes[0], /^2 of 4 starts failed: the API exited/);
});
test('start-up: no start attempted is UNAVAILABLE; no failed start, with or without a baseline, is ever PASS unless compared', () => {
  assert.equal(M.judgeStartup({ runs: [], environment: 'ci' }, sBase).state, 'UNAVAILABLE');
  for (const b of [null, {}, { startup: { state: 'NOT RUN', medianMs: null } }, { startup: { environment: 'local', medianMs: 1000 } }]) {
    const j = M.judgeStartup({ runs: runsOf(900, 950, 1000), environment: 'ci' }, b);
    assert.equal(j.state, 'WARNING', JSON.stringify(b));
    assert.equal(j.medianMs, 950);
  }
  // A local run is not compared with the CI baseline.
  assert.equal(M.judgeStartup({ runs: runsOf(900), environment: 'local' }, sBase).state, 'WARNING');
});
test('start-up: against a same-environment baseline, PASS up to +50%, WARNING above it', () => {
  assert.equal(M.judgeStartup({ runs: runsOf(1400, 1500, 1600), environment: 'ci' }, sBase).state, 'PASS');
  const w = M.judgeStartup({ runs: runsOf(1400, 1501, 1600), environment: 'ci' }, sBase);
  assert.equal(w.state, 'WARNING');
  assert.equal(w.change, 50.1);
  assert.equal(M.judgeStartup({ runs: runsOf(100), environment: 'ci' }, sBase).state, 'PASS');
});
test('start-up: no mix of runs that includes a failure is PASS (matrix)', () => {
  for (const runs of [runsOf(null), runsOf(1, null), runsOf(null, 1, 1), runsOf(1, 1, 1, 1, null)]) {
    for (const b of [sBase, null]) for (const environment of ['ci', 'local']) {
      assert.notEqual(M.judgeStartup({ runs, environment }, b).state, 'PASS');
    }
  }
});
test('start-up: the median of an odd and an even number of starts', () => {
  assert.equal(M.median([5, 1, 3]), 3);
  assert.equal(M.median([4, 1, 3, 2]), 2.5);
  assert.equal(M.median([]), null);
});
test('start-up: only a database named scratch or test is used', () => {
  assert.ok(M.isScratchDatabase('postgresql://u:p@127.0.0.1:5432/rem0te_quality_scratch'));
  assert.ok(M.isScratchDatabase('postgresql://u:p@h/rem0te_e2e_test?schema=public'));
  for (const u of ['postgresql://u:p@h/rem0te', 'postgresql://u:p@h/', 'not a url', '']) assert.ok(!M.isScratchDatabase(u), u);
  assert.equal(M.databaseName('postgresql://u:p@h:1/abc?x=1'), 'abc');
});
test('start-up: every sweep switch is found in the source, intervals are not switches, and the audit sealer is off too', () => {
  assert.deepEqual(M.sweepSwitches(["if (process.env.FOO_SWEEP === 'off') x; const s = process.env.FOO_SWEEP_SECONDS;", "envOff('BAR_SWEEP') && `BAZ_SWEEP`"]),
    ['AUDIT_SEALER', 'BAR_SWEEP', 'BAZ_SWEEP', 'FOO_SWEEP']);
});
const apiSrc = execFileSync('git', ['ls-files', '-z', '--', 'apps/api/src'], { cwd: ROOT, encoding: 'utf8' }).split('\0').filter((f) => f.endsWith('.ts'));
const switches = M.sweepSwitches(apiSrc.map((f) => readFileSync(join(ROOT, f), 'utf8')));
test('start-up: the switches read from the API include every sweep a test stack turns off (run-e2e.sh, e2e-ui.mjs)', () => {
  const e2e = readFileSync(join(ROOT, 'scripts/run-e2e.sh'), 'utf8') + readFileSync(join(ROOT, 'apps/web/scripts/e2e-ui.mjs'), 'utf8');
  const named = new Set([...e2e.matchAll(/\b([A-Z][A-Z0-9_]*_SWEEP)(?:=off|: 'off')/g)].map((m) => m[1]));
  assert.ok(named.size > 20, `${named.size}`);
  for (const n of named) assert.ok(switches.includes(n), `${n} is off in a test stack but not found in apps/api/src`);
  for (const n of ['STALE_SWEEP', 'SNAPSHOT_SWEEP', 'SSO_SESSION_SWEEP', 'TERMINAL_SWEEP', 'ACTION_RETRY_SWEEP', 'MONITOR_SWEEP']) assert.ok(switches.includes(n), n);
});
test('start-up: the environment is a test stack\'s: NODE_ENV=test, every switch off, nothing inherited but PATH and HOME', () => {
  const env = M.startupEnv({ port: 45123, databaseUrl: 'postgresql://u:p@127.0.0.1/x_scratch', secrets: { JWT_SECRET: 'a', LAUNCHER_TOKEN_SECRET: 'b', ENCRYPTION_KEY: 'c' }, switches, base: { PATH: '/bin', HOME: '/h' } });
  assert.equal(env.NODE_ENV, 'test');
  assert.equal(env.PORT, '45123');
  assert.equal(env.AGENT_AUTO_UPDATE, 'off');
  assert.equal(env.MSA_GRANTS, 'off');
  for (const n of switches) assert.equal(env[n], 'off', n);
  assert.equal(env.JWT_SECRET, 'a');
  const before = process.env.QUALITY_TEST_LEAK; process.env.QUALITY_TEST_LEAK = 'x';
  try { assert.ok(!('QUALITY_TEST_LEAK' in M.startupEnv({ port: 1, databaseUrl: '', secrets: {}, switches: [] }))); } finally { if (before === undefined) delete process.env.QUALITY_TEST_LEAK; else process.env.QUALITY_TEST_LEAK = before; }
  assert.ok(!M.STARTUP_FORBIDDEN_PORTS.some((p) => p >= 1024 && p < 3000));
  for (const p of [443, 3000, 3001, 4000, 4001]) assert.ok(M.STARTUP_FORBIDDEN_PORTS.includes(p), `${p}`);
});
test('start-up: the scratch secrets are three different keys the API\'s own secret rules accept (§173, §176)', () => {
  const sets = Array.from({ length: 20 }, () => M.scratchSecrets());
  for (const s of sets) {
    assert.equal(new Set(Object.values(s)).size, 3);
    assert.notEqual(s.LAUNCHER_TOKEN_SECRET, s.JWT_SECRET);
    assert.match(s.ENCRYPTION_KEY, /^[0-9a-f]{64}$/);
  }
  // A repeated draw is retried, never returned.
  let i = 0; const seq = ['a', 'a', 'b', 'c', 'd', 'e'].map((x) => x.repeat(64));
  assert.deepEqual(Object.values(M.scratchSecrets(() => seq[i++])), ['c', 'd', 'e'].map((x) => x.repeat(64)));
  // The rules themselves, from source (this suite runs before the build).
  const probe = `import { secretProblems } from ${JSON.stringify(pathToFileURL(join(ROOT, 'apps/api/src/config/secret-rules.ts')).href)};
    const sets = JSON.parse(process.argv[1]); process.stdout.write(JSON.stringify(sets.map((s) => secretProblems(s).map((p) => p.path))));`;
  const r = spawnSync(process.execPath, ['--experimental-strip-types', '--no-warnings', '--input-type=module', '-e', probe, JSON.stringify(sets)], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), sets.map(() => []));
});
test('start-up: without a scratch database the measurement is UNAVAILABLE, never PASS, and starts nothing', () => {
  for (const [db, why] of [[undefined, /DATABASE_URL is not set/], ['postgresql://u:p@127.0.0.1:1/rem0te', /refusing database "rem0te"/]]) {
    const d = mkdtempSync(join(tmpdir(), 'qs-'));
    const env = { ...process.env }; delete env.DATABASE_URL; if (db) env.DATABASE_URL = db;
    const r = spawnSync(process.execPath, [join(ROOT, 'scripts/quality-measure.mjs'), 'startup', '--out', join(d, 's.json')], { env, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(readFileSync(join(d, 's.json'), 'utf8'));
    assert.equal(out.state, 'UNAVAILABLE');
    assert.match(out.summary, why);
  }
});
test('start-up: the report believes a PASS or WARNING only with its evidence; a failed start is FAIL there too', () => {
  const f = (metrics, state = 'PASS') => ({ check: 'startup', state, summary: 's', metrics });
  assert.equal(R.startupState(f(GOOD_STARTUP_METRICS)), null);
  assert.equal(R.startupState(f({ ...GOOD_STARTUP_METRICS, failedRuns: 1 })).state, 'FAIL');
  assert.equal(R.startupState(f({ ...GOOD_STARTUP_METRICS, runs: [...GOOD_STARTUP_METRICS.runs, { run: 4, ok: false }] }, 'WARNING')).state, 'FAIL');
  assert.equal(R.startupState(f({ ...GOOD_STARTUP_METRICS, migrate: 'failed' })).state, 'FAIL');
  assert.equal(R.startupState(f({ ...GOOD_STARTUP_METRICS, medianMs: null })).state, 'UNAVAILABLE');
  assert.equal(R.startupState(f(undefined)).state, 'UNAVAILABLE');
  assert.equal(R.startupState(f({ ...GOOD_STARTUP_METRICS, runs: [] })).state, 'UNAVAILABLE');
  assert.equal(R.startupState(f(GOOD_STARTUP_METRICS, 'FAIL')), null, 'a FAIL stays the check\'s own');
  const needs = { regression: { result: 'success' } };
  const lie = R.buildReport({ needs, results: { startup: f({ ...GOOD_STARTUP_METRICS, failedRuns: 2 }) } });
  assert.equal(lie.checks.find((c) => c.check === 'startup').state, 'FAIL');
  assert.equal(lie.overall, 'FAIL');
  assert.equal(lie.startup.medianMs, null);
});
test('start-up: the figure reaches the performance section and the summary, with its state and where it was measured', () => {
  const r = R.buildReport({ needs: { regression: { result: 'success' } }, results: { startup: { check: 'startup', state: 'WARNING', summary: 'median 900 ms', metrics: GOOD_STARTUP_METRICS } } });
  const p = r.performance.find((x) => x.check === 'startup');
  assert.equal(p.state, 'WARNING');
  assert.equal(p.metrics.medianMs, 900);
  assert.deepEqual(r.startup, { state: 'WARNING', medianMs: 900, listenMedianMs: 850, runs: 3, failedRuns: 0, environment: 'ci' });
  assert.match(R.markdown(r), /API start-up time: median 900 ms to a healthy \/api\/v1\/healthz over 3 starts, measured on a CI runner \(WARNING\)/);
  const failedJob = R.buildReport({ needs: { regression: { result: 'failure' } }, results: { startup: { check: 'startup', state: 'PASS', metrics: GOOD_STARTUP_METRICS } } });
  assert.equal(failedJob.startup.state, 'FAIL');
  assert.equal(failedJob.startup.medianMs, null);
  const notRun = R.buildReport({});
  assert.equal(notRun.startup.state, 'NOT RUN');
  assert.match(R.markdown(notRun), /API start-up time: NOT RUN/);
});
test('start-up: the weekly regression job has a digest-pinned PostgreSQL service and gives its URL to the start-up step only', () => {
  const wq = readFileSync(join(ROOT, '.github/workflows/weekly-quality.yml'), 'utf8');
  const job = /\n {2}regression:\n([\s\S]*?)(?=\n {2}[a-z][\w-]*:\n)/.exec(wq)[1];
  assert.match(job, /\n {4}services:\n {6}postgres:\n {8}image: postgres:16(\.\d+)?@sha256:[0-9a-f]{64}\n/);
  const step = /- name: API start-up time\n([\s\S]*?)(?=\n {6}- |$)/.exec(job)[1];
  assert.match(step, /DATABASE_URL: postgresql:\/\/[^\n]*\/rem0te_quality_scratch\n/);
  assert.match(step, /run: node scripts\/quality-measure\.mjs startup --migrate --out/);
  assert.equal((job.match(/DATABASE_URL:/g) ?? []).length, 1, 'only the start-up step sees the database');
  assert.doesNotMatch(job.slice(0, job.indexOf('steps:')), /\n {4}env:/);
});

// 0.307 (quality.coverage-web-agent): web and agent coverage, reported only.
test('coverage-web and coverage-agent are checks of the regression job, and a missing result is never PASS', () => {
  for (const c of ['coverage-web', 'coverage-agent']) {
    const def = R.CHECKS.find((x) => x.check === c);
    assert.ok(def && def.job === 'regression' && /reported only/.test(def.title), c);
    assert.notEqual(R.resolveCheckState('success', undefined).state, 'PASS');
  }
  const rep = R.buildReport({ needs: { regression: { result: 'success' } }, results: {
    'coverage-web': { check: 'coverage-web', state: 'PASS', metrics: { overall: { files: 3, lines: { pct: 81.5 } } } },
  } });
  assert.deepEqual(rep.coverageWeb, { state: 'PASS', lines: 81.5, files: 3 });
  assert.equal(rep.coverageAgent.state, 'UNAVAILABLE');
  assert.equal(rep.coverageAgent.statements, null);
});
test('goCoverage sums statements per package and counts a block repeated across packages once', () => {
  const prof = ['mode: set',
    'example.com/a/x.go:1.1,2.2 3 1', 'example.com/a/x.go:3.1,4.2 2 0',
    'example.com/b/y.go:1.1,2.2 5 0', 'example.com/b/y.go:1.1,2.2 5 1', 'garbage'].join('\n');
  const g = M.goCoverage(prof);
  assert.deepEqual(g.statements, { covered: 8, total: 10, pct: 80 });
  assert.deepEqual(g.packages.map((p) => [p.name, p.covered, p.statements]), [['example.com/a', 3, 5], ['example.com/b', 5, 5]]);
  assert.deepEqual(M.goCoverage('mode: set\n').statements, { covered: 0, total: 0, pct: 0 });
});
test('only apps/web suites get the coverage preload; the preload maps transpiled web code to its file and changes nothing the suite sees', () => {
  assert.ok(M.isWebSuite(['apps/web/scripts/unit-dashboard.mjs']));
  assert.ok(!M.isWebSuite(['apps/api/scripts/unit-quality-report.mjs']) && !M.isWebSuite(['scripts/unit-x.mjs']));
  const dir = mkdtempSync(join(tmpdir(), 'webcov-'));
  const env = { ...process.env, WEB_COVERAGE_SRC: join(dir, 'src'), NODE_V8_COVERAGE: join(dir, 'v8') };
  const suite = join(ROOT, 'apps/web/scripts/unit-task-poll.mjs');
  const plain = spawnSync(process.execPath, [suite], { encoding: 'utf8' });
  const under = spawnSync(process.execPath, ['--require', join(ROOT, M.WEB_COVERAGE_PRELOAD), suite], { encoding: 'utf8', env });
  assert.equal(under.status, 0, under.stderr);
  assert.deepEqual(M.parseCounts(under.stdout), M.parseCounts(plain.stdout));
  const urls = new Set();
  for (const f of readdirSync(join(dir, 'v8'))) for (const r of JSON.parse(readFileSync(join(dir, 'v8', f), 'utf8')).result) urls.add(r.url);
  const written = readdirSync(join(dir, 'src'));
  assert.ok(written.length >= 1 && written.every((f) => urls.has(pathToFileURL(join(dir, 'src', f)).href)), 'every transpiled module is attributed to its written file');
  const text = readFileSync(join(dir, 'src', written[0]), 'utf8');
  const map = JSON.parse(Buffer.from(text.slice(text.lastIndexOf('base64,') + 7), 'base64').toString('utf8'));
  assert.ok(map.sources.length === 1 && map.sources[0].startsWith(join(ROOT, 'apps/web/lib/')), map.sources.join());
});
test('c8 is run by its own entry, never pnpm\'s shell shim; the weekly regression job sets up Go and measures the agent', () => {
  const qm = readFileSync(join(ROOT, 'scripts/quality-measure.mjs'), 'utf8');
  assert.match(qm, /join\(ROOT, 'node_modules\/c8\/bin\/c8\.js'\)/);
  const wq = readFileSync(join(ROOT, '.github/workflows/weekly-quality.yml'), 'utf8');
  const job = /\n {2}regression:\n([\s\S]*?)(?=\n {2}[a-z][\w-]*:\n)/.exec(wq)[1];
  assert.match(job, /uses: actions\/setup-go@[0-9a-f]{40}/);
  assert.match(job, /- name: Go agent coverage\n {8}continue-on-error: true\n {8}run: node scripts\/quality-measure\.mjs agent-coverage --out/);
});

console.log(`\nunit-quality-report: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
