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
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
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
  assert.equal(R.buildReport({ needs, results }).overall, 'PASS');
  const r = R.buildReport({ needs: { ...needs, regression: { result: 'cancelled' } }, results });
  assert.equal(r.overall, 'WARNING');
  assert.deepEqual(r.checks.filter((c) => c.job === 'regression').map((c) => c.state), ['NOT RUN', 'NOT RUN', 'NOT RUN', 'NOT RUN']);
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

console.log(`\nunit-quality-report: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
