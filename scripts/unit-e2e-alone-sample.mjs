#!/usr/bin/env node
/**
 * Unit tests for the weekly sample of end-to-end suites run alone (0.253.1,
 * ops.e2e-alone-ci-sample, §255): scripts/e2e-alone-sample.mjs's ISO week
 * and rotation, the pool read from run-e2e.sh, the states it reports (never
 * PASS for a suite that did not run), run-e2e.sh's E2E_ONLY refusal, and the
 * weekly report's handling of the new check. No database, no network.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as A from './e2e-alone-sample.mjs';
import * as R from './quality-report.mjs';
import { stepRun } from './ci-run-step.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const RUN_E2E = readFileSync(join(ROOT, 'scripts/run-e2e.sh'), 'utf8');
let passed = 0, failed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log(`  ok  ${name}`); } catch (e) { failed++; console.log(`  FAIL ${name}\n       ${e.message.split('\n').join('\n       ')}`); }
}
const d = (s) => new Date(`${s}T12:00:00Z`);

test('isoWeek: known dates, including years with 53 weeks and weeks that start in the previous year', () => {
  for (const [date, key] of [['2026-12-21', '2026-W52'], ['2027-01-01', '2026-W53'], ['2027-01-04', '2027-W01'], ['2021-01-03', '2020-W53'],
    ['2024-12-30', '2025-W01'], ['2026-01-01', '2026-W01'], ['1970-01-05', '1970-W02'], ['2028-12-31', '2028-W52']]) {
    assert.equal(A.isoWeek(d(date)).key, key, date);
  }
});

test('isoWeekMonday: every day of three years maps back to its own week\'s Monday; malformed and impossible weeks are refused', () => {
  for (let t = Date.UTC(2025, 0, 1); t < Date.UTC(2028, 0, 1); t += 86_400_000) {
    const { key } = A.isoWeek(new Date(t));
    const m = A.isoWeekMonday(key);
    assert.ok(m, key);
    assert.equal(m.getUTCDay(), 1, key);
    assert.ok(t - m.getTime() >= 0 && t - m.getTime() < 7 * 86_400_000, key);
  }
  for (const bad of ['2025-W53', '2026-W00', '2026-W54', '2026-52', 'W52', '', null, undefined, '2026-W5']) assert.equal(A.isoWeekMonday(bad), null, String(bad));
});

test('weekIndex: week 0 is 1970-W02 and it counts on across a year\'s end without a jump', () => {
  assert.equal(A.weekIndex('1970-W02'), 0);
  assert.equal(A.weekIndex('2027-W01') - A.weekIndex('2026-W53'), 1);
  assert.equal(A.weekIndex('2021-W01') - A.weekIndex('2020-W53'), 1);
  assert.throws(() => A.weekIndex('2025-W53'));
});

const POOL = Array.from({ length: 23 }, (_, i) => `suite-${String(i).padStart(2, '0')}`);

test('sampleFor: the same week gives the same sample, whatever order the pool is given in', () => {
  const a = A.sampleFor(POOL, '2026-W52', 6), b = A.sampleFor([...POOL].reverse(), '2026-W52', 6);
  assert.deepEqual(a, b);
  assert.equal(a.suites.length, 6);
  assert.equal(new Set(a.suites).size, 6);
  assert.equal(a.groups, 4);
});

test('sampleFor: consecutive weeks walk the pool, and one rotation samples every suite', () => {
  const start = A.weekIndex('2026-W40');
  const seen = new Set();
  let key = '2026-W40';
  const { groups } = A.sampleFor(POOL, key, 6);
  for (let i = 0; i < groups; i++) {
    const s = A.sampleFor(POOL, key, 6);
    assert.equal(s.index, start + i);
    s.suites.forEach((x) => seen.add(x));
    key = A.isoWeek(new Date(A.isoWeekMonday(key).getTime() + 7 * 86_400_000)).key;
  }
  assert.deepEqual([...seen].sort(), POOL);
  assert.notDeepEqual(A.sampleFor(POOL, '2026-W40', 6).suites, A.sampleFor(POOL, '2026-W41', 6).suites);
  assert.deepEqual(A.sampleFor(POOL, '2026-W40', 6).suites, A.sampleFor(POOL, A.isoWeek(new Date(A.isoWeekMonday('2026-W40').getTime() + groups * 7 * 86_400_000)).key, 6).suites, 'the rotation repeats');
});

test('sampleFor: a count larger than the pool takes the pool once; an empty pool samples nothing', () => {
  assert.deepEqual(A.sampleFor(['b', 'a'], '2026-W52', 6).suites, ['a', 'b']);
  assert.deepEqual(A.sampleFor([], '2026-W52', 6).suites, []);
});

test('the pool is read from run-e2e.sh itself: every suite it runs, comments ignored, each a real file', () => {
  const all = A.runE2eSuites(RUN_E2E);
  for (const n of ['credentials', 'app-lifecycle', 'standard-agent-read-only', 'blackouts', 'agent-removal-console', 'posix-verified-install',
    'terminal', 'files', 'mdm-apple', 'assist-caddy', 'signed-release', 'smoke', 'candidate-password', 'secreg']) assert.ok(all.includes(n), n);
  assert.ok(all.length > 150, String(all.length));
  for (const n of all) if (n !== 'secreg') assert.ok(existsSync(join(ROOT, 'apps/api/scripts', `e2e-${n}.mjs`)), n);
  assert.deepEqual(A.runE2eSuites('# for t in nope; do run nope node x\nfor t in b a; do\nrun c node scripts/e2e-c.mjs\n'), ['a', 'b', 'c']);
});

test('NOT_IN_POOL names real suites, each with its reason, and the pool leaves exactly those out', () => {
  const all = A.runE2eSuites(RUN_E2E), pool = A.suitePool(RUN_E2E);
  for (const [k, why] of Object.entries(A.NOT_IN_POOL)) { assert.ok(all.includes(k), k); assert.ok(why.length > 20, k); assert.ok(!pool.includes(k), k); }
  assert.equal(pool.length, all.length - Object.keys(A.NOT_IN_POOL).length);
  assert.match(A.poolDigest(pool), /^[0-9a-f]{16}$/);
  assert.equal(A.poolDigest(pool), A.poolDigest([...pool].reverse()));
});

test('suiteState: PASS only for an exit 0 with the suite\'s own exit 0 line; a skip or a refusal is NOT RUN, anything else FAIL', () => {
  assert.equal(A.suiteState('presets', 0, 'presets                exit 0   41 passed, 0 failed\nAll e2e suites passed').state, 'PASS');
  assert.equal(A.suiteState('presets', 0, 'All e2e suites passed').state, 'FAIL', 'no line for the suite');
  assert.equal(A.suiteState('presets', 1, 'presets                exit 1   40 passed, 1 FAILED').state, 'FAIL');
  assert.equal(A.suiteState('presets', 1, 'migrate failed').state, 'FAIL');
  const s = A.suiteState('terminal', 1, 'terminal               SKIPPED (REMOTE_SIM not set)\nSKIPPED (not allowed): terminal');
  assert.equal(s.state, 'NOT RUN'); assert.match(s.reason, /REMOTE_SIM/);
  assert.equal(A.suiteState('presets', 2, 'Refusing: DATABASE_URL must name').state, 'NOT RUN');
  assert.equal(A.suiteState('mdm', 0, 'mdm-setup              exit 0   ok').state, 'FAIL', 'another suite\'s line is not this one\'s');
  assert.equal(A.suiteState('a.b', 0, 'axb                    exit 0   ok').state, 'FAIL', 'a name is matched as text, never as a pattern');
  assert.equal(A.suiteState('a.b', 0, 'a.b                    exit 0   ok').state, 'PASS');
});

test('judgeSample: never PASS with a suite that did not run, failed, or no suite at all; FAIL wins', () => {
  const P = (suite) => ({ suite, state: 'PASS', reason: 'ok' });
  const N = (suite) => ({ suite, state: 'NOT RUN', reason: 'no tool' });
  const F = (suite) => ({ suite, state: 'FAIL', reason: 'exit 1' });
  assert.equal(A.judgeSample([P('a'), P('b')]).state, 'PASS');
  assert.equal(A.judgeSample([P('a'), N('b')]).state, 'WARNING');
  assert.equal(A.judgeSample([N('a'), N('b')]).state, 'NOT RUN');
  assert.equal(A.judgeSample([P('a'), N('b'), F('c')]).state, 'FAIL');
  assert.equal(A.judgeSample([]).state, 'NOT RUN');
  assert.equal(A.judgeSample(undefined).state, 'NOT RUN');
  assert.match(A.judgeSample([P('a'), F('c')]).summary, /c/);
});

test('databases: only scratch or test names, a plain identifier within 63 bytes, the base renamed per suite', () => {
  assert.ok(A.isScratchName('rem0te_alone_scratch'));
  for (const bad of ['reboot_remote', 'rem0te', 'x"; drop', 'Scratch_UPPER', 'a'.repeat(60) + 'scratch', '']) assert.ok(!A.isScratchName(bad), bad);
  const { url, name } = A.aloneUrl('postgresql://u:p@127.0.0.1:5432/rem0te_alone_scratch?schema=public', 3);
  assert.equal(name, 'rem0te_alone_scratch_alone3');
  assert.equal(A.databaseName(url), name);
  assert.match(url, /\?schema=public$/);
  assert.throws(() => A.aloneUrl('postgresql://u@h/reboot_remote', 1));
});

test('run-e2e.sh refuses an E2E_ONLY that names no suite, and a database without scratch, before anything runs', () => {
  const run = (env) => spawnSync('bash', [join(ROOT, 'scripts/run-e2e.sh')], { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env }, timeout: 20_000 });
  let r = run({ DATABASE_URL: 'postgresql://nobody@127.0.0.1:1/unit_alone_scratch', E2E_ONLY: 'no-such-suite', E2E_OUT: '/tmp/unit-alone-never' });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /E2E_ONLY names 'no-such-suite'/);
  assert.doesNotMatch(r.stdout, /migrate and seed/);
  r = run({ DATABASE_URL: 'postgresql://nobody@127.0.0.1:1/unit_alone_scratch', E2E_ONLY: 'presets; rm -rf /', E2E_OUT: '/tmp/unit-alone-never' });
  assert.equal(r.status, 2, r.stderr);
  r = run({ DATABASE_URL: 'postgresql://nobody@127.0.0.1:1/reboot_remote', E2E_ONLY: 'presets' });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /Refusing: DATABASE_URL/);
  // The filter is applied in run(), the skip helper and the scratch-API loop.
  assert.match(RUN_E2E, /\n {2}want "\$t" \|\| return 0\n/);
  assert.match(RUN_E2E, /\nskip\(\) \{ want "\$1" \|\| return 0;/);
  assert.match(RUN_E2E, /secreg; do\n {2}want "\$t" \|\| continue\n/);
  assert.doesNotMatch(RUN_E2E, /printf '%-22s SKIPPED \([^%]/, 'every skip goes through skip()');
});

test('the weekly report: e2e-alone-sample is the alone-sample job\'s, and is never PASS unless that job succeeded and wrote PASS', () => {
  const c = R.CHECKS.find((x) => x.check === 'e2e-alone-sample');
  assert.equal(c?.job, 'alone-sample');
  const file = { check: 'e2e-alone-sample', state: 'PASS', summary: '6 of 6', metrics: { week: '2026-W52', commit: 'a'.repeat(40), reproduce: 'node scripts/e2e-alone-sample.mjs --week 2026-W52 --count 6', suites: [{ suite: 'presets', state: 'PASS' }] } };
  const st = (job, f) => R.buildReport({ needs: job ? { 'alone-sample': { result: job } } : {}, results: f ? { 'e2e-alone-sample': f } : {} }).checks.find((x) => x.check === 'e2e-alone-sample').state;
  assert.equal(st('success', file), 'PASS');
  assert.equal(st(null, file), 'NOT RUN');
  assert.equal(st('cancelled', file), 'NOT RUN');
  assert.equal(st('skipped', file), 'NOT RUN');
  assert.equal(st('failure', file), 'FAIL');
  assert.equal(st('success', null), 'UNAVAILABLE');
  assert.equal(st('success', { ...file, state: 'WARNING' }), 'WARNING');
  const md = R.markdown(R.buildReport({ needs: { 'alone-sample': { result: 'success' } }, results: { 'e2e-alone-sample': file } }));
  assert.match(md, /End-to-end suites alone \(week 2026-W52\):\*\* presets PASS/);
  assert.match(md, /node scripts\/e2e-alone-sample\.mjs --week 2026-W52 --count 6/);
});

test('weekly-quality.yml: the alone-sample job reads the repository only, has its own digest-pinned scratch database, and the report waits for it', () => {
  const wq = readFileSync(join(ROOT, '.github/workflows/weekly-quality.yml'), 'utf8');
  const job = /\n {2}alone-sample:\n([\s\S]*?)(?=\n {2}[a-z][\w-]*:\n)/.exec(wq)?.[1] ?? '';
  assert.match(job, /\n {4}permissions:\n {6}contents: read\n(?! {6})/);
  assert.match(job, /\n {4}services:\n {6}postgres:\n {8}image: postgres:16(\.\d+)?@sha256:[0-9a-f]{64}\n/);
  assert.match(job, /POSTGRES_DB: rem0te_alone_scratch\n/);
  assert.match(job, /DATABASE_URL: postgresql:\/\/[^\n]*\/rem0te_alone_scratch\n/);
  assert.match(job, /continue-on-error: true\n[\s\S]*?run: node scripts\/e2e-alone-sample\.mjs --out "\$RUNNER_TEMP\/quality\/e2e-alone-sample\.json"/);
  assert.match(job, /name: quality-alone-sample\n/);
  assert.match(wq, /needs: \[scans, dependencies, maintainability, regression, alone-sample\]/);
});

// 0.302 (ops.e2e-alone-sample-tool-suites): the two tool suites are in the pool; the weekly job runs CI's own fetch steps.
test('mdm-apple and assist-caddy are in the pool; nothing is left out', () => {
  const pool = A.suitePool(RUN_E2E);
  assert.deepEqual(A.NOT_IN_POOL, {});
  assert.ok(pool.includes('mdm-apple') && pool.includes('assist-caddy'));
});
test('the weekly job runs CI\'s e2e job\'s own pinned fetch steps, read from ci.yml, never a copy', () => {
  const ci = readFileSync(join(ROOT, '.github/workflows/ci.yml'), 'utf8');
  const wq = readFileSync(join(ROOT, '.github/workflows/weekly-quality.yml'), 'utf8');
  const mdm = stepRun(ci, 'e2e', 'Build mdmb and fetch step-ca'), caddy = stepRun(ci, 'e2e', 'Fetch Caddy');
  assert.match(mdm, /go install github\.com\/jessepeterson\/mdmb\/cmd\/mdmb@[0-9a-f]{40}\n/);
  assert.match(mdm, /1726ee7b6a24c67abb8c9e96ad671623b29b3d34f6a712f7087495f31331e54b {2}\$RUNNER_TEMP\/step-ca\.tar\.gz" \| sha256sum -c -/);
  assert.match(caddy, /[0-9a-f]{128} {2}\$RUNNER_TEMP\/caddy\.tar\.gz" \| sha512sum -c -/);
  assert.ok(/MDMB_BIN=/.test(mdm) && /STEP_CA_BIN=/.test(mdm) && /CADDY_BIN=/.test(caddy));
  const alone = wq.slice(wq.indexOf('\n  alone-sample:'), wq.indexOf('\n  report:'));
  assert.match(alone, /for s in 'Build mdmb and fetch step-ca' 'Fetch Caddy'; do\n\s+node scripts\/ci-run-step\.mjs \.github\/workflows\/ci\.yml e2e "\$s" > "\$RUNNER_TEMP\/ci-step\.sh"\n\s+bash -euo pipefail "\$RUNNER_TEMP\/ci-step\.sh"/);
  assert.ok(alone.indexOf('ci-run-step') < alone.indexOf('e2e-alone-sample.mjs') && alone.indexOf('actions/setup-go') < alone.indexOf('ci-run-step'), 'Go is set up before, the suites run after');
  assert.ok(!/sha512sum|sha256sum|mdmb@/.test(wq), 'weekly-quality.yml carries no pin of its own');
  for (const [name, why] of [['nope', /no step/], ['Fetch Caddy ', /no step/]]) assert.throws(() => stepRun(ci, 'e2e', name), why);
  assert.throws(() => stepRun(ci, 'no-such-job', 'Fetch Caddy'), /no job/);
  assert.throws(() => stepRun('jobs:\n  j:\n    steps:\n      - name: x\n        run: echo hi\n', 'j', 'x'), /literal/);
  assert.throws(() => stepRun('jobs:\n  j:\n    steps:\n      - name: x\n        run: |\n          a\n      - name: x\n        run: |\n          b\n', 'j', 'x'), /two steps/);
  assert.equal(stepRun('jobs:\n  j:\n    steps:\n      - name: x\n        env:\n          A: 1\n        run: |\n          a\n            b\n\n          c\n      - name: y\n', 'j', 'x'), 'a\n  b\n\nc\n');
});

console.log(`\nunit-e2e-alone-sample: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
