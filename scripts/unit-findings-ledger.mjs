#!/usr/bin/env node
/**
 * Unit tests for 0.227 (§222): the findings ledger and the remediation
 * targets (scripts/lib/findings.mjs, scripts/findings-ledger.mjs and
 * scan-gate.mjs --findings-out). Offline: fixture reports only.
 *
 *   node scripts/unit-findings-ledger.mjs
 */
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  TARGET_HOURS, TRACKED, assess, findingOf, findingsReport, mergeReports, readLedger, record, staleFindingExceptions, summaryOf,
} from './lib/findings.mjs';
import { readScanExceptions } from './lib/scan-exceptions.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => readFileSync(join(ROOT, p), 'utf8');
let pass = 0, fail = 0;
const t = (name, fn) => {
  try { fn(); pass++; console.log(`  ✓ ${name}`); } catch (e) { fail++; console.log(`  ✗ ${name}\n      ${String(e.message).split('\n').join('\n      ')}`); }
};
const row = (tool, id, where, severity, kind = 'finding') => ({ tool, id, where, severity, blocking: false, why: '', kind });
const T0 = '2026-12-01T04:17:00.000Z';
const at = (h) => new Date(Date.parse(T0) + h * 3_600_000);

console.log('findings');
t('each tracked tool\'s row becomes a finding on the standards\' scale; an unknown severity counts as high', () => {
  const cases = [
    [row('gitleaks', 'aws-access-token', 'a.ts:4 @abcdef12', 'secret'), 'critical', 'a.ts'],
    [row('gitleaks', 'generic-api-key', 'b.ts:9', 'secret'), 'medium', 'b.ts'],
    [row('osv-scanner', 'GHSA-1', 'next@16.0.0 (pnpm-lock.yaml)', '9.1'), 'critical', 'next (pnpm-lock.yaml)'],
    [row('osv-scanner', 'GHSA-2', 'x@1.0.0 (go.mod)', '7.0'), 'high', 'x (go.mod)'],
    [row('osv-scanner', 'GHSA-3', 'x@1.0.0 (go.mod)', '5.3'), 'medium', 'x (go.mod)'],
    [row('osv-scanner', 'GHSA-4', 'x@1.0.0 (go.mod)', '2.0'), 'low', 'x (go.mod)'],
    [row('osv-scanner', 'GHSA-5', 'x@1.0.0 (go.mod)', 'unknown'), 'high', 'x (go.mod)'],
    [row('trivy', 'CVE-1', 'openssl@3.0 (Dockerfile)', 'MEDIUM'), 'medium', 'openssl (Dockerfile)'],
    [row('trivy', 'aws-key', 'a.env:3', 'CRITICAL'), 'critical', 'a.env'],
    [row('trivy', 'DS-0002', '.oss-scanner/Dockerfile', 'HIGH'), 'high', '.oss-scanner/Dockerfile'],
    [row('trivy', 'CVE-2', 'x@1 (y)', 'UNKNOWN'), 'high', 'x (y)'],
    [row('govulncheck', 'GO-2026-1', 'golang.org/x/net@v0.1.0', 'called'), 'high', 'golang.org/x/net'],
    [row('govulncheck', 'GO-2026-2', 'stdlib@v1.26.0', 'not called'), 'low', 'stdlib'],
    [row('semgrep', 'r.x', 'a.ts:10', 'error, high confidence'), 'high', 'a.ts'],
    [row('semgrep', 'r.y', 'pnpm-workspace.yaml:12', 'warning, unstated confidence'), 'medium', 'pnpm-workspace.yaml'],
    [row('semgrep', 'r.z', 'a.ts:1', 'note, low confidence'), 'low', 'a.ts'],
    [row('cargo-audit', 'RUSTSEC-2021-0003', 'smallvec@1.6.0', 'vulnerability'), 'high', 'smallvec'],
    [row('cargo-audit', 'RUSTSEC-2024-0436', 'paste@1.0.15', 'unmaintained'), 'low', 'paste'],
    [row('bandit', 'B310', 'x.py:40', 'medium, high confidence'), 'medium', 'x.py'],
  ];
  for (const [r, sev, where] of cases) {
    const f = findingOf(r);
    assert.equal(f.severity, sev, JSON.stringify(r)); assert.equal(f.where, where, JSON.stringify(r)); assert.equal(f.id, `${r.tool} ${r.id} ${where}`);
  }
});
t('a run\'s own rows, a withdrawn advisory, ShellCheck and Ruff are not findings', () => {
  for (const r of [row('semgrep', 'execution', 'run', 'error', 'scan'), row('bandit', 'error', 'bad.py', 'error', 'scan'), row('cargo-audit', 'RUSTSEC-1', 'a@1', 'withdrawn'),
    row('shellcheck', 'SC2086', 'a.sh:1', 'info'), row('ruff', 'F401', 'a.py:1', 'error')]) assert.equal(findingOf(r), null, JSON.stringify(r));
  assert.ok(!TRACKED.has('shellcheck') && !TRACKED.has('ruff'));
});
t('the id does not move with a line, a commit or an installed version', () => {
  assert.equal(findingOf(row('semgrep', 'r', 'a.ts:10', 'warning')).id, findingOf(row('semgrep', 'r', 'a.ts:99', 'warning')).id);
  assert.equal(findingOf(row('osv-scanner', 'G', 'p@1.0.0 (l)', '7')).id, findingOf(row('osv-scanner', 'G', 'p@1.0.1 (l)', '7')).id);
  assert.equal(findingOf(row('gitleaks', 'jwt', 'a:1 @11111111', 's')).id, findingOf(row('gitleaks', 'jwt', 'a:7 @22222222', 's')).id);
});
t('a findings report holds only the tools whose report was read, each finding once at its highest severity', () => {
  const rep = findingsReport([row('semgrep', 'r', 'a.ts:1', 'warning'), row('semgrep', 'r', 'a.ts:5', 'error'), row('osv-scanner', 'G', 'p@1 (l)', '9')],
    [{ tool: 'semgrep', scope: 'full' }, { tool: 'ruff', scope: 'full' }], at(0));
  assert.deepEqual(rep.tools, [{ tool: 'semgrep', scope: 'full' }]);
  assert.deepEqual(rep.findings.map((f) => [f.id, f.severity]), [['semgrep r a.ts', 'high']]);
  assert.equal(rep.runAt, T0); assert.equal(rep.schema, 1);
  assert.deepEqual(findingsReport([], [{ tool: 'osv', scope: 'full' }]).tools, [{ tool: 'osv-scanner', scope: 'full' }]);
});

console.log('\nledger');
const f = (id, severity, extra = {}) => { const [tool] = id.split(' '); return { id, tool, rule: id.split(' ')[1], where: id.split(' ').slice(2).join(' '), severity, ...extra }; };
const L = (id, severity, firstSeen = T0, fixed = null) => ({ ...f(id, severity), firstSeen, fixed });
const run = (findings, tools = Object.fromEntries([...TRACKED].map((x) => [x, 'full'])), runAt = T0) => ({ runAt, tools: new Map(Object.entries(tools)), findings });
const exc = (id, o = {}) => ({ tool: 'finding', finding: id, reason: 'a reason of twenty characters at least', evidence: 'what shows it', owner: 'agit8or1', review: '2027-06-16', ...o });
t('the ledger file is validated: ids, tools, severities, times; the repository\'s reads clean', () => {
  const ok = JSON.stringify({ findings: [L('semgrep r a.ts', 'medium')] });
  assert.deepEqual(readLedger(ok).problems, []);
  for (const [e, re] of [[{ ...L('semgrep r a.ts', 'urgent') }, /severity/], [{ ...L('semgrep r a.ts', 'low'), firstSeen: '2026-12-01' }, /firstSeen/], [{ ...L('ruff F401 a.py', 'low'), tool: 'ruff' }, /tracked tool/],
    [L('semgrep r a.ts', 'low', T0, '2026-11-01T00:00:00Z'), /fixed/]]) assert.match(readLedger(JSON.stringify({ findings: [e] })).problems.join(), re, JSON.stringify(e));
  assert.match(readLedger(JSON.stringify({ findings: [L('semgrep r a.ts', 'low'), L('semgrep r a.ts', 'low')] })).problems.join(), /twice/);
  assert.throws(() => readLedger('{"findings":{}}'), /array/);
  assert.deepEqual(readLedger(read('.scan-findings.json')).problems, []);
});
t('the targets are the standards\': 48 hours, 7 days, 30 days, 90 days', () => assert.deepEqual(TARGET_HOURS, { critical: 48, high: 168, medium: 720, low: 2160 }));
t('a finding is within target up to its hours and overdue after, for each severity', () => {
  for (const [sev, h] of Object.entries(TARGET_HOURS)) {
    const id = 'osv-scanner G p (l)';
    const within = assess([L(id, sev)], run([f(id, sev)]), [], at(h));
    assert.equal(within.rows[0].status, 'within target', sev); assert.deepEqual(within.problems, []);
    const justPast = assess([L(id, sev)], run([f(id, sev)]), [], new Date(at(h).getTime() + 1));
    assert.equal(justPast.rows[0].status, 'overdue', sev);
    assert.equal(justPast.problems.length, 1, sev);
    const over = assess([L(id, sev)], run([f(id, sev)]), [], at(h + 1));
    assert.equal(over.rows[0].status, 'overdue', sev); assert.match(over.problems.join(), /past the \d+-hour target, with no exception/);
  }
});
t('a valid finding exception stops the clock; one past its review date, or without its fields, does not', () => {
  const id = 'semgrep r pnpm-workspace.yaml';
  const now = new Date('2026-12-17T12:00:00Z');
  // 16 days after T0: a high finding (7 days) is past its target.
  assert.equal(assess([L(id, 'high')], run([f(id, 'high')]), [], now).rows[0].status, 'overdue');
  assert.equal(assess([L(id, 'high')], run([f(id, 'high')]), [exc(id)], now).rows[0].status, 'excepted');
  const expired = assess([L(id, 'high')], run([f(id, 'high')]), [exc(id, { review: '2026-12-16' })], now);
  assert.equal(expired.rows[0].status, 'overdue'); assert.match(expired.problems.join(), /exception is not valid.*has passed/);
  assert.match(assess([L(id, 'high')], run([f(id, 'high')]), [exc(id, { owner: '' })], now).problems.join(), /owner/);
});
t('a severity that rose is measured at the higher target from the first date', () => {
  const id = 'osv-scanner G p (l)';
  const r = assess([L(id, 'low')], run([f(id, 'critical')]), [], at(49));
  assert.equal(r.rows[0].severity, 'critical'); assert.equal(r.rows[0].status, 'overdue');
});
t('an unrecorded finding is listed, and fails only when strict; a tool that did not report always fails', () => {
  const id = 'trivy CVE-1 x (y)';
  const loose = assess([], run([f(id, 'high')]), [], at(1));
  assert.equal(loose.rows[0].status, 'unrecorded'); assert.deepEqual(loose.problems, []);
  assert.match(assess([], run([f(id, 'high')]), [], at(1), { strictUnrecorded: true }).problems.join(), /not in \.scan-findings\.json/);
  assert.match(assess([], run([], { trivy: 'full' }), [], at(1)).problems.join(), /gitleaks: no findings report/);
});
t('a finding no longer reported is "no longer reported" after a full run, and not judged after a partial one', () => {
  const id = 'gitleaks jwt a.ts';
  assert.equal(assess([L(id, 'critical')], run([]), [], at(100)).rows[0].status, 'no longer reported');
  const partial = run([], { ...Object.fromEntries([...TRACKED].map((x) => [x, 'full'])), gitleaks: 'partial' });
  const r = assess([L(id, 'critical')], partial, [], at(100));
  assert.equal(r.rows[0].status, 'not checked by this run'); assert.deepEqual(r.problems, []);
});
t('the launcher lock excludes both withdrawn field-offset versions', () => {
  for (const pkg of read('apps/launcher/src-tauri/Cargo.lock').split('[[package]]')) {
    if (/^name = "field-offset"$/m.test(pkg)) {
      const version = pkg.match(/^version = "([^"]+)"$/m)?.[1];
      assert.ok(version, 'missing field-offset version');
      assert.ok(!['0.3.6', '0.3.7'].includes(version), 'withdrawn field-offset ' + version);
    }
  }
});
t('a yanked crate needs a ledger entry and every repeat keeps its original deadline', () => {
  const id = 'cargo-audit yanked field-offset';
  const scan = run([f(id, 'low')]);
  const strict = { strictUnrecorded: true };
  assert.match(assess([], scan, [], at(1), strict).problems.join(), /not in .scan-findings/);
  const first = record([], scan).findings;
  assert.deepEqual(assess(first, scan, [], at(1), strict).problems, []);
  const again = record(first, { ...scan, runAt: at(48).toISOString() }).findings;
  assert.deepEqual(again, [L(id, 'low')]);
  assert.equal(assess(again, scan, [], at(2161), strict).rows[0].status, 'overdue');
});
t('record: new findings are dated from the run; a full run marks fixed; a partial one does not; a return keeps the first date', () => {
  const a = 'osv-scanner G p (l)', b = 'gitleaks jwt a.ts';
  const r1 = record([], run([f(a, 'high'), f(b, 'critical')], undefined, T0));
  assert.deepEqual(r1.added.sort(), [a, b].sort()); assert.ok(r1.findings.every((x) => x.firstSeen === T0 && x.fixed === null));
  const t2 = at(24).toISOString();
  const r2 = record(r1.findings, run([], { ...Object.fromEntries([...TRACKED].map((x) => [x, 'full'])), gitleaks: 'partial' }, t2));
  assert.deepEqual(r2.fixed, [a]); assert.equal(r2.findings.find((x) => x.id === b).fixed, null);
  const r3 = record(r2.findings, run([f(a, 'critical')], undefined, at(48).toISOString()));
  const back = r3.findings.find((x) => x.id === a);
  assert.deepEqual(r3.reopened, [a]); assert.equal(back.firstSeen, T0); assert.equal(back.fixed, null); assert.equal(back.severity, 'critical');
});
t('merge: one run\'s files together, full beating partial, the earliest time; a foreign file is refused', () => {
  const m = mergeReports([{ schema: 1, runAt: at(2).toISOString(), tools: [{ tool: 'gitleaks', scope: 'partial' }], findings: [] },
    { schema: 1, runAt: T0, tools: [{ tool: 'gitleaks', scope: 'full' }, { tool: 'trivy', scope: 'full' }], findings: [f('trivy C x (y)', 'low')] }]);
  assert.equal(m.runAt, T0); assert.equal(m.tools.get('gitleaks'), 'full'); assert.equal(m.findings.length, 1);
  assert.throws(() => mergeReports([{ results: [] }]), /schema 1/);
});
t('a finding exception for no open finding is stale; the register validates finding entries', () => {
  assert.match(staleFindingExceptions([L('semgrep r a.ts', 'low')], [exc('semgrep r b.ts')]).join(), /not an open finding/);
  assert.deepEqual(staleFindingExceptions([L('semgrep r a.ts', 'low')], [exc('semgrep r a.ts')]), []);
  assert.deepEqual(readScanExceptions(JSON.stringify({ exceptions: [exc('semgrep r a.ts')] }), '2026-12-17').problems, []);
  assert.match(readScanExceptions(JSON.stringify({ exceptions: [exc('nothing')] }), '2026-12-17').problems.join(), /\.scan-findings\.json id/);
  assert.match(readScanExceptions(JSON.stringify({ exceptions: [exc('semgrep r a.ts', { path: 'a.ts' })] }), '2026-12-17').problems.join(), /ledger id alone/);
});
t('the summary says what is and is not measured, and lists overdue first', () => {
  const s = summaryOf([{ id: 'x a b', severity: 'low', firstSeen: T0, ageHours: 5, targetHours: 2160, status: 'within target' }, { id: 'y a b', severity: 'high', firstSeen: T0, ageHours: 200, targetHours: 168, status: 'overdue' }], ['y: overdue']);
  assert.match(s, /not CodeQL, Dependabot alerts, DAST/); assert.ok(s.indexOf('y a b') < s.indexOf('x a b')); assert.match(s, /\*\*overdue\*\*/);
});

console.log('\nscan-gate --findings-out and findings-ledger.mjs, end to end on fixture reports');
t('scan-gate writes the findings of the tools it read (Gitleaks partial on a range); findings-ledger records, then measures', () => {
  const dir = mkdtempSync(join(tmpdir(), 'findings-'));
  try {
    const run1 = join(dir, 'run1'); mkdirSync(run1);
    writeFileSync(join(dir, 'gitleaks.json'), JSON.stringify([{ RuleID: 'generic-api-key', File: 'a.ts', StartLine: 3, Commit: 'abcdef1234' }]));
    writeFileSync(join(dir, 'osv.json'), JSON.stringify({ results: [{ source: { path: '/r/pnpm-lock.yaml' }, packages: [{ package: { name: 'p', version: '1.0.0' }, groups: [{ ids: ['GHSA-x'], max_severity: '5.0' }], vulnerabilities: [{ id: 'GHSA-x', affected: [] }] }] }] }));
    const gate = (args) => spawnSync(process.execPath, [join(ROOT, 'scripts/scan-gate.mjs'), ...args], { encoding: 'utf8', env: { ...process.env, GITHUB_STEP_SUMMARY: '' } });
    const g1 = gate(['--gitleaks', join(dir, 'gitleaks.json'), '--findings-out', join(run1, 'gitleaks.json'), '--scope', 'partial']);
    assert.equal(g1.status, 0, g1.stdout + g1.stderr);
    const g2 = gate(['--osv', join(dir, 'osv.json'), '--findings-out', join(run1, 'osv-scanner.json')]);
    assert.equal(g2.status, 0, g2.stdout + g2.stderr);
    const gl = JSON.parse(readFileSync(join(run1, 'gitleaks.json'), 'utf8'));
    assert.deepEqual(gl.tools, [{ tool: 'gitleaks', scope: 'partial' }]); assert.deepEqual(gl.findings.map((x) => [x.id, x.severity]), [['gitleaks generic-api-key a.ts', 'medium']]);
    assert.equal(gate(['--osv', join(dir, 'missing.json'), '--findings-out', join(dir, 'x.json')]).status, 1);
    assert.deepEqual(JSON.parse(readFileSync(join(dir, 'x.json'), 'utf8')).tools, [], 'an unread report lists no tool');
    assert.equal(gate(['--osv', join(dir, 'osv.json'), '--scope', 'some']).status, 1);
    const ledger = join(dir, 'ledger.json');
    writeFileSync(ledger, JSON.stringify({ findings: [] }));
    const fl = (args) => spawnSync(process.execPath, [join(ROOT, 'scripts/findings-ledger.mjs'), ...args, '--ledger', ledger], { encoding: 'utf8', env: { ...process.env, GITHUB_STEP_SUMMARY: '' } });
    const runAt = gl.runAt;
    const later = (h) => new Date(Date.parse(runAt) + h * 3_600_000).toISOString();
    // Five tracked tools never reported in this fixture run: unknown, so the check fails until they do.
    assert.match(fl(['check', '--findings', run1]).stdout, /semgrep: no findings report/);
    for (const tool of ['trivy', 'semgrep', 'govulncheck', 'cargo-audit', 'bandit']) writeFileSync(join(run1, `${tool}.json`), JSON.stringify({ schema: 1, runAt, tools: [{ tool, scope: 'full' }], findings: [] }));
    assert.equal(fl(['check', '--findings', run1]).status, 0);
    const strict = fl(['check', '--findings', run1, '--strict-unrecorded']);
    assert.equal(strict.status, 1); assert.match(strict.stdout, /unrecorded/);
    assert.equal(fl(['record', '--findings', run1]).status, 0);
    const led = JSON.parse(readFileSync(ledger, 'utf8')).findings;
    assert.deepEqual(led.map((x) => [x.id, x.severity, x.firstSeen]), [['gitleaks generic-api-key a.ts', 'medium', runAt], ['osv-scanner GHSA-x p (pnpm-lock.yaml)', 'medium', runAt]]);
    assert.equal(fl(['check', '--findings', run1, '--strict-unrecorded', '--now', later(24 * 30)]).status, 0);
    const over = fl(['check', '--findings', run1, '--now', later(24 * 30 + 1)]);
    assert.equal(over.status, 1); assert.match(over.stdout, /\*\*overdue\*\*/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

console.log('\nthe workflow');
t('every tracked tool\'s gate keeps its findings, and the remediation job reads them all, read-only, strict on main and schedule', () => {
  const wf = read('.github/workflows/security-scans.yml');
  const jobOf = (name) => (wf.match(new RegExp(`\\n  ${name}:\\n[\\s\\S]*?(?=\\n  [a-z-]+:\\n|$)`)) ?? [''])[0];
  for (const [job, tool] of [['gitleaks', 'gitleaks'], ['osv-scanner', 'osv-scanner'], ['trivy', 'trivy'], ['semgrep-gate', 'semgrep'], ['govulncheck', 'govulncheck'], ['cargo-audit', 'cargo-audit'], ['bandit', 'bandit']]) {
    const b = jobOf(job);
    assert.ok(b.includes(`--findings-out "$RUNNER_TEMP/findings/${tool}.json"`), `${job}: --findings-out`);
    assert.match(b, new RegExp(`name: findings-${tool}\\n`), `${job}: artifact`);
  }
  assert.match(jobOf('gitleaks'), /--scope "\$\(case "\$EVENT" in schedule\|workflow_dispatch\) echo full ;; \*\) echo partial ;; esac\)"/);
  const rem = jobOf('remediation');
  assert.match(rem, /needs: \[gitleaks, osv-scanner, trivy, semgrep-gate, govulncheck, cargo-audit, bandit\]/);
  assert.match(rem, /if: \$\{\{ !cancelled\(\) \}\}/); assert.match(rem, /permissions:\n {6}contents: read\n/); assert.doesNotMatch(rem, /write/);
  assert.match(rem, /pattern: findings-\*/); assert.match(rem, /node scripts\/findings-ledger\.mjs check --findings "\$RUNNER_TEMP\/findings" "\$\{strict\[@\]\}"/);
  assert.match(rem, /\[ "\$EVENT" = schedule \] \|\| \[ "\$EVENT" = workflow_dispatch \] \|\| \{ \[ "\$EVENT" = push \] && \[ "\$REF" = refs\/heads\/main \]; \}/);
  const sh = rem.split('run: |\n')[1].split('\n').map((l) => l.replace(/^ {10}/, '')).join('\n');
  execFileSync('bash', ['-n', '-c', sh]);
});

console.log(`\nunit-findings-ledger: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
