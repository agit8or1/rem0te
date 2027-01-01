#!/usr/bin/env node
// Unit tests for the release decision record (0.324, §345), on synthetic
// fixtures (security/fixtures/release-decision, the synthetic trust contract).
// Offline: nothing is fetched. CI runs it in the check job.
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { decide, verify, policyFiles, digestFiles, recordDigest, summaryMarkdown, ACTIONS, LOCKFILES } from './release-decision.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FX = 'security/fixtures/release-decision';
const json = (p) => JSON.parse(readFileSync(path.join(ROOT, p), 'utf8'));
const clone = (o) => JSON.parse(JSON.stringify(o));
let pass = 0, fail = 0;
function check(name, ok, detail = '') { if (ok) pass++; else { fail++; console.error(`✗ ${name}${detail ? `\n    ${detail}` : ''}`); } }

const ctx = json(`${FX}/context.json`);
const runs = json(`${FX}/runs.json`);
const needs = json(`${FX}/needs.json`);
const trust = json('security/fixtures/trust-v1.synthetic.json');
const artifact = { name: 'artifact.txt', bytes: readFileSync(path.join(ROOT, FX, 'artifact.txt')) };
const NOW = Date.parse('2026-12-30T12:00:00Z');

// A synthetic file system: the policy and lockfiles are fixed strings, so a
// test can change one byte and see the digest move.
const files = Object.fromEntries([...policyFiles(ROOT), ...LOCKFILES].map((p) => [p, Buffer.from(`synthetic ${p}\n`)]));
files['.github/workflows/security-scans.yml'] = Buffer.from("env:\n  GITLEAKS_VERSION: '9.9.9'\n");
files['package.json'] = Buffer.from('{"packageManager":"pnpm@0.0.0"}');
const fsWith = (over = {}) => {
  const f = { ...files, ...over };
  return { readBytes: (p) => f[p] ?? null, readText: (p) => (f[p] ? f[p].toString('utf8') : null) };
};
const base = (over = {}) => ({ ctx: clone(ctx), action: 'deploy-production', runs: clone(runs), needs: clone(needs), trust: clone(trust), artifact, ...fsWith(), policyPaths: policyFiles(ROOT), now: NOW, ...over });
const D = (over) => decide(base(over));
const state = (r, id) => r.controls.find((c) => c.id === id)?.state;

// ── The all-good synthetic case ────────────────────────────────────────────
const good = decide(base());
check('every control passing allows every action', good.decision === 'allowed' && good.allowedActions.length === Object.keys(ACTIONS).length, good.reason);
check('the record is bound to repository, commit, base, workflow and run', good.binding.repository === ctx.repo && good.binding.commit === ctx.commit && good.binding.baseCommit === ctx.base && good.binding.workflow === ctx.workflowRef && good.binding.runId === ctx.runId);
check('the policy digest covers the invariants script and page, the exception register and every workflow', ['scripts/check-security-invariants.mjs', 'docs/security-invariants.md', '.scan-exceptions.json', '.github/workflows/ci.yml', '.github/workflows/security-scans.yml'].every((p) => good.binding.policyDigest.files.some((f) => f.path === p)) && /^[0-9a-f]{64}$/.test(good.binding.policyDigest.digest));
check('every tracked workflow is in the policy', policyFiles(ROOT).filter((p) => p.startsWith('.github/workflows/')).length >= 15);
check('lockfile digests are recorded', LOCKFILES.every((p) => good.binding.dependencies.files.some((f) => f.path === p && /^[0-9a-f]{64}$/.test(f.sha256))));
check('tool and rule versions are recorded', good.binding.tools.scanners.gitleaks === '9.9.9' && good.binding.tools.packageManager === 'pnpm@0.0.0' && good.binding.tools.releaseDecisionSchema === 1);
check('the artifact digest is bound', good.binding.artifact?.sha256 && good.binding.artifact.name === 'artifact.txt');
check('expiry is 24 hours after issue when the evidence is fresh', good.issuedAt === '2026-12-30T12:00:00Z' && good.expiresAt === '2026-12-31T12:00:00Z', good.expiresAt);
check('expiry is 48 hours after the oldest passing run when that is sooner', decide(base({ runs: runs.map((r) => (r.workflowPath.endsWith('security-scans.yml') ? { ...r, completedAt: '2026-12-28T20:00:00Z' } : r)) })).expiresAt === '2026-12-30T20:00:00Z');
check('allowed names the next safe action and the expiry', /Proceed with deploy-production/.test(good.nextSafeAction) && good.nextSafeAction.includes(good.expiresAt));
check('the record carries its integrity digest', good.decisionSha256 === recordDigest(good));
check('evidence references are the runs, HTTPS only', good.evidence.length === 3 && good.evidence.every((e) => e.startsWith('https://github.com/example-owner/synthetic-product/actions/runs/')), good.evidence.join(' '));

// ── Never allowed from anything but a pass ─────────────────────────────────
const runWith = (wf, change) => D({ runs: runs.map((r) => (r.workflowPath.endsWith(wf) ? { ...r, ...change } : r)) });
const cases = [
  ['missing scans', D({ runs: runs.filter((r) => !r.workflowPath.endsWith('security-scans.yml')) }), 'scans.security', 'missing'],
  ['skipped scans', runWith('security-scans.yml', { conclusion: 'skipped' }), 'scans.security', 'skipped'],
  ['cancelled scans', runWith('security-scans.yml', { conclusion: 'cancelled' }), 'scans.security', 'cancelled'],
  ['unavailable scans (neutral)', runWith('security-scans.yml', { conclusion: 'neutral' }), 'scans.security', 'unavailable'],
  ['pending scans', runWith('security-scans.yml', { status: 'in_progress', conclusion: null }), 'scans.security', 'pending'],
  ['stale scans', runWith('security-scans.yml', { completedAt: '2026-12-27T00:00:00Z' }), 'scans.security', 'stale'],
  ['failed scans', runWith('security-scans.yml', { conclusion: 'failure' }), 'scans.security', 'failed'],
  ['timed-out scans', runWith('security-scans.yml', { conclusion: 'timed_out' }), 'scans.security', 'failed'],
  ['scans on another commit', runWith('security-scans.yml', { headSha: '4'.repeat(40) }), 'scans.security', 'mismatched'],
  ['scans from a fork', runWith('security-scans.yml', { headRepository: 'someone/fork' }), 'scans.security', 'mismatched'],
  ['scans from a pull request', runWith('security-scans.yml', { event: 'pull_request' }), 'scans.security', 'mismatched'],
  ['scans from another scope', runWith('security-scans.yml', { scope: 'schedule' }), 'scans.security', 'mismatched'],
  ['scans named as another workflow', runWith('security-scans.yml', { workflowPath: '.github/workflows/other.yml' }), 'scans.security', 'missing'],
  ['missing source evidence', D({ runs: runs.filter((r) => !r.workflowPath.endsWith('msz-source-evidence.yml')) }), 'source.evidence', 'missing'],
  ['failed check job', D({ needs: { ...needs, check: { result: 'failure' } } }), 'ci.check', 'failed'],
  ['skipped installer job', D({ needs: { ...needs, installer: { result: 'skipped' } } }), 'ci.installer', 'skipped'],
  ['cancelled audit job', D({ needs: { ...needs, audit: { result: 'cancelled' } } }), 'ci.audit', 'cancelled'],
  ['missing installer job', D({ needs: { check: needs.check, audit: needs.audit } }), 'ci.installer', 'missing'],
  ['needs outside ci.yml', D({ ctx: { ...ctx, workflowRef: `${ctx.repo}/.github/workflows/other.yml@refs/heads/main` } }), 'ci.check', 'mismatched'],
  ['needs on a branch', D({ ctx: { ...ctx, ref: 'refs/heads/feature' } }), 'ci.check', 'mismatched'],
  ['no artifact', D({ artifact: null }), 'artifact.digest', 'missing'],
  ['trust contract for another repository', D({ trust: { ...clone(trust), repo: 'example-owner/other' } }), 'trust.contract', 'failed'],
  ['no trust contract', D({ trust: null }), 'trust.contract', 'missing'],
  ['a failed trust check at this commit', D({ ctx: { ...ctx, commit: '1'.repeat(40) }, runs: runs.map((r) => ({ ...r, headSha: '1'.repeat(40) })) }), 'trust.contract', 'failed'],
];
for (const [name, r, id, want] of cases) {
  check(`${name}: ${id} is ${want}`, state(r, id) === want, `got ${state(r, id)}: ${r.controls.find((c) => c.id === id)?.reason}`);
  check(`${name}: never allowed`, r.decision === 'denied' && r.failedControls.some((f) => f.id === id && f.state === want), r.reason);
  check(`${name}: the reason names the control`, r.reason.includes(id));
}
check('without needs, the whole ci.yml run stands for the three jobs', state(D({ needs: null }), 'ci.check') === 'pass' && /whole ci\.yml run/.test(D({ needs: null }).controls[0].reason));
check('without needs or a ci.yml run, the jobs are missing', ['ci.check', 'ci.audit', 'ci.installer'].every((id) => state(D({ needs: null, runs: [] }), id) === 'missing'));
check('the latest completed matching run wins (a passing re-run after a failure)', state(D({ runs: [...runs, { ...runs[1], conclusion: 'failure', completedAt: '2026-12-30T09:00:00Z', htmlUrl: 'https://github.com/example-owner/synthetic-product/actions/runs/999' }] }), 'scans.security') === 'pass');
check('a later failure overrides an earlier pass', state(D({ runs: [...runs, { ...runs[1], conclusion: 'failure', completedAt: '2026-12-30T11:00:00Z', htmlUrl: 'https://github.com/example-owner/synthetic-product/actions/runs/998' }] }), 'scans.security') === 'failed');
check('tag-release-candidate does not need the scans or the artifact', decide(base({ action: 'tag-release-candidate', runs: runs.filter((r) => r.workflowPath.endsWith('ci.yml')), artifact: null })).decision === 'allowed');
check('allowedActions lists only actions whose controls all passed', JSON.stringify(decide(base({ artifact: null })).allowedActions) === JSON.stringify(['tag-release-candidate']));

// ── Next safe action ───────────────────────────────────────────────────────
check('failed: fix in a new commit, this record cannot be reused', /new commit/.test(runWith('security-scans.yml', { conclusion: 'failure' }).nextSafeAction));
check('pending: wait', /^Wait for security-scans\.yml/.test(runWith('security-scans.yml', { status: 'queued', conclusion: null }).nextSafeAction));
check('stale: re-run', /older than 48 hours/.test(runWith('security-scans.yml', { completedAt: '2026-12-01T00:00:00Z' }).nextSafeAction));
check('mismatched: evidence for exactly this commit', /exactly 2{40}/.test(runWith('security-scans.yml', { headSha: '4'.repeat(40) }).nextSafeAction));
check('missing artifact: build it', /--artifact/.test(D({ artifact: null }).nextSafeAction));
check('failed outranks missing when choosing the next action', /new commit/.test(D({ artifact: null, needs: { ...needs, check: { result: 'failure' } } }).nextSafeAction));

// ── Refusals ───────────────────────────────────────────────────────────────
const throws = (fn, re) => { try { fn(); return false; } catch (e) { return re.test(e.message); } };
check('refuses to decide in a pull_request job', throws(() => decide(base({ ctx: { ...ctx, event: 'pull_request' } })), /pull_request/));
check('refuses a short commit', throws(() => decide(base({ ctx: { ...ctx, commit: '2222222' } })), /full 40-character/));
check('refuses an unknown action', throws(() => decide(base({ action: 'ship-it' })), /unknown action/));
check('refuses a malformed base', throws(() => decide(base({ ctx: { ...ctx, base: 'main' } })), /base/));

// ── Verify: replay, policy, dependencies, artifact, expiry, tampering ──────
const vopts = (over = {}) => ({ ctx: clone(ctx), action: 'deploy-production', artifact, ...fsWith(), policyPaths: policyFiles(ROOT), now: NOW + 3_600_000, ...over });
check('verify: the same commit, policy, dependencies and artifact is valid and allowed', verify(good, vopts()).allowed === true);
check('verify: replay against a different commit is refused', /replay against a different commit/.test(verify(good, vopts({ ctx: { ...ctx, commit: '5'.repeat(40) } })).problems.join(' ')) && !verify(good, vopts({ ctx: { ...ctx, commit: '5'.repeat(40) } })).allowed);
check('verify: another repository is refused', !verify(good, vopts({ ctx: { ...ctx, repo: 'example-owner/other' } })).allowed);
check('verify: a changed policy file invalidates it', /policy digest changed/.test(verify(good, vopts(fsWith({ 'docs/security-invariants.md': Buffer.from('changed') }))).problems.join(' ')));
check('verify: a changed workflow invalidates it', !verify(good, vopts(fsWith({ '.github/workflows/ci.yml': Buffer.from('changed') }))).allowed);
check('verify: a changed exception register invalidates it', !verify(good, vopts(fsWith({ '.scan-exceptions.json': Buffer.from('{}') }))).allowed);
check('verify: a changed lockfile invalidates it', /lockfiles changed/.test(verify(good, vopts(fsWith({ 'pnpm-lock.yaml': Buffer.from('x') }))).problems.join(' ')));
check('verify: a changed artifact invalidates it', /artifact changed/.test(verify(good, vopts({ artifact: { name: 'artifact.txt', bytes: Buffer.from('other') } })).problems.join(' ')));
check('verify: a missing artifact invalidates it', !verify(good, vopts({ artifact: null })).allowed);
check('verify: an expired record is refused', /expired/.test(verify(good, vopts({ now: NOW + 25 * 3_600_000 })).problems.join(' ')));
const tampered = { ...clone(good), decision: 'allowed', allowedActions: [...good.allowedActions] };
tampered.binding.commit = '6'.repeat(40);
check('verify: an edited record is refused (integrity digest)', /altered/.test(verify(tampered, vopts({ ctx: { ...ctx, commit: '6'.repeat(40) } })).problems.join(' ')));
const denied = decide(base({ artifact: null }));
check('verify: a valid record still does not allow what it denied', (() => { const v = verify(denied, vopts({ artifact: null })); return v.valid && !v.allowed && /not allowed/.test(v.denied); })());
check('digestFiles records a missing file as missing, and the digest moves', (() => { const a = digestFiles(['x'], () => null); const b = digestFiles(['x'], () => Buffer.from('1')); return a.files[0].sha256 === null && a.digest !== b.digest; })());

// ── The CLI: synthetic context, advisory exit, never writes a tracked file ─
const tmp = mkdtempSync(path.join(tmpdir(), 'release-decision-'));
try {
  const run = (args) => spawnSync(process.execPath, [path.join(ROOT, 'scripts/release-decision.mjs'), ...args], { cwd: ROOT, encoding: 'utf8', env: { PATH: process.env.PATH } });
  const out = path.join(tmp, 'd.json');
  const r1 = run(['--context', path.join(ROOT, FX, 'context.json'), '--runs', path.join(ROOT, FX, 'runs.json'), '--needs', path.join(ROOT, FX, 'needs.json'), '--action', 'tag-release-candidate', '--now', '2026-12-30T12:00:00Z', '--out', out]);
  const d1 = JSON.parse(readFileSync(out, 'utf8'));
  // The CLI reads the real security/trust-v1.json, which is for agit8or1/rem0te, so the synthetic repository fails the contract.
  check('CLI: a denied decision exits 1 without --advisory', r1.status === 1 && d1.decision === 'denied' && d1.failedControls.some((f) => f.id === 'trust.contract'), r1.stderr);
  const r2 = run(['--context', path.join(ROOT, FX, 'context.json'), '--action', 'tag-release-candidate', '--advisory', '--out', out, '--summary', path.join(tmp, 's.md')]);
  check('CLI: --advisory exits 0 on a denial and writes a summary', r2.status === 0 && /advisory: gates nothing/.test(readFileSync(path.join(tmp, 's.md'), 'utf8')), r2.stderr);
  const r3 = run(['--context', path.join(ROOT, FX, 'context.json'), '--out', 'security/trust-v1.json']);
  check('CLI: refuses to write a tracked file', r3.status === 2 && /tracked file/.test(r3.stderr), r3.stderr);
  writeFileSync(path.join(tmp, 'pr.json'), JSON.stringify({ ...ctx, event: 'pull_request' }));
  const r4 = run(['--context', path.join(tmp, 'pr.json'), '--advisory']);
  check('CLI: refuses a pull_request context even when advisory', r4.status === 2 && /pull_request/.test(r4.stderr), r4.stderr);
  const r5 = run(['--context', path.join(ROOT, FX, 'context.json'), '--verify', out]);
  check('CLI: --verify of a denied record exits 1', r5.status === 1 && JSON.parse(r5.stdout).allowed === false, r5.stdout);
} finally { rmSync(tmp, { recursive: true, force: true }); }

// 0.325.10: a reason's backslash is escaped before its pipe, so `a\|b` cannot
// turn the escape into a literal backslash and split the table cell (CodeQL
// js/incomplete-sanitization).
{
  const md = summaryMarkdown({ advisory: true, decision: 'deny', action: 'x', binding: { commit: 'c', policyDigest: { digest: '0'.repeat(64) } }, reason: 'r', nextSafeAction: 'n', allowedActions: [], expiresAt: 'e', controls: [{ id: 'k', state: 'failed', reason: 'a\\|b' }] });
  check('summary: a backslash before a pipe stays inside its cell', md.includes('| a\\\\\\|b |'), md.split('\n').pop());
}

console.log(`release-decision: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
