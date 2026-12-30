#!/usr/bin/env node
// Unit tests for the shared evidence contract (security/trust-v1.json), its
// generator, the live-run overlay rules and the outbound inventory check
// (0.318, §329). Offline: nothing is fetched. CI runs it in the check job.
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateTrust, effectiveStatus, overlayRun, evidenceProblem, isImmutableEvidence } from './lib/trust-v1.mjs';
import { renderOutbound } from './gen-trust.mjs';
import { scanText, isReserved, checkInventory, scanRepo, hostMatches } from './check-outbound.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const json = (p) => JSON.parse(readFileSync(path.join(ROOT, p), 'utf8'));
let pass = 0, fail = 0;
function check(name, ok, detail = '') {
  if (ok) { pass++; } else { fail++; console.error(`✗ ${name}${detail ? `\n    ${detail}` : ''}`); }
}
const clone = (o) => JSON.parse(JSON.stringify(o));
const fx = json('security/fixtures/trust-v1.synthetic.json');
const has = (problems, re) => problems.some((p) => re.test(p));
const mutate = (fn) => { const d = clone(fx); fn(d); return validateTrust(d, { expectRepo: 'example-owner/synthetic-product' }); };

// ── The fixture and the real file are valid ───────────────────────────────
check('synthetic fixture is valid', validateTrust(fx, { expectRepo: 'example-owner/synthetic-product' }).length === 0, validateTrust(fx).join('; '));
const real = json('security/trust-v1.json');
check('security/trust-v1.json is valid for agit8or1/rem0te', validateTrust(real, { expectRepo: 'agit8or1/rem0te' }).length === 0, validateTrust(real, { expectRepo: 'agit8or1/rem0te' }).join('; '));
check('repository identity is exact', has(validateTrust(fx, { expectRepo: 'agit8or1/rem0te' }), /expected exactly agit8or1\/rem0te/));
check('real file carries no unknown root keys and every array', ['claims', 'checks', 'connections', 'artifacts'].every((k) => Array.isArray(real[k])) && Object.keys(real).length === 8);

// ── Types, enums, dates, ids, links ───────────────────────────────────────
check('schemaVersion must be the integer 1', has(mutate((d) => { d.schemaVersion = '1'; }), /schemaVersion/));
check('missing root key is refused', has(mutate((d) => { delete d.artifacts; }), /missing root key artifacts/));
check('unknown root key is refused', has(mutate((d) => { d.extra = 1; }), /unknown root key extra/));
check('unknown item key is refused', has(mutate((d) => { d.claims[0].score = 10; }), /unknown key score/));
check('status enum', has(mutate((d) => { d.claims[0].status = 'green'; }), /status must be one of/));
check('defaultState enum', has(mutate((d) => { d.claims[0].defaultState = 'yes'; }), /defaultState/));
check('result enum', has(mutate((d) => { d.checks[0].result = 'ok'; }), /result must be one of/));
check('reviewedAt must be UTC', has(mutate((d) => { d.claims[0].reviewedAt = '2026-01-02 03:04'; }), /reviewedAt/));
check('reviewedAt with an offset is refused', has(mutate((d) => { d.claims[0].reviewedAt = '2026-01-02T03:04:05+01:00'; }), /reviewedAt/));
check('commit must be a full SHA', has(mutate((d) => { d.claims[0].commit = '1111111'; }), /full 40-character SHA/));
check('duplicate ids within an array are refused', has(mutate((d) => { d.checks[1].id = d.checks[0].id; }), /duplicate id/));
check('ids must be stable lower-case identifiers', has(mutate((d) => { d.claims[0].id = 'Has Spaces'; }), /stable lower-case/));
check('enabledByDefault must be boolean or null', has(mutate((d) => { d.connections[0].enabledByDefault = 'yes'; }), /enabledByDefault/));
check('policyUrl must be HTTPS or null', has(mutate((d) => { d.policyUrl = 'http://example.org/'; }), /policyUrl/));
check('runUrl must be HTTPS or null', has(mutate((d) => { d.checks[0].runUrl = 'ftp://x'; }), /runUrl/));
check('sha256 must be 64 hex', has(mutate((d) => { d.artifacts[0].sha256 = 'abc'; }), /sha256/));

// ── Evidence ──────────────────────────────────────────────────────────────
check('evidence must be HTTPS', evidenceProblem('http://github.com/a/b') !== null);
check('evidence host must be public evidence', /not a public evidence host/.test(evidenceProblem('https://ci.internal.example/run/1') ?? ''));
check('a blob link must name a full SHA, not a branch', /not a full commit SHA/.test(evidenceProblem('https://github.com/a/b/blob/main/x.ts') ?? ''));
check('a blob at a full SHA is immutable', isImmutableEvidence('https://github.com/a/b/blob/1111111111111111111111111111111111111111/x.ts#L1'));
check('an Actions run is immutable', isImmutableEvidence('https://github.com/a/b/actions/runs/123'));
check('a repository home page is not immutable', !isImmutableEvidence('https://github.com/a/b'));

// ── Never green from missing data ────────────────────────────────────────
check('verified without evidence is refused', has(mutate((d) => { d.claims[0].evidence = []; }), /verified needs evidence/));
check('verified with only mutable evidence is refused', has(mutate((d) => { d.claims[0].evidence = ['https://scorecard.dev/viewer/?uri=x']; }), /immutable evidence/));
check('verified without a commit is refused', has(mutate((d) => { d.claims[0].commit = null; }), /exact source commit/));
check('verified without a review date is refused', has(mutate((d) => { d.claims[0].reviewedAt = null; }), /review date/));
for (const r of ['fail', 'skipped', 'cancelled', 'unavailable', 'pending']) {
  check(`a check whose result is ${r} cannot be verified`, has(mutate((d) => { d.checks[0].result = r; }), /cannot be verified/));
}
check('a verified check needs its run', has(mutate((d) => { d.checks[0].runUrl = null; }), /needs the run/));
check('a failed result must be reported failed', has(mutate((d) => { d.checks[1].status = 'partial'; }), /must have status failed/));
check('a verified artifact needs URL and digest', has(mutate((d) => { d.artifacts[0].sha256 = null; }), /URL and SHA-256/));

// ── No environment data, tokens or private details ────────────────────────
check('a GitHub token is refused', has(mutate((d) => { d.claims[0].limitations = 'ghp_' + 'a'.repeat(36); }), /GitHub token/));
check('a private key is refused', has(mutate((d) => { d.claims[0].summary = '-----BEGIN OPENSSH PRIVATE KEY-----'; }), /private key/));
check('a private IP address is refused', has(mutate((d) => { d.connections[0].destination = '10.1.2.3'; }), /private IP/));
check('an email address is refused', has(mutate((d) => { d.claims[0].setup = 'ask admin@customer.example'; }), /email address/));

// ── Staleness ─────────────────────────────────────────────────────────────
const at = Date.parse('2026-01-02T04:00:00Z');
const ci = fx.checks[0];
check('fresh within 48 hours', effectiveStatus(ci, at + 47 * 3_600_000) === 'verified');
check('stale after 48 hours', effectiveStatus(ci, at + 49 * 3_600_000) === 'stale');
check('a weekly check is judged by its week', effectiveStatus(ci, at + 200 * 3_600_000, 168) === 'verified' && effectiveStatus(ci, at + 217 * 3_600_000, 168) === 'stale');
check('historical evidence stays dated, never stale', effectiveStatus(ci, at + 1e6 * 3_600_000, Infinity) === 'verified');
check('failed is never promoted by time', effectiveStatus(fx.checks[1], at + 1e6 * 3_600_000) === 'failed');
check('verified without a date reads unknown', effectiveStatus({ ...ci, reviewedAt: null }, at) === 'unknown');

// ── Live-run overlay ─────────────────────────────────────────────────────
const rule = { checkId: 'synthetic.ci', workflowPath: '.github/workflows/ci.yml', events: ['push'], scope: 'push to main' };
const run = {
  repository: 'example-owner/synthetic-product', headRepository: 'example-owner/synthetic-product', workflowPath: '.github/workflows/ci.yml',
  event: 'push', scope: 'push to main', headSha: '1111111111111111111111111111111111111111', status: 'completed', conclusion: 'success',
  completedAt: '2026-01-03T00:00:00Z', htmlUrl: 'https://github.com/example-owner/synthetic-product/actions/runs/9',
};
const before = JSON.stringify(fx);
const ok = overlayRun(fx, rule, run);
check('a matching run is overlaid', ok.applied && ok.doc.checks[0].reviewedAt === '2026-01-03T00:00:00Z' && ok.doc.checks[0].runUrl.endsWith('/9'));
check('the overlay changes nothing in place', JSON.stringify(fx) === before);
check('the overlaid document is still valid', validateTrust(ok.doc).length === 0, validateTrust(ok.doc).join('; '));
check('a failing run becomes failed, never green', (() => { const r = overlayRun(fx, rule, { ...run, conclusion: 'failure' }); return r.applied && r.doc.checks[0].result === 'fail' && r.doc.checks[0].status === 'failed'; })());
check('a cancelled run is not verified', overlayRun(fx, rule, { ...run, conclusion: 'cancelled' }).doc.checks[0].status === 'unknown');
check('an unfinished run keeps the last result and marks it stale', (() => { const r = overlayRun(fx, rule, { ...run, status: 'in_progress', conclusion: null }); return r.doc.checks[0].status === 'stale' && r.doc.checks[0].result === 'pending'; })());
check('a pull_request run is refused', !overlayRun(fx, { ...rule, events: ['push', 'pull_request'] }, { ...run, event: 'pull_request' }).applied);
check('a pull_request_target run is refused', !overlayRun(fx, { ...rule, events: ['pull_request_target'] }, { ...run, event: 'pull_request_target' }).applied);
check('a fork is refused', !overlayRun(fx, rule, { ...run, headRepository: 'someone/fork' }).applied);
check('another repository is refused', !overlayRun(fx, rule, { ...run, repository: 'other/repo', headRepository: 'other/repo' }).applied);
check('another workflow is refused', !overlayRun(fx, rule, { ...run, workflowPath: '.github/workflows/other.yml' }).applied);
check('another scope is refused', !overlayRun(fx, rule, { ...run, scope: 'schedule' }).applied);
check('another commit is refused', !overlayRun(fx, rule, { ...run, headSha: '2'.repeat(40) }).applied);
check('an event the rule does not name is refused', !overlayRun(fx, rule, { ...run, event: 'schedule' }).applied);
check('a run URL that is not an Actions run is refused', !overlayRun(fx, rule, { ...run, htmlUrl: 'https://evil.example/runs/1' }).applied);

// ── The generator ─────────────────────────────────────────────────────────
const gen = (args, env = {}) => spawnSync(process.execPath, [path.join(ROOT, 'scripts/gen-trust.mjs'), ...args], { cwd: ROOT, encoding: 'utf8', env: { ...process.env, ...env } });
const g = gen(['--check']);
check('gen-trust --check: generated files are current', g.status === 0, g.stderr || g.stdout);
const pr = gen(['--overlay', '/dev/null', '--out', '/dev/null'], { GITHUB_EVENT_NAME: 'pull_request' });
check('gen-trust refuses to overlay in a pull_request job', pr.status !== 0 && /pull_request/.test(pr.stderr));
const tracked = gen(['--overlay', '/dev/null', '--out', path.join(ROOT, 'security/trust-v1.json')], { GITHUB_EVENT_NAME: 'push' });
check('gen-trust never overlays onto a tracked file', tracked.status !== 0 && /outside the tracked outputs/.test(tracked.stderr));
const inv = json('security/outbound-inventory.json');
const sample = clone(inv);
sample.connections[0].destination = 'one\\|two\r\nthree\rfour\nfive';
check('a backslash cannot cancel a table escape or a line break start another row',
  renderOutbound(sample).includes('| one\\\\\\|two three four five |'));
check('every connection in the inventory is in trust-v1.json', inv.connections.every((c) => real.connections.some((r) => r.id === c.id)));
check('connections carry no environment data and evidence at the reviewed commit', real.connections.every((c) => c.evidence.every((e) => e.includes(inv.reviewedCommit))));

// ── The outbound inventory check ─────────────────────────────────────────
check('scanText finds https and wss hosts', (() => { const s = scanText("fetch('https://api.vendor.example.net/x'); new WebSocket('wss://push.vendor.net/a')"); return s.has('api.vendor.example.net') && s.has('push.vendor.net'); })());
check('reserved names are not destinations', ['portal.example.com', 'x.invalid', 'rem0te.test', 'ollama.lan', 'localhost', 'example.org', '127.0.0.1'].every(isReserved) && !isReserved('api.github.com'));
check('wildcard patterns match subdomains only by suffix', hostMatches('*.vendor.net', 'a.vendor.net') && !hostMatches('*.vendor.net', 'evilvendor.net'));
const base = { schemaVersion: 1, connections: [{ id: 'a.b', component: 'c', destination: 'd', port: 'p', purpose: 'p', trigger: 't', data: 'd', disable: 'x', offlineImpact: 'o', thirdParty: 't', need: 'optional', enabledByDefault: false, hosts: ['api.vendor.net'], code: ['scripts/check-outbound.mjs'] }], linkOnly: { 'docs.vendor.net': 'a link' } };
const found = new Map([['api.vendor.net', new Set(['x.ts'])], ['docs.vendor.net', new Set(['y.ts'])]]);
check('a covered set passes', checkInventory(base, found).length === 0, checkInventory(base, found).join('; '));
check('a new destination fails', has(checkInventory(base, new Map([...found, ['new.vendor.net', new Set(['z.ts'])]])), /new external destination new\.vendor\.net/));
check('a listed host the code no longer names fails', has(checkInventory(base, new Map([['api.vendor.net', new Set(['x.ts'])]])), /docs\.vendor\.net is listed but no shipped code/));
check('a missing code reference fails', has(checkInventory({ ...base, connections: [{ ...base.connections[0], code: ['no/such/file.ts'] }] }, found), /does not exist/));
check('a link-only host needs its reason', has(checkInventory({ ...base, linkOnly: { 'docs.vendor.net': '' } }, found), /needs a reason/));
check('need must be required or optional', has(checkInventory({ ...base, connections: [{ ...base.connections[0], need: 'maybe' }] }, found), /need must be/));
const live = checkInventory(inv, scanRepo());
check('the repository\'s shipped code is covered by the inventory', live.length === 0, live.join('; '));

console.log(`unit-trust: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
