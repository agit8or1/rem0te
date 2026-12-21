#!/usr/bin/env node
// The feature upgrades console's rules (0.247, §246, pm.feature-upgrade-console),
// apps/web/lib/feature-upgrades.ts.
//
//   node apps/web/scripts/unit-feature-upgrades.mjs
//
// The page draws the 0.245 routes (§242) and decides nothing itself. These
// checks hold what it does draw to the API: the same target releases, the
// same nine checks, the same limits; Unknown never drawn as a pass; a status
// word for every policy status and none that says an upgrade happened; a
// group adds only eligible devices; a refusal is the server's code and words.
// Pure: the module is transpiled with the workspace's TypeScript and imported
// from a data: URL (no eval, no Function).
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const API = join(WEB, '..', 'api');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const src = readFileSync(join(WEB, 'lib', 'feature-upgrades.ts'), 'utf8');
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2021 } }).outputText;
if (/^\s*import\s/m.test(js)) throw new Error('lib/feature-upgrades.ts imports a module at run time: it must stay pure');
const F = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

// ── The same releases, checks and limits as the API ─────────────────────────
const pp = readFileSync(join(API, 'src', 'actions', 'patch-policy.ts'), 'utf8');
const rel = /export const FEATURE_RELEASES = \{([\s\S]*?)\} as const;/.exec(pp)?.[1] ?? '';
const apiReleases = [...rel.matchAll(/^\s*'([0-9]{2}H[12])':/gm)].map((m) => m[1]);
check('the target releases are the API\'s FEATURE_RELEASES, in order', apiReleases.length >= 1 && j(apiReleases) === j([...F.FEATURE_RELEASE_IDS]), `${apiReleases} / ${F.FEATURE_RELEASE_IDS}`);
check('MAX_FEATURE_UPGRADE_DAYS is the API\'s MAX_POLICY_DAYS', new RegExp(`export const MAX_POLICY_DAYS = ${F.MAX_FEATURE_UPGRADE_DAYS};`).test(pp), String(F.MAX_FEATURE_UPGRADE_DAYS));
check('MAX_FEATURE_UPGRADE_DEVICES is the API\'s MAX_RING_TARGETS', new RegExp(`export const MAX_RING_TARGETS = ${F.MAX_FEATURE_UPGRADE_DEVICES};`).test(readFileSync(join(API, 'src', 'actions', 'catalog.ts'), 'utf8')), String(F.MAX_FEATURE_UPGRADE_DEVICES));
const fu = readFileSync(join(API, 'src', 'patching', 'feature-upgrade.ts'), 'utf8');
const apiChecks = [...new Set([...fu.matchAll(/\badd\('([a-z_]+)'/g)].map((m) => m[1]))];
check('the nine checks are feature-upgrade.ts\'s, in its order', apiChecks.length === 9 && j(apiChecks) === j([...F.CHECK_IDS]), `${apiChecks} / ${F.CHECK_IDS}`);

// ── Words ─────────────────────────────────────────────────────────────────
for (const s of ['AWAITING_APPROVAL', 'ACTIVE', 'EXPIRED', 'REVOKED', 'REJECTED']) {
  const w = F.policyStatusWords(s);
  check(`${s} has a word and a tone`, typeof w.label === 'string' && w.label.length > 2 && typeof w.tone === 'string', j(w));
  check(`${s}'s word never says an upgrade happened`, !/upgrad|install|done|complete/i.test(w.label), w.label);
}
check('the four statuses the page names read as asked', j(['AWAITING_APPROVAL', 'ACTIVE', 'EXPIRED', 'REVOKED'].map((s) => F.policyStatusWords(s).label)) === j(['Awaiting approval', 'Approved', 'Expired', 'Revoked']));
check('an approved policy is not drawn as a success (nothing runs under it)', F.policyStatusWords('ACTIVE').tone !== 'success');
check('a status the page does not know is said, not hidden', F.policyStatusWords('SOMETHING_NEW').label === 'something new');
check('pass, fail and unknown are three words', j(['pass', 'fail', 'unknown'].map((s) => F.checkWords(s).label)) === j(['Pass', 'Fail', 'Unknown']));
for (const s of ['unknown', '', 'PASS', 'passed', undefined]) check(`check state ${j(s)} is never drawn as a pass`, F.checkWords(s).label !== 'Pass' && F.checkWords(s).tone !== 'success');
check('eligible and not eligible are words', F.eligibleWords(true).label === 'Eligible' && F.eligibleWords(false).label === 'Not eligible');

// ── Who is drawn the form (the API decides per device) ─────────────────────
const no = () => false;
check('a Business User with View devices only is drawn no form', F.mayPropose({ isPlatformAdmin: false, isBusinessOwner: false, technician: null, can: no }) === false);
check('actions:request, a Business Owner, a technician and a Platform Admin are drawn the form',
  F.mayPropose({ isPlatformAdmin: false, isBusinessOwner: false, technician: null, can: (c) => c === 'actions:request' })
    && F.mayPropose({ isPlatformAdmin: false, isBusinessOwner: true, technician: null, can: no })
    && F.mayPropose({ isPlatformAdmin: false, isBusinessOwner: false, technician: { businessId: 'x' }, can: no })
    && F.mayPropose({ isPlatformAdmin: true, isBusinessOwner: false, technician: null, can: no }));

// ── Selection ─────────────────────────────────────────────────────────────
const comp = (id, eligible) => ({ endpointId: id, hostname: id, eligible, target: { release: '24H2', name: '', build: 0 }, checks: [], reasons: [], outOfServicing: null });
check('only eligible devices can be named', j(F.proposable([comp('a', true), comp('b', false), comp('c', true)]).map((c) => c.endpointId)) === j(['a', 'c']));
const g = F.addGroup(new Set(['a']), ['a', 'b', 'c', 'd'], new Set(['a', 'c', 'd']));
check('a group adds its eligible members once and counts the rest as left out', j([...g.next].sort()) === j(['a', 'c', 'd']) && g.added === 2 && g.skipped === 1, j({ next: [...g.next], added: g.added, skipped: g.skipped }));
const g0 = F.addGroup(new Set(), ['x', 'y'], new Set());
check('a group with no eligible member adds nothing', g0.next.size === 0 && g0.added === 0 && g0.skipped === 2);
const base = { name: 'Win 11', reason: 'readiness', devices: 1, expiresInDays: 90, windowReady: true };
check('a complete form is ready', F.formReady(base));
for (const [k, v] of [['name', 'ab'], ['reason', '  '], ['devices', 0], ['devices', 26], ['expiresInDays', 0], ['expiresInDays', 91], ['expiresInDays', 1.5], ['windowReady', false]]) {
  check(`not ready with ${k} = ${j(v)}`, !F.formReady({ ...base, [k]: v }));
}
check('25 devices and 1 day are the bounds', F.formReady({ ...base, devices: 25, expiresInDays: 1 }));

// ── The server's refusal, as it sent it ─────────────────────────────────────
const err = { response: { data: { code: 'FEATURE_UPGRADE_INELIGIBLE', message: 'Not eligible for the upgrade, so not proposed: PC-1: TPM 2.0: unknown', computers: [{ endpointId: 'e1', hostname: 'PC-1', reasons: ['TPM 2.0: unknown, The TPM could not be read.'], checks: [] }, { hostname: 7, reasons: 'no' }] } } };
check('the refusal is the server\'s code and message', j(F.refusalOf(err)) === j({ code: 'FEATURE_UPGRADE_INELIGIBLE', message: err.response.data.message }));
check('each refused device keeps the server\'s reasons; a malformed entry is dropped', j(F.refusalComputers(err)) === j([{ hostname: 'PC-1', reasons: ['TPM 2.0: unknown, The TPM could not be read.'] }]));
check('a message array is joined', F.refusalOf({ response: { data: { message: ['a', 'b'] } } }).message === 'a; b');
check('no response: no code, and a sentence that says only that', F.refusalOf(new Error('x')).code === null && /without a message/.test(F.refusalOf(new Error('x')).message));
check('no computers in a refusal is an empty list', F.refusalComputers({ response: { data: { code: 'SIGNER_TOO_OLD' } } }).length === 0);

if (failures.length) {
  console.error(`unit-feature-upgrades: ${passed} passed, ${failures.length} failed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`unit-feature-upgrades: ${passed} passed, 0 failed`);
