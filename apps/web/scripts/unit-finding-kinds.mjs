#!/usr/bin/env node
// Findings in words, the scores' names and the rollout's words (0.170, §160):
// apps/web/lib/finding-kinds.ts, score-names.ts and policy-rollouts.ts.
//
//   cd apps/api && npx nest build && cd ../.. && node apps/web/scripts/unit-finding-kinds.mjs
//
// The modules are pure, so each is transpiled with the workspace's TypeScript
// and run as it is. Covered: every kind of result (never checked, stale,
// unknown, excepted, managed by another authority, a partial count, the
// antivirus product) is said in words with its times, and a plain current
// pass says nothing extra; unknown and stale are never said to pass; the
// scores' names agree with the PDF's and are never "Device health"; the
// enforcement sentence is the API's word for word; and the verification line
// never says verified before the server does.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const ROOT = join(WEB, '..', '..');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const load = (name) => {
  const src = readFileSync(join(WEB, 'lib', name), 'utf8');
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  const mod = { exports: {} };
  new Function('module', 'exports', js)(mod, mod.exports);
  return { src, m: mod.exports };
};
const K = load('finding-kinds.ts'), N = load('score-names.ts'), R = load('policy-rollouts.ts');
const Rep = require(join(ROOT, 'apps', 'api', 'dist', 'security-center', 'security-report.js'));
const svc = readFileSync(join(ROOT, 'apps', 'api', 'src', 'security-center', 'security-policy-rollouts.service.ts'), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = JSON.stringify;

for (const [n, x] of [['finding-kinds', K], ['score-names', N], ['policy-rollouts', R]]) {
  const code = x.src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  check(`${n}.ts imports nothing and reads no clock, window or network`, !/^\s*import\b/m.test(x.src) && !/Date\.now|new Date|window\.|document\.|fetch\(|localStorage/.test(code));
}

// ── Finding kinds ───────────────────────────────────────────────────────────
const when = (iso) => `[${iso}]`;
const kinds = (f) => K.m.findingKinds({ status: 'pass', stale: false, stored: { status: 'pass', checkedAt: 'C' }, ...f }, when);
check('a current pass says nothing extra', kinds({}).length === 0);
const nc = kinds({ status: 'unknown', stored: null });
check('never reported: not checked, never passing', nc.length === 1 && nc[0].kind === 'not_checked' && /never as passing/.test(nc[0].text));
const st = kinds({ status: 'unknown', stale: true, stored: { status: 'pass', checkedAt: 'C' }, staleAt: 'S' });
check('stale: when it was checked, since when it stopped counting, what it said, and that it counts as unknown',
  st[0].kind === 'stale' && st[0].text.includes('[C]') && st[0].text.includes('[S]') && /It said pass then; it counts as unknown now\./.test(st[0].text), J(st));
const un = kinds({ status: 'unknown' });
check('unknown: when it was read, and never passing', un[0].kind === 'unknown' && un[0].text.includes('[C]') && /never passing/.test(un[0].text));
const ex = kinds({ status: 'fail', stored: { status: 'fail', checkedAt: 'C' }, exception: { scopeKind: 'group', expiresAt: 'E' } });
check('excepted: until when, its scope, and its real status kept', ex[0].kind === 'excepted' && ex[0].label === 'Excepted until [E]' && /a device group/.test(ex[0].text) && /real status \(Fail\)/.test(ex[0].text) && /never as passing/.test(ex[0].text));
const ext = kinds({ authority: 'group_policy', authorityCheckedAt: 'A' });
check('externally managed: who, when that was read, and that Rem0te changes nothing', ext[0].kind === 'external' && ext[0].label === 'Managed by Group Policy' && ext[0].text.includes('[A]') && /changes nothing/.test(ext[0].text));
check('an MDM and the Defender portal are named in words', kinds({ authority: 'mdm' })[0].label === 'Managed by MDM (Intune or another)' && kinds({ authority: 'defender_portal' })[0].label === 'Managed by the Microsoft Defender portal');
check('no other authority, or unknown, adds no external line (unknown is said on the finding itself)', kinds({ authority: 'none' }).length === 0 && kinds({ authority: 'unknown' }).length === 0);
const pa = kinds({ partial: 'Partial count: only X.' });
check('a partial count is said with what it leaves out', pa[0].kind === 'partial' && pa[0].label === 'Partial count' && pa[0].text === 'Partial count: only X.');
const pr = kinds({ provider: 'ClamAV' });
check('the antivirus product is named', pr[0].kind === 'provider' && pr[0].text === 'Read from ClamAV.');
const all = kinds({ status: 'fail', stale: true, stored: { status: 'fail', checkedAt: 'C' }, staleAt: 'S', exception: { scopeKind: 'endpoint', expiresAt: 'E' }, authority: 'mdm', authorityCheckedAt: 'A', partial: 'P', provider: 'XProtect' });
check('several kinds at once are all said, in a fixed order', J(all.map((x) => x.kind)) === J(['provider', 'stale', 'excepted', 'external', 'partial']), J(all.map((x) => x.kind)));

// ── The scores' names ───────────────────────────────────────────────────────
check('the console and the PDF name the scores alike', J(N.m.SCORE_NAMES) === J({ posture: Rep.SCORE_NAMES.posture, health: Rep.SCORE_NAMES.health }) && N.m.SCORES_APART === Rep.SCORES_APART);
check('neither is ever called Device health', !Object.values(N.m.SCORE_NAMES).some((v) => /device health/i.test(v)) && /not the Endpoint Health score/.test(N.m.HEALTH_REPORT_NOTE));
check('Endpoint Health says it is not a security judgement', /Not a security judgement/.test(N.m.SCORE_ABOUT.health));

// ── Rollouts ────────────────────────────────────────────────────────────────
check('the enforcement sentence is the API\'s, word for word', svc.includes(`'${R.m.ENFORCEMENT_NOTE}'`));
const sum = (o) => ({ summary: { awaiting_assessment: 0, as_predicted: 0, differs: 0, not_visible: 0, verified: false, ...o } });
check('verified is said only on the server\'s word', /^Verified/.test(R.m.verificationLine(sum({ as_predicted: 2, verified: true })))
  && /^Not verified yet: 1 not assessed since the change, 2 as predicted\.$/.test(R.m.verificationLine(sum({ as_predicted: 2, awaiting_assessment: 1 })))
  && /^Not verified/.test(R.m.verificationLine(sum({}))));
const st2 = (k) => k.toLowerCase();
check('a change is said in one line', R.m.changeLine({ kind: 'assignment', change: { kind: 'assignment', scopeKind: 'customer', exclude: false }, stage: 'pilot', pilotGroupId: 'g', revisionNumber: null, baseRevision: 1 }, st2) === 'An assignment to customer, through a pilot group first (now: pilot)'
  && R.m.changeLine({ kind: 'revision', change: { kind: 'revision', toRevision: 2 }, stage: null, pilotGroupId: null, revisionNumber: null, baseRevision: 3 }, st2) === 'Go back to the settings of revision 2');

if (failures.length) {
  console.error(`✗ ${failures.length} of ${failures.length + passed} failed:\n  ${failures.join('\n  ')}`);
  process.exit(1);
}
console.log(`✓ finding kinds, score names and rollout words: ${passed} checks passed`);
