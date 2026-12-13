#!/usr/bin/env node
// A patch policy's severity filter and the classes Windows never rates
// (0.196.4, patch.severity-filter-unrated), apps/web/lib/patching.ts.
//
//   node apps/web/scripts/unit-patch-severity.mjs
//
// Windows Update gives an MSRC severity only to Security Updates. The API
// treats an update with no severity as Unrated (actions/patch-policy.ts), so a
// policy that names severities but not Unrated never installs a Critical
// Update, a rollup, a driver or a definition update. Production had exactly
// such a policy, installing nothing, and the form said nothing. The form and
// the policy page now warn; this checks the rule they share, and that it
// agrees with the API's.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const API = join(WEB, '..', 'api');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const src = readFileSync(join(WEB, 'lib', 'patching.ts'), 'utf8');
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
if (/\brequire\s*\(/.test(js)) throw new Error('lib/patching.ts imports a module: it must stay pure');
const mod = { exports: {} };
new Function('module', 'exports', js)(mod, mod.exports);
const P = mod.exports;

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const id = (name) => Object.entries(P.CLASS_NAMES).find(([, n]) => n === name)?.[0];
const SEC = id('Security Updates'), CRIT = id('Critical Updates'), DRV = id('Drivers'), DEF = id('Definition Updates');

check('Security Updates is the rated class', P.SECURITY_UPDATES_CLASS === SEC, P.SECURITY_UPDATES_CLASS);
for (const [classes, sev, want, what] of [
  [[SEC, CRIT], ['Critical', 'Important'], ['Critical Updates'], 'Critical + Important shuts out Critical Updates'],
  [[SEC, CRIT, DRV, DEF], ['Critical'], ['Critical Updates', 'Drivers', 'Definition Updates'], 'every unrated class ticked is named'],
  [[SEC, CRIT], ['Critical', 'Unrated'], [], 'Unrated ticked: nothing shut out'],
  [[SEC, CRIT], [], [], 'no severity ticked (any): nothing shut out'],
  [[SEC, CRIT], undefined, [], 'no severity filter at all: nothing shut out'],
  [[SEC], ['Critical'], [], 'Security Updates alone: the filter works as meant'],
  [[CRIT], ['Low'], ['Critical Updates'], 'a filter on Critical Updates only installs nothing'],
]) {
  const got = P.classesShutOutBySeverity(classes, sev);
  check(what, j(got) === j(want), j(got));
}
check('one class reads in the singular', P.severityShutOutWarning(['Critical Updates']) === 'Critical Updates has no severity in Windows Update, so with these severities it never installs. Tick Unrated to include it.', P.severityShutOutWarning(['Critical Updates']));
check('several read in the plural', /^Critical Updates, Drivers have no severity .* they never install\. Tick Unrated to include them\.$/.test(P.severityShutOutWarning(['Critical Updates', 'Drivers'])));

// The rule must be the API's: an update with no severity is Unrated, and the
// severity list is the same five words.
const policy = readFileSync(join(API, 'src', 'actions', 'patch-policy.ts'), 'utf8');
check("the API treats a missing severity as 'Unrated'", /\(u\.severity \|\| 'Unrated'\)/.test(policy));
check('the API and the console list the same severities', policy.includes(`export const SEVERITIES = ${j([...P.SEVERITIES]).replace(/"/g, "'").replace(/,/g, ', ')} as const;`));

// Both places a person sees the filter show the warning.
const form = readFileSync(join(WEB, 'components', 'patching', 'patch-policies.tsx'), 'utf8');
const page = readFileSync(join(WEB, 'app', '(app)', 'patching', 'policies', '[id]', 'page.tsx'), 'utf8');
check('the policy form warns', /classesShutOutBySeverity\(classes, severities\)/.test(form) && form.includes('data-testid="policy-severity-unrated-warning"'));
check('the policy page warns', /classesShutOutBySeverity\(d\.allow\.classifications, d\.allow\.severities\)/.test(page) && page.includes('data-testid="policy-severity-unrated-warning"'));

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error('  - ' + f);
  process.exit(1);
}
console.log(`✓ ${passed} patch severity checks passed`);
