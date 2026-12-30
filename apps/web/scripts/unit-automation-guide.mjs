#!/usr/bin/env node
// Software and automation, guided (0.95, UX P1-9): apps/web/lib/automation-guide.ts.
//
//   node apps/web/scripts/unit-automation-guide.mjs
//
// The module is pure, so it is transpiled with the workspace's TypeScript and
// run as it is. Covered: every software reason the agent reports is
// explained, and nothing is explained that the agent never reports; search
// and filters only narrow; the script steps never claim the signer's
// allowlist; the schedule summary always states the approval and how to stop
// it; and the new pieces make no request, read no clock and add no colour.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const ROOT = join(WEB, '..', '..');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const src = readFileSync(join(WEB, 'lib', 'automation-guide.ts'), 'utf8');
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
if (/\brequire\s*\(/.test(js)) throw new Error('lib/automation-guide.ts imports a module: it must stay pure');
const mod = { exports: {} };
new Function('module', 'exports', js)(mod, mod.exports);
const G = mod.exports;

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const read = (...p) => readFileSync(join(...p), 'utf8');

// ---- Software failures agree with the agent ---------------------------------
const goSrc = read(ROOT, 'tools', 'windows-installer', 'internal', 'action', 'software.go');
const reasons = new Set();
for (const m of goSrc.matchAll(/Reason:\s*"([a-z_]+)"/g)) reasons.add(m[1]);
for (const m of goSrc.matchAll(/r\.Outcome, r\.Reason(?:, r\.Detail)?\s*=\s*"[a-z_]+",\s*"([a-z_]+)"/g)) reasons.add(m[1]);
const outcomes = new Set();
for (const m of goSrc.matchAll(/Outcome:\s*"([a-z_]+)"/g)) outcomes.add(m[1]);
for (const m of goSrc.matchAll(/r\.Outcome, r\.Reason(?:, r\.Detail)?\s*=\s*"([a-z_]+)"/g)) outcomes.add(m[1]);
for (const m of goSrc.matchAll(/r\.Outcome(?:, r\.[A-Za-z]+)*\s*=\s*"([a-z_]+)"/g)) outcomes.add(m[1]);
check('the agent source yields its reasons', reasons.size >= 14, [...reasons].join(','));
const keys = Object.keys(G.SOFTWARE_FAILURES);
const missing = [...reasons].filter((r) => !keys.includes(r));
check('every software reason the agent reports is explained', missing.length === 0, missing.join(','));
const invented = keys.filter((k) => !reasons.has(k) && !outcomes.has(k));
check('nothing is explained that the agent never reports', invented.length === 0, invented.join(','));
check('each explanation has a title, what happened and what to do',
  Object.values(G.SOFTWARE_FAILURES).every((f) => f.title.length > 5 && /[.]$/.test(f.what) && /[.]$/.test(f.fix) && !/[.]$/.test(f.title)));
check('an unknown reason is not explained (its own words are shown)', G.softwareFailure('no_such_reason') === null && G.softwareFailure(null) === null && G.softwareFailure('toString') === null);
check('a hash mismatch says nothing was installed', /nothing was installed/i.test(G.softwareFailure('hash_mismatch').what));
check('a timeout is uncertain and points at Reconcile', /uncertain/i.test(G.SOFTWARE_FAILURES.timeout.what) && /Reconcile/.test(G.SOFTWARE_FAILURES.timeout.fix));
check('managed elsewhere never suggests overriding the other tool', /from that tool/.test(G.SOFTWARE_FAILURES.managed_elsewhere.fix) && !/override|force|bypass/i.test(JSON.stringify(G.SOFTWARE_FAILURES)));
check('a restart is never done by Rem0te for a software plan', /does not restart/.test(G.SOFTWARE_FAILURES.restart_required.what));

// ---- Catalog search and facts -----------------------------------------------
const entry = (o) => ({ name: '7-Zip', packageId: '7zip.7zip', publisher: 'Igor Pavlov', version: '24.08', scope: 'global', hashSource: 'winget_pkgs', architecture: 'x64', installerSha256: 'a'.repeat(64), manifestUrl: null, manifestSha256: null, archivedAt: null, detection: { kind: 'display_name' }, ...o });
const rows = [
  entry({}),
  entry({ name: 'Notepad++', packageId: 'Notepad++.Notepad++', publisher: 'Don Ho', version: '8.6', scope: 'business', hashSource: 'admin_pasted', detection: { kind: 'uninstall_key' } }),
  entry({ name: 'Firefox', packageId: 'Mozilla.Firefox', publisher: null, version: '128.0', detection: { kind: 'file_version' } }),
];
const f = (o) => G.filterCatalog(rows, { ...G.EMPTY_CATALOG_FILTER, ...o }).map((e) => e.name);
check('an empty filter keeps every entry, in order', JSON.stringify(f({})) === JSON.stringify(['7-Zip', 'Notepad++', 'Firefox']));
check('search matches the package id, case-insensitively', JSON.stringify(f({ q: 'MOZILLA' })) === '["Firefox"]');
check('search matches the publisher and every word', JSON.stringify(f({ q: 'igor 24' })) === '["7-Zip"]' && f({ q: 'igor 8.6' }).length === 0);
check('scope, hash source and detection each narrow', JSON.stringify(f({ scope: 'business' })) === '["Notepad++"]' && JSON.stringify(f({ hash: 'admin_pasted' })) === '["Notepad++"]' && JSON.stringify(f({ detection: 'file_version' })) === '["Firefox"]');
check('a filter never adds rows', [{ q: 'x' }, { scope: 'global' }, { hash: 'winget_pkgs' }].every((o) => f(o).every((n) => f({}).includes(n))));
const facts = G.catalogFacts(entry({}), 'RULE');
const label = (fs, l) => fs.find((x) => x.label === l)?.value ?? '';
check('facts name the pinned version, prerequisites, compatibility and detection', /pinned/.test(label(facts, 'Version')) && /App Installer/.test(label(facts, 'Prerequisites')) && /Windows/.test(label(facts, 'Compatibility')) && label(facts, 'Detection rule') === 'RULE');
check('the full installer hash is shown, monospaced', facts.find((x) => x.label === 'Installer SHA-256')?.value === 'a'.repeat(64) && facts.find((x) => x.label === 'Installer SHA-256')?.mono === true);
check('adding to the catalog is said to approve nothing', /approves nothing/.test(label(facts, 'Approval')));
check('a pasted hash says to check it', /Check it/.test(label(G.catalogFacts(entry({ hashSource: 'admin_pasted' }), ''), 'Where the hash came from')));
check('an archived entry cannot be deployed', /cannot be deployed/.test(label(G.catalogFacts(entry({ archivedAt: '2026-01-01' }), ''), 'State')));
check('no manifest hash line without one', !facts.some((x) => x.label === 'Manifest SHA-256') && G.catalogFacts(entry({ manifestSha256: 'b'.repeat(64) }), '').some((x) => x.label === 'Manifest SHA-256'));

// ---- Script library ---------------------------------------------------------
const script = (o) => ({ name: 'Clear print queue', scope: 'business', businessName: 'Acme', latest: { version: 2, status: 'APPROVED', risk: 'low' }, approved: { version: 2 }, inReview: 0, ...o });
const scripts = [script({}), script({ name: 'Reset Winsock', scope: 'global', businessName: null, latest: { version: 1, status: 'IN_REVIEW', risk: 'high' }, approved: null, inReview: 1 }), script({ name: 'Draft thing', latest: { version: 1, status: 'DRAFT', risk: 'medium' }, approved: null })];
const sf = (o) => G.filterScripts(scripts, { ...G.EMPTY_SCRIPT_FILTER, ...o }).map((s) => s.name);
check('script search by name and customer', JSON.stringify(sf({ q: 'winsock' })) === '["Reset Winsock"]' && sf({ q: 'acme' }).length === 2);
check('script states narrow correctly', JSON.stringify(sf({ state: 'approved' })) === '["Clear print queue"]' && JSON.stringify(sf({ state: 'in_review' })) === '["Reset Winsock"]' && JSON.stringify(sf({ state: 'not_approved' })) === '["Reset Winsock","Draft thing"]');
check('risk and scope narrow', JSON.stringify(sf({ risk: 'high' })) === '["Reset Winsock"]' && JSON.stringify(sf({ scope: 'global' })) === '["Reset Winsock"]');
check('four steps, in order', JSON.stringify(G.SCRIPT_STEPS.map((s) => s.id)) === '["written","reviewed","allowlisted","run"]');
const schema = read(ROOT, 'apps', 'api', 'prisma', 'schema.prisma');
const statuses = schema.match(/enum ScriptVersionStatus \{([^}]*)\}/)[1].trim().split(/\s+/);
check('every script status has a step and a note', statuses.every((st) => G.scriptStep(st).note.length > 10), statuses.join(','));
check('an approved version never claims the signer’s allowlist', statuses.every((st) => G.scriptStep(st).reached !== 'allowlisted' && G.scriptStep(st).reached !== 'run'));
check('only APPROVED reaches reviewed', statuses.filter((st) => G.scriptStep(st).reached === 'reviewed').join() === 'APPROVED');
const runFacts = G.scriptRunFacts({ language: 'powershell', targetOs: 'windows' });
check('run facts name the platform, identity, timeout and output', /Windows/.test(label(runFacts, 'Supported platform')) && /SYSTEM/.test(label(runFacts, 'Runs as')) && /process tree/.test(label(runFacts, 'Timeout')) && /64 KB/.test(label(runFacts, 'Output')));
check('verification says a run is not proof of its purpose', /not that it achieved/.test(label(runFacts, 'Verification')));
const sr = read(ROOT, 'apps', 'api', 'src', 'actions', 'script-run.ts');
check('64 KB and 90 days agree with the API', /MAX_SCRIPT_OUTPUT_BYTES = 65_536/.test(sr) && /SCRIPT_OUTPUT_RETENTION_DAYS = 90/.test(sr) && /90 days/.test(label(runFacts, 'Output')));
const def = read(ROOT, 'apps', 'api', 'src', 'script-library', 'definition.ts');
// Changed in 0.311.5: 0.309.1 (§313a, the owner's decision of 2026-12-28) added POSIX sh scripts for Linux.
check('the languages and platforms are PowerShell on Windows and sh on Linux', /LANGUAGES = \['powershell', 'sh'\] as const/.test(def) && /TARGET_OS = \['windows', 'linux'\] as const/.test(def));
const linuxFacts = G.scriptRunFacts({ language: 'sh', targetOs: 'linux' });
check('Linux run facts say root, /bin/sh -s and no parameters, never SYSTEM or PowerShell', /root/.test(label(linuxFacts, 'Runs as')) && /\/bin\/sh -s/.test(label(linuxFacts, 'Runs as')) && /None/.test(label(linuxFacts, 'Parameters')) && !/SYSTEM|PowerShell/.test(linuxFacts.map((f) => f.value).join(' ')) && /64 KB/.test(label(linuxFacts, 'Output')));

// ---- Schedules ---------------------------------------------------------------
const sched = (o) => ({ name: 'Nightly cleanup', status: 'ACTIVE', paused: false, taskKind: 'script', task: 'Run Clear print queue', targets: '3 devices', businessName: 'Acme', ...o });
const sl = [sched({}), sched({ name: 'Firefox', taskKind: 'software', task: 'Install Firefox', paused: true }), sched({ name: 'Pending', status: 'AWAITING_APPROVAL' }), sched({ name: 'Old', status: 'REVOKED' })];
const shf = (o) => G.filterSchedules(sl, { ...G.EMPTY_SCHEDULE_FILTER, ...o }).map((s) => s.name);
check('schedule states', JSON.stringify(shf({ state: 'active' })) === '["Nightly cleanup"]' && JSON.stringify(shf({ state: 'paused' })) === '["Firefox"]' && JSON.stringify(shf({ state: 'awaiting' })) === '["Pending"]' && JSON.stringify(shf({ state: 'stopped' })) === '["Old"]');
check('schedule kind and search', JSON.stringify(shf({ kind: 'software' })) === '["Firefox"]' && JSON.stringify(shf({ q: 'install' })) === '["Firefox"]');
const base = { task: 'Install 7-Zip 24.08', targets: { kind: 'computers', count: 1 }, timezone: 'Europe/London', offline: { mode: 'run_when_online' }, maxRuns: 1, direct: false, isScript: false };
const rv = G.scheduleReview(base);
check('the review has what, where, when, offline, approval and stopping', JSON.stringify(rv.map((x) => x.label)) === '["What","Where","When","Offline devices","Approval","Stopping it"]');
check('signed mode needs two approvers who are not you', /two approvers who are not you/.test(label(rv, 'Approval')) && !/did not write/.test(label(rv, 'Approval')));
check('a script schedule excludes its writers too', /did not write the script/.test(label(G.scheduleReview({ ...base, isScript: true }), 'Approval')));
check('direct mode still says every run is signed', /every run is still signed/i.test(label(G.scheduleReview({ ...base, direct: true }), 'Approval')));
check('the time zone is named', /Europe\/London/.test(label(rv, 'When')) && /choose one/.test(label(G.scheduleReview({ ...base, timezone: '' }), 'When')));
check('singular and plural devices', /1 named device$/.test(label(rv, 'Where')) && /3 named devices/.test(label(G.scheduleReview({ ...base, targets: { kind: 'computers', count: 3 } }), 'Where')));
check('a group is worked out at every run and capped', /every run, at most 10/.test(label(G.scheduleReview({ ...base, targets: { kind: 'group', name: 'Office', maxTargets: 10 } }), 'Where')));
check('every offline choice is worded', /up to 4 hours/.test(label(G.scheduleReview({ ...base, offline: { mode: 'expire_after', hours: 4 } }), 'Offline devices')) && /Skipped/.test(label(G.scheduleReview({ ...base, offline: { mode: 'skip_if_offline' } }), 'Offline devices')));
check('stopping names pause, revoke and containment', /Pause/.test(label(rv, 'Stopping it')) && /Revoke/.test(label(rv, 'Stopping it')) && /containment/.test(label(rv, 'Stopping it')));
check('an unchosen task says so', label(G.scheduleReview({ ...base, task: null }), 'What') === 'Not chosen yet');

// ---- The pages and components -----------------------------------------------
const comp = read(WEB, 'components', 'automation', 'guide.tsx');
const files = {
  'lib/automation-guide.ts': src,
  'components/automation/guide.tsx': comp,
};
for (const [n, s] of Object.entries(files)) {
  check(`${n}: no request`, !/\bfetch\(|\baxios\b|Api\.|\buseQuery\b|\buseMutation\b|\bimport\b.*api-client/.test(s));
  check(`${n}: no clock`, !/Date\.now|new Date\(/.test(s));
  check(`${n}: no hex colour or banned status colour`, !/#[0-9a-fA-F]{3,8}\b|\b(yellow|orange|emerald|amber)-/.test(s));
  check(`${n}: no text under 12px`, !/text-\[(?:[0-9]|1[01])px\]/.test(s));
  check(`${n}: no window.confirm`, !/window\.confirm/.test(s));
}
const pages = {
  software: read(WEB, 'app', '(app)', 'automation', 'software', 'page.tsx'),
  deployment: read(WEB, 'app', '(app)', 'automation', 'software', 'deployments', '[id]', 'page.tsx'),
  scripts: read(WEB, 'app', '(app)', 'automation', 'scripts', 'page.tsx'),
  script: read(WEB, 'app', '(app)', 'automation', 'scripts', '[id]', 'page.tsx'),
  schedules: read(WEB, 'app', '(app)', 'automation', 'schedules', 'page.tsx'),
  newSchedule: read(WEB, 'app', '(app)', 'automation', 'schedules', 'new', 'page.tsx'),
};
check('the catalog is searched through filterCatalog', /filterCatalog\(data\.entries, filter\)/.test(pages.software) && /<CatalogFilterBar/.test(pages.software));
check('the deployment explains a result through FailureNote', /<FailureNote reason=\{c\.statusReason\} outcome=\{c\.outcome\} \/>/.test(pages.deployment));
check('the library is searched through filterScripts', /filterScripts\(data\.scripts, filter\)/.test(pages.scripts));
check('a version shows its steps and how it runs', /<ScriptSteps status=\{v\.status\} \/>/.test(pages.script) && /scriptRunFacts\(v\)/.test(pages.script));
check('schedules are searched through filterSchedules', /filterSchedules\(data\.schedules, filter\)\.map/.test(pages.schedules));
check('the new schedule shows its review above the button', /scheduleReview\(/.test(pages.newSchedule) && pages.newSchedule.indexOf('schedule-review') < pages.newSchedule.indexOf('data-testid="schedule-create"'));
check('the review changes no submit rule', /const problem = !business/.test(pages.newSchedule) && /disabled=\{!!problem \|\| !body \|\| create\.isPending\}/.test(pages.newSchedule));

console.log(`automation guide: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const x of failures) console.error(`  ✗ ${x}`); process.exit(1); }
