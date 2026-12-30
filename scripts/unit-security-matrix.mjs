#!/usr/bin/env node
// Unit tests for the stack profiles, the control-to-test matrix (§346) and the
// file inventory (§347), 0.324. Synthetic inputs first, then the real files.
// Offline. CI runs it in the check job.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import { globMatcher, matcher, jobBlock, hasStep, validateProfiles, resolveMatrix, classify, matrixCsv, invariantSections } from './lib/security-matrix.mjs';
import { buildInventory, trackedFiles } from './security-file-inventory.mjs';
import { generate, repoContext } from './gen-security-matrix.mjs';
import { trackedShellFiles } from './shell-files.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
let pass = 0, fail = 0;
function check(name, ok, detail = '') { if (ok) pass++; else { fail++; console.error(`✗ ${name}${detail ? `\n    ${detail}` : ''}`); } }
const has = (errs, re) => errs.some((e) => re.test(e));

// ── Globs ──────────────────────────────────────────────────────────────────
check('** crosses directories', globMatcher('apps/**/*.ts')('apps/api/src/x.ts') && globMatcher('apps/**/*.ts')('apps/x.ts'));
check('* stays in one directory', !globMatcher('scripts/*.mjs')('scripts/lib/x.mjs'));
check('{a,b} alternation', matcher(['**/*.{ts,tsx}'])('a/b.tsx') && !matcher(['**/*.{ts,tsx}'])('a/b.mts'));
check('dots are literal', !globMatcher('a.json')('abjson'));
check('? is one character, and a glob builds no RegExp', globMatcher('a/?.go')('a/b.go') && !globMatcher('a/?.go')('a/bc.go') && !/new RegExp/.test(readFileSync(path.join(ROOT, 'scripts/lib/security-matrix.mjs'), 'utf8')));
check('a trailing /** takes everything below', globMatcher('deploy/**')('deploy/a/b/c') && !globMatcher('deploy/**')('deployx/a'));

// ── Workflow lookup ────────────────────────────────────────────────────────
const wf = 'name: X\non:\n  push:\njobs:\n  check:\n    steps:\n      - name: Lint\n        run: x\n      - name: "Quoted step"\n  other:\n    steps:\n      - name: Elsewhere\n';
check('jobBlock finds a job and stops at the next', jobBlock(wf, 'check').includes('Lint') && !jobBlock(wf, 'check').includes('Elsewhere'));
check('a trigger key is not a job', jobBlock(wf, 'push') === null);
check('hasStep matches an exact, quoted or unquoted name', hasStep(wf, 'check', 'Lint') && hasStep(wf, 'check', 'Quoted step') && !hasStep(wf, 'check', 'Lin'));
check('hasStep does not find a step in another job', !hasStep(wf, 'check', 'Elsewhere') && hasStep(wf, 'other', 'Elsewhere'));
check('a job alone is enough when no step is named', hasStep(wf, 'other') && !hasStep(wf, 'missing'));

// ── Profiles ───────────────────────────────────────────────────────────────
const files = ['a/x.ts', 'a/y.go', 'b/z.png'];
const texts = { 'pins.txt': "TOOL_VERSION: '1.2.3'\n", '.github/workflows/w.yml': wf };
const pctx = { files, read: (p) => texts[p] ?? null };
const tool = { name: 'T', version: '1.2.3', rules: 'r', command: 'c', pin: { file: 'pins.txt', text: "TOOL_VERSION: '1.2.3'" }, runs: [{ workflow: '.github/workflows/w.yml', job: 'check', step: 'Lint' }] };
const prof = { id: 'ts', title: 'TS', stack: 's', fileTypes: ['.ts'], covers: ['**/*.ts'], limits: ['l'], tools: [tool] };
check('a valid synthetic profile passes', validateProfiles({ schema: 1, profiles: [prof] }, pctx).length === 0, validateProfiles({ schema: 1, profiles: [prof] }, pctx).join('; '));
check('a pin that moved fails', has(validateProfiles({ schema: 1, profiles: [{ ...prof, tools: [{ ...tool, pin: { file: 'pins.txt', text: "TOOL_VERSION: '9'" } }] }] }, pctx), /pin moved/));
check('a pin file that does not exist fails', has(validateProfiles({ schema: 1, profiles: [{ ...prof, tools: [{ ...tool, pin: { file: 'nope', text: 'x' } }] }] }, pctx), /does not exist/));
check('a step that does not exist fails', has(validateProfiles({ schema: 1, profiles: [{ ...prof, tools: [{ ...tool, runs: [{ workflow: '.github/workflows/w.yml', job: 'check', step: 'Gone' }] }] }] }, pctx), /no job check with a step named "Gone"/));
check('a profile that covers no file fails', has(validateProfiles({ schema: 1, profiles: [{ ...prof, covers: ['**/*.rs'] }] }, pctx), /matches no tracked file/));
check('a profile with no limits fails', has(validateProfiles({ schema: 1, profiles: [{ ...prof, limits: [] }] }, pctx), /limits/));

// ── Matrix ─────────────────────────────────────────────────────────────────
const mctx = { read: (p) => texts[p] ?? null, exists: (p) => ['t/run.mjs', 't/notrun.mjs'].includes(p), ciRuns: (p) => p === 't/run.mjs', invariants: new Set([1, 2]), roadmapIds: new Set(['r.one']) };
const area = { id: 'a', title: 'A', directive: 'd', status: 'COMPLETE', reason: 'why', invariants: [1], tests: ['t/run.mjs'], ciSteps: [{ workflow: '.github/workflows/w.yml', job: 'check', step: 'Lint' }], gaps: [], roadmap: ['r.one'] };
const m = (a) => resolveMatrix({ schema: 1, areas: [{ ...area, ...a }] }, mctx);
check('a COMPLETE area with CI-run tests and a step passes', m({}).errs.length === 0, m({}).errs.join('; '));
check('COMPLETE with a test CI does not run fails (a file proves only that a test exists)', has(m({ tests: ['t/run.mjs', 't/notrun.mjs'] }).errs, /every one run by CI/));
check('the resolved test says whether CI runs it', m({ status: 'PARTIAL', gaps: ['g'], tests: ['t/notrun.mjs'] }).areas[0].tests[0].ciRuns === false);
check('COMPLETE without a CI step fails', has(m({ ciSteps: [] }).errs, /needs a CI step/));
check('COMPLETE with gaps fails', has(m({ gaps: ['g'] }).errs, /cannot list gaps/));
check('PARTIAL without gaps fails', has(m({ status: 'PARTIAL' }).errs, /must list its gaps/));
check('NOT VERIFIED without gaps fails', has(m({ status: 'NOT VERIFIED', tests: [], invariants: [] }).errs, /must list its gaps/));
check('NOT APPLICABLE carrying evidence fails', has(m({ status: 'NOT APPLICABLE' }).errs, /carries no evidence/));
check('an unknown status fails', has(m({ status: 'GREEN' }).errs, /status must be one of/));
check('an unknown invariant section fails', has(m({ invariants: [99] }).errs, /§99 is not a section/));
check('a missing test file fails', has(m({ tests: ['t/gone.mjs'] }).errs, /does not exist/));
check('a missing CI step fails', has(m({ ciSteps: [{ workflow: '.github/workflows/w.yml', job: 'check', step: 'Gone' }] }).errs, /CI step/));
check('an unknown roadmap item fails', has(m({ roadmap: ['r.two'] }).errs, /roadmap item r\.two/));
check('a status needs a reason', has(m({ reason: '' }).errs, /reason is required/));
check('CSV quotes commas, quotes and joins lists', matrixCsv(m({ title: 'A, "b"' }).areas).split('\n')[1].startsWith('a,"A, ""b""",d,COMPLETE,why,§1,t/run.mjs,,'));
check('invariant sections come from the page openings and the script', (() => { const s = invariantSections('x\n§12 (0.1) is y\n§13 is not an opening', "check('§40: z'"); return s.has(12) && s.has(40) && !s.has(13); })());

// ── Classification ─────────────────────────────────────────────────────────
const rules = { categories: [
  { id: 'gen', kind: 'generated', description: 'g', generator: 'x.mjs', match: ['a/x.ts'], uncheckedReason: 'r' },
  { id: 'code', kind: 'first-party', description: 'c', match: ['a/**'] },
  { id: 'bin', kind: 'binary', description: 'b', match: ['**/*.png'], uncheckedReason: 'not code' },
] };
const gp = { id: 'go', covers: ['**/*.go'] };
const tp = { id: 'ts', covers: ['**/*.ts'] };
const c1 = classify(files, rules, [gp, tp]);
check('every file classified, first match wins', c1.unclassified.length === 0 && c1.byCategory.get('gen').files.join() === 'a/x.ts' && c1.byCategory.get('code').files.join() === 'a/y.go');
check('checked counts come from the profiles', c1.categories.find((c) => c.id === 'code').checked === 1 && c1.categories.find((c) => c.id === 'code').profiles.go === 1);
check('a file in no category is reported', classify([...files, 'z/new.txt'], rules, [gp, tp]).unclassified.join() === 'z/new.txt');
check('unchecked files without a reason fail', has(classify(['a/q.txt'], rules, []).errs, /no uncheckedReason/));
check('a generated category without its generator fails', has(classify(files, { categories: [{ ...rules.categories[0], generator: undefined }, ...rules.categories.slice(1)] }, [gp, tp]).errs, /names its generator/));
check('a vendored category without its source fails', has(classify(files, { categories: [{ id: 'v', kind: 'vendored', description: 'v', match: ['a/**'], uncheckedReason: 'r' }, rules.categories[2]] }, []).errs, /names its source/));
check('an exclusion without a reason fails', has(classify(files, rules, [{ id: 'go', covers: ['**/*.go'], excludes: [{ glob: 'a/y.go' }] }, tp]).errs, /exclusion a\/y\.go has no reason/));
check('an excluded file is not counted as checked', classify(files, rules, [{ id: 'go', covers: ['**/*.go'], excludes: [{ glob: 'a/y.go', reason: 'r' }] }, tp]).categories.find((c) => c.id === 'code').checked === 0);
check('a rule that matches nothing fails', has(classify(['a/y.go'], rules, [gp]).errs, /category gen: matches no tracked file/));
check('extra cover (shebang-detected shell) counts as checked', classify(['a/tool'], { categories: [{ id: 'code', kind: 'first-party', description: 'c', match: ['a/**'] }] }, [{ id: 'posix-sh', covers: ['**/*.sh'] }], { extraCover: { 'posix-sh': new Set(['a/tool']) } }).categories[0].checked === 1);

const inv = buildInventory(['a/x.ts', 'a/secret-name.pem', 'b/z.png'], { categories: [...rules.categories, { id: 'keys', kind: 'tests', description: 'k', match: ['**/*.pem'], uncheckedReason: 'r' }] }, { profiles: [gp, tp] });
check('the inventory lists no path', !JSON.stringify(inv.doc).includes('secret-name') && !JSON.stringify(inv.doc).includes('a/x.ts'));
check('the inventory has counts and denominators', inv.doc.totals.files === 3 && inv.doc.totals.classified === 3 && inv.doc.totals.checkedByAStackProfile === 1 && inv.doc.totals.notCheckedByAStackProfile === 2);
check('a new file moves the digest (drift)', buildInventory(['a/x.ts', 'a/new.ts', 'a/secret-name.pem', 'b/z.png'], { categories: [...rules.categories, { id: 'keys', kind: 'tests', description: 'k', match: ['**/*.pem'], uncheckedReason: 'r' }] }, { profiles: [gp, tp] }).doc.pathsSha256 !== inv.doc.pathsSha256);
check('an unclassified file is an error', has(buildInventory(['a/x.ts', 'q/what'], rules, { profiles: [] }).errs, /in no category/));

// ── The real files ─────────────────────────────────────────────────────────
const ctx = repoContext(ROOT);
const g = generate(ctx);
check('the real stack profiles and control matrix are valid', g.errs.length === 0, g.errs.join('\n    '));
const profilesDoc = JSON.parse(readFileSync(path.join(ROOT, 'security/stack-profiles.json'), 'utf8'));
check('the eight required stacks have a profile', ['typescript', 'go', 'rust', 'powershell', 'posix-sh', 'python', 'sql', 'workflows'].every((id) => profilesDoc.profiles.some((p) => p.id === id)));
const real = buildInventory(trackedFiles(ROOT), JSON.parse(readFileSync(path.join(ROOT, 'security/file-inventory-rules.json'), 'utf8')), profilesDoc, { shellFiles: trackedShellFiles(ROOT) });
check('every tracked file is in a category', real.unclassified.length === 0, real.unclassified.slice(0, 10).join(' '));
check('the real inventory has no rule errors', real.errs.length === 0, real.errs.join('\n    '));
check('the vendored Connect kit is its own category with its source', real.doc.categories.some((c) => c.kind === 'vendored' && c.source && c.files > 0));
check('every generated category names its generator', real.doc.categories.filter((c) => c.kind === 'generated').every((c) => c.generator));
check('the required kinds are present', ['first-party', 'tests', 'docs', 'generated', 'vendored', 'binary', 'migrations', 'installers', 'workflows', 'infrastructure'].every((k) => real.doc.byKind[k]?.files > 0), Object.keys(real.doc.byKind).join(','));

console.log(`security-matrix: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
