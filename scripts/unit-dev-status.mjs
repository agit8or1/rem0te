#!/usr/bin/env node
/**
 * Development status (scripts/dev-status.mjs): validation, the calculation,
 * determinism, and that the committed files are what it generates.
 *
 *   node scripts/unit-dev-status.mjs
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as D from './dev-status.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

const C = { implementation: 'complete', testing: 'validated', readiness: 'production' };
const base = () => ({
  schema: 2, asOf: '2026-11-30',
  areas: [{ id: 'a', title: 'A' }, { id: 'b', title: 'B' }],
  items: [
    { id: 'x.one', area: 'a', title: 'One', ...C, docs: 'd.md' },
    { id: 'x.two', area: 'a', title: 'Two', platforms: { windows: { implementation: 'complete', testing: 'validated', readiness: 'lab' }, linux: { implementation: 'complete', testing: 'automated', readiness: 'none', tests: ['t/e2e-x.mjs'] } }, docs: 'd.md' },
    { id: 'x.three', area: 'b', title: 'Three', implementation: 'not_started', testing: 'none', readiness: 'none', docs: 'd.md' },
    { id: 'x.four', area: 'b', title: 'Four', platforms: { windows: { ...C }, macos: { implementation: 'partial', testing: 'none', readiness: 'none' } }, docs: 'd.md' },
  ],
});
const errsOf = (mut, opts = {}) => { const r = base(); mut(r); return D.validate(r, { version: '0.102.0', ...opts }); };
const refuses = (name, mut, re, opts) => { const e = errsOf(mut, opts); check(`refused: ${name}`, e.some((x) => re.test(x)), JSON.stringify(e)); };

// ── Validation: claims are checked, not trusted ─────────────────────────────
check('the fixture is valid', same(D.validate(base(), { version: '0.102.0' }), []));
refuses('automated testing that names no test', (r) => { delete r.items[1].platforms.linux.tests; }, /automated testing must name its tests/);
refuses('a test file that does not exist', (r) => {}, /test t\/e2e-x\.mjs does not exist/, { fileExists: (p) => p !== 't/e2e-x.mjs' });
refuses('a test CI does not run', (r) => {}, /is not run by CI/, { ciRuns: () => false });
refuses('validated with no real-machine readiness', (r) => { r.items[0].readiness = 'none'; }, /validated means proven in production or a lab/);
refuses('production readiness that was never validated', (r) => { r.items[0].testing = 'automated'; r.items[0].tests = ['t/e2e-x.mjs']; }, /production readiness is evidence from a real machine/);
refuses('a stub counted as tested (not started, but tested)', (r) => { r.items[2].testing = 'automated'; r.items[2].tests = ['t/e2e-x.mjs']; }, /nothing is built, so nothing is tested or ready/);
refuses('production readiness for something barely built', (r) => { r.items[0].implementation = 'partial'; }, /needs at least a substantial build/);
refuses('future scope with no reason', (r) => { r.items[2].scope = 'future'; }, /future scope needs a scopeReason/);
refuses('a future platform with no reason', (r) => { r.items[3].platforms.macos.scope = 'future'; }, /on macos: future scope needs a scopeReason/);
refuses('an unknown scope', (r) => { r.items[2].scope = 'later'; }, /scope must be current or future/);
refuses('an unknown implementation level', (r) => { r.items[0].implementation = 'done'; }, /unknown implementation/);
refuses('an unknown testing level', (r) => { r.items[0].testing = 'vibes'; }, /unknown testing/);
refuses('an unknown readiness level', (r) => { r.items[0].readiness = 'soon'; }, /unknown readiness/);
refuses('a schema 1 status left behind', (r) => { r.items[0].status = 'complete'; }, /"status" is schema 1/);
refuses('an unknown platform', (r) => { r.items[1].platforms.bsd = { implementation: 'not_started', testing: 'none', readiness: 'none' }; }, /unknown platform "bsd"/);
refuses('grading both the item and its platforms', (r) => { r.items[1].implementation = 'complete'; }, /not both/);
refuses('grading neither', (r) => { delete r.items[0].implementation; }, /not neither/);
refuses('testing on an item with platforms', (r) => { r.items[1].testing = 'validated'; }, /testing belongs on each platform/);
refuses('an empty platforms object', (r) => { r.items[1].platforms = {}; }, /platforms is empty/);
refuses('a duplicate id', (r) => { r.items[1].id = 'x.one'; }, /id is used twice/);
refuses('the same feature counted twice (same title)', (r) => { r.items[1].title = 'one'; }, /same title/);
refuses('an unknown area', (r) => { r.items[0].area = 'z'; }, /unknown area/);
refuses('an area with no items', (r) => { r.areas.push({ id: 'c', title: 'C' }); }, /area c has no items/);
refuses('a duplicate area', (r) => { r.areas.push({ id: 'a', title: 'A again' }); }, /area a is listed twice/);
refuses('a missing docs page', (r) => { r.items[0].docs = 'nope.md'; }, /does not exist/, { fileExists: (p) => p !== 'nope.md' });
refuses('a release after the current version', (r) => { r.items[0].release = '0.103'; }, /after the current version/);
check('a release equal to the current version is fine', same(errsOf((r) => { r.items[0].release = '0.102'; }), []));
refuses('a bad asOf date', (r) => { r.asOf = 'today'; }, /asOf/);
refuses('a wrong schema', (r) => { r.schema = 1; }, /schema must be 2/);
refuses('an id with spaces', (r) => { r.items[0].id = 'Bad Id'; }, /id must be/);

// ── Credit ──────────────────────────────────────────────────────────────────
check('the credits are the methodology\'s', same(D.IMPLEMENTATION_CREDIT, { complete: 100, substantial: 75, partial: 50, early: 25, not_started: 0 })
  && same(D.TESTING_CREDIT, { validated: 100, automated: 50, none: 0 }) && same(D.READINESS_CREDIT, { production: 100, lab: 50, none: 0 }));
check('built but untested is full development credit', D.itemCredit({ implementation: 'complete', testing: 'none', readiness: 'none' }).development === 100);
check('an item on two platforms is the mean of them', same(D.itemCredit(base().items[3]), { development: 75, testing: 50, readiness: 50 }));
check('a future platform is left out of its item', same(D.itemCredit({ platforms: { windows: { ...C }, linux: { scope: 'future', scopeReason: 'later on', implementation: 'not_started', testing: 'none', readiness: 'none' } } }), { development: 100, testing: 100, readiness: 100 }));
check('a future item has no credit at all', D.itemCredit({ scope: 'future', scopeReason: 'later on', implementation: 'not_started', testing: 'none', readiness: 'none' }) === null);

// ── Calculation ─────────────────────────────────────────────────────────────
const st = D.calculate(base(), '0.102.0');
// x.one 100/100/100; x.two dev 100, testing (100+50)/2=75, readiness (50+0)/2=25; x.three 0/0/0; x.four 75/50/50.
check('three separate indicators, each the mean over current items', same(st.overall, { items: 4, development: 68, testing: 56, readiness: 43 }), JSON.stringify(st.overall));
check('the levels count every current grade', st.grades === 6 && st.levels.implementation.complete === 4 && st.levels.testing.automated === 1 && st.levels.readiness.lab === 1);
check('built but not validated is listed', same(st.builtUntested, ['x.two (linux)']));
check('not built in full is listed', same(st.incomplete, ['x.three', 'x.four (macos)']));
const fut = D.calculate({ ...base(), items: [...base().items, { id: 'x.five', area: 'b', title: 'Five', scope: 'future', scopeReason: 'a later release', implementation: 'not_started', testing: 'none', readiness: 'none', docs: 'd.md' }] }, '0');
check('adding future work does not lower the current figures', same(fut.overall, st.overall) && fut.futureItems === 1 && fut.future[0].id === 'x.five');
const more = D.calculate({ ...base(), items: [...base().items, { id: 'x.five', area: 'b', title: 'Five', implementation: 'not_started', testing: 'none', readiness: 'none', docs: 'd.md' }] }, '0');
check('adding current work that is not started does lower it', more.overall.development < st.overall.development);
const plat = Object.fromEntries(st.platforms.map((p) => [p.id, p]));
check('platform figures count that platform\'s pairs only', plat.windows.items === 2 && plat.windows.development === 100 && plat.windows.readiness === 75 && plat.linux.items === 1 && plat.linux.testing === 50 && plat.macos.development === 50);
const area = Object.fromEntries(st.areas.map((a) => [a.id, a]));
check('areas use the same means', area.a.development === 100 && area.b.development === 37 && area.b.items === 2);
check('percentages round down, never up', D.calculate({ ...base(), items: [base().items[0], base().items[2], { ...base().items[2], id: 'x.six', title: 'Six' }] }, '0').overall.development === 33);
check('no current items for a platform is 0%, not NaN', D.calculate({ ...base(), items: [base().items[0], base().items[2]] }, '0').platforms.every((p) => p.development === 0 && p.items === 0));

// ── CI runner detection ─────────────────────────────────────────────────────
const runs = D.ciRunner('run: node apps/api/scripts/unit-a.mjs', 'for t in alpha beta; do run "$t" node "scripts/e2e-$t.mjs"; done\nnode scripts/e2e-gamma.mjs');
check('a test named in ci.yml runs', runs('apps/api/scripts/unit-a.mjs'));
check('an e2e suite in run-e2e.sh\'s list runs', runs('apps/api/scripts/e2e-beta.mjs') && runs('apps/api/scripts/e2e-gamma.mjs'));
check('a test named nowhere does not', !runs('apps/api/scripts/e2e-delta.mjs') && !runs('apps/api/scripts/unit-b.mjs'));

// ── Determinism ─────────────────────────────────────────────────────────────
const a = D.build(root), b = D.build(root);
check('the repository roadmap is valid', a.errs.length === 0, a.errs.join('; '));
check('two runs give the same bytes', same(a.files, b.files));
const src = readFileSync(join(root, 'scripts', 'dev-status.mjs'), 'utf8');
check('no clock is read', !/Date\.now|new Date\(|performance\.now/.test(src));
check('the SVG carries both themes and a text alternative', /@media \(prefers-color-scheme:dark\)/.test(a.files['docs/dev-status.svg']) && /<desc id="desc">Rem0te /.test(a.files['docs/dev-status.svg']) && /role="img"/.test(a.files['docs/dev-status.svg']));
check('the SVG names the three indicators, separately', D.INDICATORS.every(([, l]) => a.files['docs/dev-status.svg'].includes(`>${l}</text>`)));
check('the SVG names every platform and area', ['Windows agent', 'Linux agent', 'macOS agent', 'Remote access', 'Monitoring', 'Patch management', 'Scripting', 'Automation', 'Security', 'Device management', 'Clientst0r integration'].every((t) => a.files['docs/dev-status.svg'].includes(`>${t} <tspan`)));

// ── The committed files are current ─────────────────────────────────────────
for (const [p, body] of Object.entries(a.files)) check(`${p} is what the roadmap generates (run node scripts/dev-status.mjs)`, readFileSync(join(root, p), 'utf8') === body);
const readme = readFileSync(join(root, 'README.md'), 'utf8');
check('the README block sits near the top, before the first section', readme.indexOf(D.README_START) > 0 && readme.indexOf(D.README_START) < readme.indexOf('\n## '));
check('the README card links to the roadmap', /<a href="ROADMAP.md"><img src="docs\/dev-status.svg"/.test(readme));

// ── The console ─────────────────────────────────────────────────────────────
const card = readFileSync(join(root, 'apps', 'web', 'components', 'admin', 'dev-status-card.tsx'), 'utf8');
check('System status draws the card', /<DevStatusCard \/>/.test(readFileSync(join(root, 'apps', 'web', 'app', '(app)', 'admin', 'status', 'page.tsx'), 'utf8')));
check('the card reads only the generated figures and makes no request', /from '@\/lib\/dev-status.generated'/.test(card) && !/useQuery|api\.|fetch\(/.test(card));
check('the card: no hex colour, no amber/yellow/orange/emerald, no text under 12 px', !/#[0-9a-fA-F]{3,8}\b/.test(card) && !/\b(?:amber|yellow|orange|emerald)-\d/.test(card) && !/text-\[(?:[0-9]|1[01])px\]/.test(card));
check('the card shows the three indicators separately, each in words', /DEV_INDICATORS\.map/.test(card) && /data-testid=\{`dev-status-\$\{k\}`\}/.test(card) && /role="img" aria-label=/.test(card));
check('the methodology page exists and is in the docs bundle', /'development-status\.md'/.test(readFileSync(join(root, 'apps', 'web', 'scripts', 'gen-docs-bundle.mjs'), 'utf8')) && /Development completion/.test(readFileSync(join(root, 'docs', 'development-status.md'), 'utf8')));

// ── The workflow ────────────────────────────────────────────────────────────
const wf = readFileSync(join(root, '.github', 'workflows', 'dev-status.yml'), 'utf8');
check('workflow: every branch push and manual runs', /on:\s*\n\s*push:\s*\n\s*branches: \['\*\*'\]/.test(wf) && /workflow_dispatch:/.test(wf));
check('workflow: read-only by default, writes only in the main-only publish job', /^permissions:\s*\n\s*contents: read/m.test(wf) && /publish:[\s\S]*if: github\.ref == 'refs\/heads\/main'[\s\S]*permissions:\s*\n\s*contents: write\s*\n\s*pull-requests: write/.test(wf));
check('workflow: one run per branch at a time', /concurrency:\s*\n\s*group: dev-status-\$\{\{ github\.ref \}\}/.test(wf));
check('workflow: never pushes to main or forces (a pull request from its own branch)', !/push[^\n]*(?:--force|-f\b|\+refs|origin main|HEAD:main)/.test(wf) && /git push[^\n]*origin "\$BRANCH"/.test(wf) && /BRANCH: dev-status\/regenerate-\$\{\{ github\.run_id \}\}/.test(wf) && !/--admin/.test(wf));
check('workflow: commits only when the files changed', /git diff --quiet/.test(wf) || /--check/.test(wf));
check('workflow: GITHUB_TOKEN only', /secrets\.GITHUB_TOKEN/.test(wf) && !/secrets\.(?!GITHUB_TOKEN)/.test(wf));

console.log(`unit-dev-status: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
