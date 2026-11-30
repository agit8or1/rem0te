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

const base = () => ({
  schema: 1, asOf: '2026-11-30',
  areas: [{ id: 'a', title: 'A' }, { id: 'b', title: 'B' }],
  items: [
    { id: 'x.one', area: 'a', title: 'One', status: 'complete', evidence: 'production', docs: 'd.md' },
    { id: 'x.two', area: 'a', title: 'Two', platforms: { windows: { status: 'complete', evidence: 'lab' }, linux: { status: 'awaiting_verification', evidence: 'api' } }, docs: 'd.md' },
    { id: 'x.three', area: 'b', title: 'Three', status: 'planned', evidence: 'none', docs: 'd.md' },
    { id: 'x.four', area: 'b', title: 'Four', platforms: { windows: { status: 'complete', evidence: 'production' }, macos: { status: 'complete', evidence: 'lab' } }, docs: 'd.md' },
  ],
});
const errsOf = (mut, opts = {}) => { const r = base(); mut(r); return D.validate(r, { version: '0.102.0', ...opts }); };
const refuses = (name, mut, re, opts) => { const e = errsOf(mut, opts); check(`refused: ${name}`, e.some((x) => re.test(x)), JSON.stringify(e)); };

// ── Validation ──────────────────────────────────────────────────────────────
check('the fixture is valid', same(D.validate(base(), { version: '0.102.0' }), []));
refuses('complete on simulation evidence', (r) => { r.items[0].evidence = 'sim'; }, /complete needs production or lab/);
refuses('complete on API evidence, per platform', (r) => { r.items[1].platforms.windows.evidence = 'api'; }, /on windows: complete needs/);
refuses('complete with no evidence', (r) => { r.items[0].evidence = 'none'; }, /complete needs/);
refuses('operational without production use', (r) => { r.items[0].status = 'operational'; r.items[0].evidence = 'lab'; }, /operational means in production/);
refuses('awaiting verification with no evidence it was built', (r) => { r.items[0].status = 'awaiting_verification'; r.items[0].evidence = 'none'; }, /awaiting verification needs/);
refuses('awaiting verification that is really in production', (r) => { r.items[0].status = 'awaiting_verification'; }, /awaiting verification needs/);
refuses('planned with evidence (a placeholder counted as work)', (r) => { r.items[2].evidence = 'unit'; }, /planned item has no evidence/);
refuses('blocked with no blocker', (r) => { r.items[2].status = 'blocked'; }, /blocked needs blockedBy/);
refuses('deferred with no reason', (r) => { r.items[2].status = 'deferred'; }, /deferred needs a reason/);
refuses('an unknown status', (r) => { r.items[0].status = 'done'; }, /unknown status/);
refuses('an unknown evidence level', (r) => { r.items[0].evidence = 'vibes'; }, /unknown evidence/);
refuses('an unknown platform', (r) => { r.items[1].platforms.bsd = { status: 'planned', evidence: 'none' }; }, /unknown platform "bsd"/);
refuses('both a status and platforms', (r) => { r.items[1].status = 'complete'; }, /not both/);
refuses('neither a status nor platforms', (r) => { delete r.items[0].status; }, /not neither/);
refuses('evidence on an item with platforms', (r) => { r.items[1].evidence = 'lab'; }, /evidence belongs on each platform/);
refuses('an empty platforms object', (r) => { r.items[1].platforms = {}; }, /platforms is empty/);
refuses('a duplicate id', (r) => { r.items[1].id = 'x.one'; }, /id is used twice/);
refuses('an unknown area', (r) => { r.items[0].area = 'z'; }, /unknown area/);
refuses('an area with no items', (r) => { r.areas.push({ id: 'c', title: 'C' }); }, /area c has no items/);
refuses('a duplicate area', (r) => { r.areas.push({ id: 'a', title: 'A again' }); }, /area a is listed twice/);
refuses('a missing docs page', (r) => { r.items[0].docs = 'nope.md'; }, /does not exist/, { fileExists: (p) => p !== 'nope.md' });
refuses('a release after the current version', (r) => { r.items[0].release = '0.103'; }, /after the current version/);
check('a release equal to the current version is fine', same(errsOf((r) => { r.items[0].release = '0.102'; }), []));
refuses('a bad asOf date', (r) => { r.asOf = 'today'; }, /asOf/);
refuses('a wrong schema', (r) => { r.schema = 2; }, /schema/);
refuses('an id with spaces', (r) => { r.items[0].id = 'Bad Id'; }, /id must be/);

// ── Roll-up: one platform is not every platform ─────────────────────────────
check('complete on every platform it names is complete', D.rollUp(base().items[3]) === 'complete');
check('complete on Windows, awaiting on Linux, is partial (never complete)', D.rollUp(base().items[1]) === 'partial');
check('operational on one platform, planned on another, is partial', D.rollUp({ platforms: { windows: { status: 'operational' }, linux: { status: 'planned' } } }) === 'partial');
check('any blocked platform blocks the item', D.rollUp({ platforms: { windows: { status: 'complete' }, linux: { status: 'blocked' } } }) === 'blocked');
check('no platform done: the weakest', D.rollUp({ platforms: { windows: { status: 'awaiting_verification' }, linux: { status: 'planned' } } }) === 'planned');
check('all the same: that status', D.rollUp({ platforms: { windows: { status: 'planned' }, macos: { status: 'planned' } } }) === 'planned');
check('an item without platforms keeps its status', D.rollUp({ status: 'deferred' }) === 'deferred');

// ── Calculation ─────────────────────────────────────────────────────────────
const st = D.calculate(base(), '0.102.0');
check('overall: verified complete items over every tracked item (2 of 4, planned included)', same(st.overall, { complete: 2, total: 4, percent: 50 }));
check('counts by rolled-up status, every status present', st.counts.complete === 2 && st.counts.partial === 1 && st.counts.planned === 1 && same(Object.keys(st.counts), D.STATUSES));
check('counts add up to the total', Object.values(st.counts).reduce((a, b) => a + b, 0) === st.overall.total);
const plat = Object.fromEntries(st.platforms.map((p) => [p.id, p]));
check('platforms count (item, platform) pairs for that platform only', plat.windows.complete === 2 && plat.windows.total === 2 && plat.linux.complete === 0 && plat.linux.total === 1 && plat.macos.complete === 1 && plat.macos.total === 1);
check('platform figures are separate from feature figures: Windows 100% while the item overall is partial', plat.windows.percent === 100 && st.items.find((i) => i.id === 'x.two').status === 'partial');
const area = Object.fromEntries(st.areas.map((a) => [a.id, a]));
check('areas count items', area.a.complete === 1 && area.a.total === 2 && area.b.complete === 1 && area.b.total === 2);
check('percentages round down, never up', D.calculate({ ...base(), items: [...base().items, { id: 'x.five', area: 'a', title: 'Five', status: 'planned', evidence: 'none', docs: 'd.md' }, { id: 'x.six', area: 'b', title: 'Six', status: 'planned', evidence: 'none', docs: 'd.md' }] }, '0').overall.percent === 33);
check('no tracked items for a platform is 0%, not NaN', D.calculate({ ...base(), items: [base().items[0], base().items[2]] }, '0').platforms.every((p) => p.percent === 0 && p.total === 0));
check('nothing in the figures counts commits, lines or releases', !/commit|line|release/i.test(JSON.stringify({ ...st, rule: '' }).replace(/"release"/g, '')));

// ── Determinism ─────────────────────────────────────────────────────────────
const a = D.build(root), b = D.build(root);
check('the repository roadmap is valid', a.errs.length === 0, a.errs.join('; '));
check('two runs give the same bytes', same(a.files, b.files));
const src = readFileSync(join(root, 'scripts', 'dev-status.mjs'), 'utf8');
check('no clock is read', !/Date\.now|new Date\(|performance\.now/.test(src));
check('the SVG carries both themes and a text alternative', /@media \(prefers-color-scheme:dark\)/.test(a.files['docs/dev-status.svg']) && /<desc id="desc">Rem0te /.test(a.files['docs/dev-status.svg']) && /role="img"/.test(a.files['docs/dev-status.svg']));
check('the SVG names every status with its count', D.STATUSES.every((s) => a.files['docs/dev-status.svg'].includes(`${D.STATUS_LABEL[s]} <tspan`)));
check('the SVG names every platform and area', ['Windows agent', 'Linux agent', 'macOS agent', 'Remote access', 'Monitoring', 'Patch management', 'Scripting', 'Automation', 'Security', 'Device management', 'Clientst0r integration'].every((t) => a.files['docs/dev-status.svg'].includes(`>${t}</text>`)));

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
check('the card names each status in words, never colour alone', /DEV_STATUS_LABEL\[k\]/.test(card) && /role="img" aria-label=\{summary\}/.test(card));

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
