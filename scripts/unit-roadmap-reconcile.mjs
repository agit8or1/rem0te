#!/usr/bin/env node
/**
 * Unit tests for scripts/roadmap-reconcile.mjs (0.106.1): no item removed,
 * completed work reopened only with a reason, every move named in the
 * changelog's Roadmap line. No git, no network.
 *
 *   node scripts/unit-roadmap-reconcile.mjs
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compare, reconcile, roadmapLines, cmpVersion, ROADMAP_LINE_FROM } from './roadmap-reconcile.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const has = (errs, re) => errs.some((e) => re.test(e));

// Schema 2 grades, by the old words the cases were written in.
const G = {
  complete: { implementation: 'complete', testing: 'validated', readiness: 'production' },
  planned: { implementation: 'not_started', testing: 'none', readiness: 'none' },
  in_progress: { implementation: 'partial', testing: 'automated', readiness: 'none', tests: ['t.mjs'] },
  operational: { implementation: 'complete', testing: 'validated', readiness: 'production' },
  built: { implementation: 'complete', testing: 'automated', readiness: 'none', tests: ['t.mjs'] },
};
const item = (id, status, extra = {}) => ({ id, area: 'a', title: id, docs: 'x', ...G[status], ...extra });
const rm = (...items) => ({ schema: 2, asOf: '2026-11-30', areas: [{ id: 'a', title: 'A' }], items });
const base = rm(item('a.one', 'complete'), item('a.two', 'planned'), item('a.three', 'in_progress'),
  { id: 'a.four', area: 'a', title: 'four', docs: 'x', platforms: { windows: { implementation: 'complete', testing: 'validated', readiness: 'lab' }, linux: { ...G.planned } } });
const log = (v, line) => `# Changelog\n\n## [${v}] — 2026-11-30 · *X*\n\nText.\n\n${line === undefined ? '' : `${line}\n`}\n---\n\n## [0.106.0] — 2026-11-30 · *Meridian*\n\nOld.\n`;

// ── Versions ────────────────────────────────────────────────────────────────
check('versions compare numerically', cmpVersion('0.106.1', '0.99.9') === 1 && cmpVersion('0.106.0', '0.106.1') === -1 && cmpVersion('1.0.0', '1.0.0') === 0);
check('the Roadmap line is required from 0.106.1', ROADMAP_LINE_FROM === '0.106.1');

// ── No item disappears ──────────────────────────────────────────────────────
let r = compare(base, rm(item('a.one', 'complete'), item('a.three', 'in_progress'), base.items[3]));
check('removing an unfinished item is refused', has(r.errors, /a\.two was removed/));
r = compare(base, rm(item('a.two', 'planned'), item('a.three', 'in_progress'), base.items[3]));
check('removing a completed item is refused', has(r.errors, /a\.one was removed/));
r = compare(base, rm(...base.items.slice(0, 1), item('a.two', 'planned', { scope: 'future', scopeReason: 'not this release' }), ...base.items.slice(2)));
check('moving to the future with a reason is the way to drop work: allowed, and it is a move', !r.errors.length && r.changed.some((c) => c.id === 'a.two' && /future/.test(c.to)));

// ── Completed work is not quietly undone ────────────────────────────────────
r = compare(base, rm(item('a.one', 'in_progress'), ...base.items.slice(1)));
check('built in full → partly built without a reason is refused', has(r.errors, /a\.one was complete\/validated\/production and is now partial/));
r = compare(base, rm(item('a.one', 'in_progress', { reopened: 'regressed on the 0.107 agent' }), ...base.items.slice(1)));
check('with "reopened" it is allowed', !r.errors.length);
r = compare(base, rm(item('a.one', 'in_progress', { reopened: 'x' }), ...base.items.slice(1)));
check('a one-word reason is not a reason', has(r.errors, /reopened only with a reason/));
r = compare(base, rm(item('a.one', 'built'), ...base.items.slice(1)));
check('leaving production without a reason is refused', has(r.errors, /a\.one was .* and is now complete\/automated\/none/));
r = compare(base, rm(item('a.one', 'operational', { note: 'n' }), ...base.items.slice(1)));
check('the same grades are not a move', !r.errors.length && !r.changed.length);
const four = (w) => ({ ...base.items[3], platforms: { windows: w, linux: { ...G.planned } } });
r = compare(base, rm(...base.items.slice(0, 3), four({ implementation: 'substantial', testing: 'automated', readiness: 'none', tests: ['t.mjs'] })));
check('a platform that was complete is guarded too', has(r.errors, /a\.four on windows was complete/));
r = compare({ ...base, schema: 1, items: base.items.map((i) => ({ id: i.id, area: 'a', title: i.id, docs: 'x', status: 'planned', evidence: 'none' })) }, base);
check('across a schema change only removals are compared', !r.errors.length && r.schemaChanged === true && !r.changed.length);
r = compare({ ...base, schema: 1 }, rm(...base.items.slice(1)));
check('a removal is refused across a schema change too', has(r.errors, /a\.one was removed/));
r = compare(base, rm(...base.items, item('a.five', 'planned')));
check('a new item is reported as added', !r.errors.length && r.added.join() === 'a.five');
r = compare(base, base);
check('nothing moved: nothing reported', !r.errors.length && !r.changed.length && !r.added.length);

// ── The changelog's Roadmap line ────────────────────────────────────────────
const lines = roadmapLines(log('0.106.1', 'Roadmap: `a.one`, `a.five`'));
check('the Roadmap line is parsed by version', JSON.stringify(lines.get('0.106.1').ids) === '["a.one","a.five"]' && lines.get('0.106.0') === null);
check('"**Roadmap:**" also counts', roadmapLines(log('0.106.1', '**Roadmap:** `a.one`')).get('0.106.1').ids[0] === 'a.one');
check('a Roadmap paragraph may wrap over several lines', JSON.stringify(roadmapLines(log('0.106.1', 'Roadmap: these moved:\n`a.one`,\n`a.five`')).get('0.106.1').ids) === '["a.one","a.five"]');
check('the paragraph ends at a blank line', roadmapLines(log('0.106.1', 'Roadmap: `a.one`\n\n`a.five` is mentioned later')).get('0.106.1').ids.join() === 'a.one');
check('"no item moved" is understood', roadmapLines(log('0.106.1', 'Roadmap: no item moved.')).get('0.106.1').none === true);

const after = rm(...base.items, item('a.five', 'planned'));
const go = (line, v = '0.106.1', bv = '0.106.0', a = after) => reconcile({ before: base, after: a, changelog: log(v, line), baseVersion: bv, version: v }).errors;
check('a release from 0.106.1 with no Roadmap line is refused', has(go(undefined), /has no "Roadmap:" line/));
check('an added item not named is refused', has(go('Roadmap: no item moved'), /a\.five was added but no Roadmap line/));
check('naming it reconciles', go('Roadmap: `a.five` (new, planned)').length === 0);
check('a moved item not named is refused', has(go('Roadmap: `a.five`', '0.106.1', '0.106.0', rm(item('a.one', 'complete'), item('a.two', 'in_progress'), ...base.items.slice(2), item('a.five', 'planned'))), /a\.two changed status/));
check('an id that is not in the roadmap is refused', has(go('Roadmap: `a.five`, `a.nine`'), /names a\.nine, which is not in docs\/roadmap\.json/));
check('"no item moved" naming ids is refused', has(go('Roadmap: no item moved `a.five`'), /no item moved but names/));
check('a line with no backticked id is refused', has(go('Roadmap: the five one'), /names no item id in backticks/));
check('a release before 0.106.1 is not asked for a line', reconcile({ before: base, after: base, changelog: log('0.106.0'), baseVersion: '0.105.0', version: '0.106.0' }).errors.length === 0);
check('no move and "no item moved": reconciled', reconcile({ before: base, after: base, changelog: log('0.106.1', 'Roadmap: no item moved'), baseVersion: '0.106.0', version: '0.106.1' }).errors.length === 0);
// A stack update can move the parent version past the original proposal entry.
const revised = (line) => reconcile({
  before: base, after, baseVersion: '0.278.5', version: '0.278.7',
  changelog: log('0.278.7', line) + log('0.278.4', 'Roadmap: `a.five` (new, future)'),
}).errors;
check('a pre-base changelog entry cannot explain a new proposal', has(revised('Roadmap: no item moved'), /a\.five was added/));
check('carrying the proposal into the current release reconciles it', revised('Roadmap: `a.five` (carried forward)').length === 0);
check('without a base, only the changelog is checked', reconcile({ before: null, after: base, changelog: log('0.106.1', 'Roadmap: no item moved'), baseVersion: null, version: '0.106.1' }).errors.length === 0);

// ── The repository ──────────────────────────────────────────────────────────
const ci = readFileSync(join(root, '.github', 'workflows', 'ci.yml'), 'utf8');
const ds = readFileSync(join(root, '.github', 'workflows', 'dev-status.yml'), 'utf8');
check('CI reconciles on every push and pull request (the required check job)', /node scripts\/roadmap-reconcile\.mjs --base/.test(ci) && /node scripts\/unit-roadmap-reconcile\.mjs/.test(ci));
check('the development status workflow reconciles too, with the history it needs', /node scripts\/roadmap-reconcile\.mjs --base/.test(ds) && /fetch-depth: 0/.test(ds));
for (const f of ['CLAUDE.md', 'AGENTS.md']) {
  const t = readFileSync(join(root, f), 'utf8');
  check(`${f} states the permanent roadmap rule`, /Before every push/.test(t) && /roadmap-reconcile\.mjs/.test(t) && /never removed/i.test(t) && /Roadmap:/.test(t));
}

console.log(`unit-roadmap-reconcile: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
