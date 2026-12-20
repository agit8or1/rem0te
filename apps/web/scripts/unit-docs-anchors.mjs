#!/usr/bin/env node
/**
 * The in-app docs give every heading the anchor GitHub gives it (0.236.1,
 * §232, roadmap docs.anchor-slug-parity).
 *
 *   node apps/web/scripts/unit-docs-anchors.mjs
 *
 * 1. The bundle's id maker (lib/docs-anchors.mjs) against the GitHub slug
 *    fixtures scripts/unit-markdown-links.mjs holds for check-markdown-links.mjs.
 * 2. gen-docs-bundle.mjs, run into a temporary file (DOCS_BUNDLE_OUT; the tree
 *    is not touched): on every bundled page the rendered heading ids are
 *    exactly the anchors check-markdown-links.mjs computes for that file, in
 *    both directions.
 * 3. Every `x.md#anchor` link between bundled pages resolves in the bundle.
 * 4. Every hard-coded `/docs/<page>#<anchor>` in the console and the API
 *    resolves to an id in the bundle.
 * 5. The bundle has no slug function of its own.
 *
 * Offline: no network. Before 0.236.1 checks 1, 2 and 3 failed (83 of 1394
 * headings had a different id in the app, and two in-doc links went nowhere).
 */
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { headingIds, headingSlug, renderedAnchors, renderedHeadingIds } from './lib/docs-anchors.mjs';
import { anchorsOf, linksOf, slugger, headingText } from '../../../scripts/check-markdown-links.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
let pass = 0, fail = 0;
const t = (name, fn) => {
  try { fn(); pass++; console.log(`  ✓ ${name}`); } catch (e) { fail++; console.log(`  ✗ ${name}\n      ${String(e.message).split('\n').join('\n      ')}`); }
};

console.log('the slug (GitHub fixtures from unit-markdown-links.mjs)');
t('repeats take -1, -2, and a heading that already slugs to -1 moves on', () => {
  const id = headingIds();
  assert.deepEqual(['Setup', 'Setup', 'Setup', 'Setup 1'].map(id), ['setup', 'setup-1', 'setup-2', 'setup-1-1']);
});
t('punctuation stripped, each space a hyphen (no collapsing), inline markup reduced to its text', () => {
  const cases = [
    ['Managed installer — Rem0te → Devices → Add device', 'managed-installer--rem0te--devices--add-device'],
    ['`check-versions.mjs` and CI', 'check-versionsmjs-and-ci'],
    ['Set up *(start here)*', 'set-up-start-here'],
    ['snake_case and __bold__ [link](x.md)', 'snake_case-and-bold-link'],
    ['Ünïcode & <em>HTML</em>', 'ünïcode--html'],
  ];
  for (const [raw, want] of cases) {
    assert.equal(headingIds()(raw), want, raw);
    assert.equal(headingSlug(raw), want, raw);
    assert.equal(slugger()(headingText(raw)), want, `${raw}: the link checker agrees`);
  }
});
t('no length cap: a long heading keeps every word', () => {
  const raw = '3.1.1 Enforcement: the managed test session, cutover and rollback (built, 0.72, behind MSA_GRANTS=off)';
  const id = headingIds()(raw);
  assert.ok(id.length > 80, id);
  assert.ok(id.endsWith('behind-msa_grantsoff'), id); // '=' is punctuation: dropped, as on GitHub
});
t('a heading with no letters or digits still gets a usable id', () => {
  assert.equal(headingIds()('—'), 'section');
});

console.log('the bundle, rendered into a temporary file');
const tmp = mkdtempSync(path.join(tmpdir(), 'docs-anchors-'));
const out = path.join(tmp, 'docs-content.generated.ts');
const gen = spawnSync(process.execPath, [path.join(ROOT, 'apps/web/scripts/gen-docs-bundle.mjs')], {
  env: { ...process.env, DOCS_BUNDLE_OUT: out, DOCS_BUNDLE_IMG_OUT: path.join(tmp, 'img') }, encoding: 'utf8',
});
let pages = [];
t('gen-docs-bundle.mjs runs and writes elsewhere when asked', () => {
  assert.equal(gen.status, 0, gen.stderr);
  const src = readFileSync(out, 'utf8');
  const marker = 'export const DOCS: DocPage[] = ';
  pages = JSON.parse(src.slice(src.indexOf(marker) + marker.length).replace(/;\s*$/, ''));
  assert.ok(pages.length > 50, `${pages.length} pages`);
});
t('on every bundled page, the heading ids are exactly GitHub\'s anchors (both directions)', () => {
  const bad = [];
  let headings = 0;
  for (const p of pages) {
    const gh = anchorsOf(readFileSync(path.join(ROOT, 'docs', p.file), 'utf8'));
    const ids = renderedHeadingIds(p.html);
    const all = renderedAnchors(p.html);
    headings += ids.length;
    assert.equal(new Set(ids).size, ids.length, `${p.file}: an id is used twice`);
    for (const a of gh) if (!all.has(a)) bad.push(`${p.file}: GitHub has #${a}, the app does not`);
    for (const a of ids) if (!gh.has(a)) bad.push(`${p.file}: the app has #${a}, GitHub does not`);
  }
  assert.ok(headings > 1000, `${headings} headings`);
  assert.deepEqual(bad, []);
});
t('every table-of-contents entry and search section points at a heading on its page', () => {
  for (const p of pages) {
    const ids = new Set(renderedHeadingIds(p.html));
    for (const e of p.toc) assert.ok(ids.has(e.id), `${p.file}: toc #${e.id}`);
    for (const s of p.sections) if (s.id) assert.ok(ids.has(s.id), `${p.file}: section #${s.id}`);
  }
});
t('every page.md#anchor link between bundled pages resolves in the bundle', () => {
  const bySlug = new Map(pages.map((p) => [p.slug, renderedAnchors(p.html)]));
  const bad = [];
  let n = 0;
  for (const p of pages) {
    for (const l of linksOf(readFileSync(path.join(ROOT, 'docs', p.file), 'utf8'))) {
      const m = /^(?:\.\/)?([\w-]+\.md)?#(.+)$/i.exec(l.dest ?? '');
      if (!m) continue;
      const target = bySlug.get((m[1] ?? p.file).replace(/\.md$/i, '').toLowerCase());
      if (!target) continue; // a page the app does not bundle
      n++;
      if (!target.has(decodeURIComponent(m[2]))) bad.push(`${p.file}:${l.line} ${l.dest}`);
    }
  }
  assert.ok(n > 50, `${n} anchor links`);
  assert.deepEqual(bad, []);
});
t('every hard-coded /docs/<page>#<anchor> in the console and the API resolves', () => {
  const bySlug = new Map(pages.map((p) => [p.slug, renderedAnchors(p.html)]));
  const files = execFileSync('git', ['ls-files', '-z', '--', 'apps/web/app', 'apps/web/components', 'apps/web/lib', 'apps/api/src', 'apps/web/scripts/e2e-ui.mjs'], { cwd: ROOT, encoding: 'utf8' })
    .split('\0').filter((f) => /\.(tsx?|mjs)$/.test(f) && !/\.generated\.ts$/.test(f));
  const bad = [];
  let n = 0;
  for (const f of files) {
    for (const m of readFileSync(path.join(ROOT, f), 'utf8').matchAll(/\/docs\/([a-z0-9_-]+)#([^'"`)\s]+)/g)) {
      n++;
      const target = bySlug.get(m[1]);
      if (!target) bad.push(`${f}: /docs/${m[1]} is not a bundled page`);
      else if (!target.has(m[2])) bad.push(`${f}: /docs/${m[1]}#${m[2]} is no heading or id on that page`);
    }
  }
  assert.ok(n >= 20, `${n} references`);
  assert.deepEqual(bad, []);
});
t('the bundle has no slug function of its own', () => {
  const src = readFileSync(path.join(ROOT, 'apps/web/scripts/gen-docs-bundle.mjs'), 'utf8');
  assert.ok(/from '\.\/lib\/docs-anchors\.mjs'/.test(src), 'gen-docs-bundle.mjs imports lib/docs-anchors.mjs');
  assert.ok(!/replace\(\/\\s\+\/g, '-'\)\.slice\(0,\s*80\)/.test(src), 'the 80-character cut is gone');
  assert.ok(!/const (slugify|uniqueId)\b/.test(src), 'no slugify or uniqueId of its own');
  const lib = readFileSync(path.join(ROOT, 'apps/web/scripts/lib/docs-anchors.mjs'), 'utf8');
  assert.match(lib, /from '\.\.\/\.\.\/\.\.\/\.\.\/scripts\/check-markdown-links\.mjs'/);
});
rmSync(tmp, { recursive: true, force: true });

console.log(`\nunit-docs-anchors: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
