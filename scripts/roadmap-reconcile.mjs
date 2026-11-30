#!/usr/bin/env node
/**
 * Roadmap reconciliation (0.106.1). CLAUDE.md and AGENTS.md: every push is
 * reconciled against docs/roadmap.json, and CI refuses one that is not.
 *
 * `dev-status.mjs` already refuses an inflated status and stale generated
 * files. This compares the roadmap with the commit the push builds on, and
 * the changelog with both:
 *
 *   1. **No item disappears.** Work no longer pursued is marked `deferred`
 *      with a reason, and stays in the total. Removing an unfinished item
 *      would raise the percentage without finishing anything.
 *   2. **Completed work is not quietly undone.** An item, or a platform of
 *      one, that was complete or operational and is now lower must say why in
 *      `reopened`.
 *   3. **Every move is reconciled in the changelog.** From 0.106.1 each
 *      release's section has a `Roadmap:` line naming the item ids it moved,
 *      or saying `no item moved`. Every item added or whose status changed
 *      since the base must be named in a section from the base's version to
 *      the current one, and every id named must exist.
 *
 *   node scripts/roadmap-reconcile.mjs --base <git ref>   compare with that commit (CI)
 *   node scripts/roadmap-reconcile.mjs                      compare with origin/main's merge base
 *
 * The report is printed, and appended to $GITHUB_STEP_SUMMARY when set.
 */
import { execFileSync } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { rollUp } from './dev-status.mjs';

/** The first release whose changelog section must carry a `Roadmap:` line. */
export const ROADMAP_LINE_FROM = '0.106.1';

const DONE = new Set(['complete', 'operational']);
const num = (v) => String(v).split('.').map(Number);
export function cmpVersion(a, b) {
  const x = num(a), y = num(b);
  for (let i = 0; i < 3; i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return Math.sign(d); }
  return 0;
}

/** Each item's statuses: the roll-up, and one per platform. */
function grades(it) {
  const out = { '': rollUp(it) };
  for (const [p, g] of Object.entries(it.platforms ?? {})) out[p] = g.status;
  return out;
}

/** What changed between two roadmaps, and what may not have. */
export function compare(before, after) {
  const errors = [];
  const was = new Map((before?.items ?? []).map((i) => [i.id, i]));
  const now = new Map((after?.items ?? []).map((i) => [i.id, i]));
  const changed = [], added = [];
  for (const [id] of was) {
    if (!now.has(id)) errors.push(`item ${id} was removed. An item is never removed: mark it deferred with a reason, so it stays in the total.`);
  }
  for (const [id, it] of now) {
    const old = was.get(id);
    if (!old) { added.push(id); continue; }
    const g0 = grades(old), g1 = grades(it);
    const moved = JSON.stringify(g0) !== JSON.stringify(g1);
    if (moved) changed.push({ id, from: g0[''], to: g1[''] });
    for (const [p, s0] of Object.entries(g0)) {
      const s1 = g1[p];
      if (DONE.has(s0) && s1 !== s0 && !DONE.has(s1 ?? '')) {
        const where = p ? `${id} on ${p}` : id;
        if (typeof it.reopened !== 'string' || it.reopened.trim().length < 10) {
          errors.push(`${where} was ${s0} and is now ${s1 ?? 'gone'}. Completed work is reopened only with a reason: set "reopened" on the item.`);
        }
      }
    }
  }
  return { errors, changed, added };
}

/** The `Roadmap:` line of every changelog section, by version. */
export function roadmapLines(changelog) {
  const out = new Map();
  const parts = changelog.split(/^## \[/m).slice(1);
  for (const part of parts) {
    const v = part.slice(0, part.indexOf(']'));
    if (!/^\d+\.\d+\.\d+$/.test(v)) continue;
    const m = part.match(/^(?:\*\*)?Roadmap:(?:\*\*)?\s*(.+)$/m);
    if (!m) { out.set(v, null); continue; }
    const text = m[1].trim();
    const none = /^no item moved\b/i.test(text);
    const ids = [...text.matchAll(/`([a-z0-9]+(?:[.-][a-z0-9]+)*)`/g)].map((x) => x[1]);
    out.set(v, { none, ids, text });
  }
  return out;
}

/** Every problem reconciling a push, as sentences, with what moved. */
export function reconcile({ before, after, changelog, baseVersion, version }) {
  const { errors, changed, added } = before ? compare(before, after) : { errors: [], changed: [], added: [] };
  if (cmpVersion(version, ROADMAP_LINE_FROM) >= 0) {
    const lines = roadmapLines(changelog);
    const cur = lines.get(version);
    if (cur === undefined) errors.push(`CHANGELOG.md has no section for ${version}.`);
    else if (cur === null) errors.push(`CHANGELOG.md's ${version} section has no "Roadmap:" line. Name the item ids it moved (\`ux.p1-13\`), or write "Roadmap: no item moved".`);
    else if (cur.none && cur.ids.length) errors.push(`CHANGELOG.md's ${version} Roadmap line says no item moved but names ${cur.ids.join(', ')}.`);
    else if (!cur.none && !cur.ids.length) errors.push(`CHANGELOG.md's ${version} Roadmap line names no item id in backticks: "${cur.text}".`);
    const ids = new Set((after?.items ?? []).map((i) => i.id));
    for (const [v, l] of lines) {
      if (!l || cmpVersion(v, ROADMAP_LINE_FROM) < 0) continue;
      for (const id of l.ids) if (!ids.has(id)) errors.push(`CHANGELOG.md's ${v} Roadmap line names ${id}, which is not in docs/roadmap.json.`);
    }
    const lo = baseVersion && cmpVersion(baseVersion, ROADMAP_LINE_FROM) > 0 ? baseVersion : ROADMAP_LINE_FROM;
    const named = new Set();
    for (const [v, l] of lines) if (l && cmpVersion(v, lo) >= 0 && cmpVersion(v, version) <= 0) for (const id of l.ids) named.add(id);
    for (const id of [...added, ...changed.map((c) => c.id)]) {
      if (!named.has(id)) errors.push(`${id} ${added.includes(id) ? 'was added' : 'changed status'} but no Roadmap line from ${lo} to ${version} names it. Reconcile it in CHANGELOG.md.`);
    }
  }
  return { errors, changed, added };
}

function git(args, root) {
  try { return execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); } catch { return null; }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const i = process.argv.indexOf('--base');
  let base = i > 0 ? process.argv[i + 1] : null;
  if (!base || /^0+$/.test(base) || git(['cat-file', '-e', `${base}^{commit}`], root) === null) {
    base = git(['merge-base', 'HEAD', 'origin/main'], root)?.trim() || null;
  }
  const read = (p) => readFileSync(join(root, p), 'utf8');
  const after = JSON.parse(read('docs/roadmap.json'));
  const version = JSON.parse(read('version.json')).version;
  const beforeText = base ? git(['show', `${base}:docs/roadmap.json`], root) : null;
  const baseVersionText = base ? git(['show', `${base}:version.json`], root) : null;
  const before = beforeText ? JSON.parse(beforeText) : null;
  const baseVersion = baseVersionText ? JSON.parse(baseVersionText).version : null;
  const r = reconcile({ before, after, changelog: read('CHANGELOG.md'), baseVersion, version });
  const lines = [
    `## Roadmap reconciliation: ${r.errors.length ? `${r.errors.length} problem(s)` : 'reconciled'}`, '',
    `Base: ${base ? `\`${base.slice(0, 12)}\` (${baseVersion ?? 'no version'})` : 'none found; only the changelog was checked'} → ${version}.`, '',
    ...(r.added.length ? [`Added: ${r.added.map((x) => `\`${x}\``).join(', ')}`, ''] : []),
    ...(r.changed.length ? ['| Item | Was | Now |', '|---|---|---|', ...r.changed.map((c) => `| \`${c.id}\` | ${c.from} | ${c.to} |`), ''] : []),
    ...(!r.added.length && !r.changed.length ? ['No roadmap item moved.', ''] : []),
    ...r.errors.map((e) => `- ✗ ${e}`),
  ];
  console.log(lines.join('\n'));
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join('\n') + '\n');
  process.exit(r.errors.length ? 1 : 0);
}
