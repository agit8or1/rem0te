/**
 * Accessibility baseline for the browser suite (0.98, UX P0-8; directive §26,
 * acceptance A-1 to A-3 in docs/ux/UX_ACCEPTANCE_CRITERIA.md).
 *
 * axe-core runs once per page (by route), viewport and theme the suite
 * already visits, over the WCAG 2.0 / 2.1 / 2.2 A and AA rules. What it
 * finds is compared with the committed baseline, `a11y-baseline.json`:
 *
 * - a rule the baseline does not list for that page fails, and so does a
 *   page the baseline has never seen that has any violation;
 * - a rule's node count above the baseline fails, past a small tolerance for
 *   lists whose length depends on timing (`TOLERANCE`);
 * - a count below the baseline is reported, so the baseline can be lowered
 *   (`A11Y_BASELINE=write` rewrites it from the run).
 *
 * The baseline only ever goes down by hand review: a write keeps the lower of
 * the old and new counts, and drops a rule only when a run no longer finds it.
 * This file reads nothing from the page beyond what axe reports, and changes
 * nothing in it.
 */
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const HERE = path.dirname(fileURLToPath(import.meta.url));
export const BASELINE_FILE = path.join(HERE, '..', 'a11y-baseline.json');
export const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
/** Extra nodes allowed before a rise fails: lists whose length depends on timing. */
export const TOLERANCE = (base) => Math.max(2, Math.ceil(base * 0.2));

let axeSource = null;
const source = () => (axeSource ??= readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8'));

const ID_SEG = /^(c[a-z0-9]{20,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,}|\d+)$/i;
/** A page's key: its path with record ids as `:id`, and its `tab` (a device tab is a different page). */
export function routeKey(url) {
  const u = new URL(url);
  const p = u.pathname.split('/').map((s) => (ID_SEG.test(s) ? ':id' : s)).join('/') || '/';
  const tab = u.searchParams.get('tab');
  return tab ? `${p}?tab=${tab}` : p;
}

export function loadBaseline() {
  if (!existsSync(BASELINE_FILE)) return {};
  return JSON.parse(readFileSync(BASELINE_FILE, 'utf8')).pages ?? {};
}

/** Run axe over the page once; `{ rule: nodes }` for its violations. */
export async function scanPage(page) {
  const has = await page.evaluate(() => typeof window.axe === 'object').catch(() => false);
  // Runtime.evaluate, so the console's CSP (no unsafe-eval) does not apply to the tool.
  if (!has) await page.evaluate(source());
  const res = await page.evaluate(async (tags) => {
    const r = await window.axe.run(document, { runOnly: { type: 'tag', values: tags }, resultTypes: ['violations'] });
    return r.violations.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.length, sample: v.nodes[0]?.target?.join(' ') ?? '' }));
  }, AXE_TAGS);
  return res;
}

/** Compare one scan with the baseline for its key. */
export function compare(key, found, baseline) {
  const base = baseline[key];
  const problems = [];
  const lower = [];
  for (const v of found) {
    const b = base?.[v.id];
    if (b === undefined) problems.push(`${v.id} (${v.impact}, ${v.nodes} node${v.nodes === 1 ? '' : 's'}, e.g. ${v.sample}) is new on this page`);
    else if (v.nodes > b + TOLERANCE(b)) problems.push(`${v.id}: ${v.nodes} nodes, the baseline allows ${b} (+${TOLERANCE(b)})`);
    else if (v.nodes < b) lower.push(`${v.id} ${b}→${v.nodes}`);
  }
  if (base) for (const id of Object.keys(base)) if (!found.some((v) => v.id === id)) lower.push(`${id} ${base[id]}→0`);
  return { problems, lower };
}

/** The baseline a run would write: per key, the lower of old and new, and only rules still found. Pure. */
export function mergeBaseline(observed, previous) {
  const pages = {};
  for (const key of Object.keys(observed).sort()) {
    const rules = {};
    for (const [id, n] of Object.entries(observed[key]).sort()) {
      const old = previous[key]?.[id];
      rules[id] = old === undefined ? n : Math.min(old, n);
    }
    if (Object.keys(rules).length) pages[key] = rules;
  }
  const totals = {};
  for (const rules of Object.values(pages)) for (const [id, n] of Object.entries(rules)) totals[id] = (totals[id] ?? 0) + n;
  return { pages, totals: Object.fromEntries(Object.entries(totals).sort((a, b) => b[1] - a[1])) };
}

/** Write the baseline from a run (A11Y_BASELINE=write). */
export function writeBaseline(observed, previous) {
  const { pages, totals } = mergeBaseline(observed, previous);
  writeFileSync(BASELINE_FILE, `${JSON.stringify({
    note: 'axe violations the browser suite tolerates today, per page, viewport and theme (UX P0-8). Lower it as fixes land; never raise it to make a run pass. Rewrite: A11Y_BASELINE=write.',
    axe: require('axe-core/package.json').version,
    tags: AXE_TAGS,
    totals,
    pages,
  }, null, 2)}\n`);
  return totals;
}
