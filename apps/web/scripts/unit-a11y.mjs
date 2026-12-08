#!/usr/bin/env node
// Accessibility baseline and colour tokens (0.98, UX P0-8; directive §26,
// acceptance A-1 to A-3).
//
//   node apps/web/scripts/unit-a11y.mjs
//
// The browser suite's axe check (scripts/lib/a11y.mjs): how pages are keyed,
// what fails against the baseline, and that a rewritten baseline only goes
// down. The committed baseline's shape, axe as a pinned devDependency, the
// suite's wiring. And the colour tokens in globals.css: every text pair the
// design system names is at least 4.5:1 in both themes, so a token change
// that breaks one fails here before any page is scanned.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AXE_TAGS, TOLERANCE, compare, mergeBaseline, routeKey } from './lib/a11y.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const read = (...p) => readFileSync(join(...p), 'utf8');

let pass = 0, fail = 0;
const failures = [];
function check(ok, name, detail = '') {
  if (ok) { pass++; return; }
  fail++; failures.push(`${name}${detail ? ` — ${detail}` : ''}`);
  console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ''}`);
}
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// ── Keys ────────────────────────────────────────────────────────────────────
const W = 'http://127.0.0.1:3501';
check(routeKey(`${W}/dashboard`) === '/dashboard', 'a plain page keeps its path');
check(routeKey(`${W}/endpoints/cmabcdefghijklmnopqrstuv?tab=patches&x=1`) === '/endpoints/:id?tab=patches', 'a record id is :id and the device tab is kept, nothing else');
check(routeKey(`${W}/alerts/0b6c3e2a-1f4d-4c8e-9a7b-2d5e6f708192`) === '/alerts/:id', 'a uuid is :id');
check(routeKey(`${W}/automation/scripts/12345`) === '/automation/scripts/:id', 'a numeric id is :id');
check(routeKey(`${W}/settings/email?step=2`) === '/settings/email', 'other query parameters do not make a new page');
check(routeKey(`${W}/`) === '/', 'the root');

// ── Comparing ───────────────────────────────────────────────────────────────
const base = { 'desktop/light /x': { 'color-contrast': 10 } };
const v = (id, nodes) => ({ id, impact: 'serious', nodes, sample: 'p' });
check(compare('desktop/light /x', [], base).problems.length === 0, 'nothing found is clean');
check(compare('desktop/light /x', [], base).lower.join() === 'color-contrast 10→0', 'a rule that went away is reported as lower');
check(compare('desktop/light /x', [v('button-name', 1)], base).problems.length === 1, 'a rule the baseline does not list fails');
check(compare('desktop/light /y', [v('color-contrast', 1)], base).problems.length === 1, 'a page the baseline has not seen fails on any violation');
check(compare('desktop/light /x', [v('color-contrast', 10 + TOLERANCE(10))], base).problems.length === 0, 'a count within the tolerance passes');
check(compare('desktop/light /x', [v('color-contrast', 11 + TOLERANCE(10))], base).problems.length === 1, 'a count past the tolerance fails');
check(compare('desktop/light /x', [v('color-contrast', 4)], base).lower.join() === 'color-contrast 10→4', 'a lower count is reported');
check(TOLERANCE(0) === 2 && TOLERANCE(1) === 2 && TOLERANCE(10) === 2 && TOLERANCE(20) === 4, 'the tolerance is two nodes or a fifth, whichever is more');

// ── Rewriting only goes down ────────────────────────────────────────────────
const prev = { a: { r1: 5, r2: 3 }, b: { r1: 2 } };
const merged = mergeBaseline({ a: { r1: 8, r3: 1 }, b: {}, c: { r1: 4 } }, prev);
check(eq(merged.pages, { a: { r1: 5, r3: 1 }, c: { r1: 4 } }), 'a rewrite keeps the lower count, drops rules and pages no longer found', JSON.stringify(merged.pages));
check(eq(merged.totals, { r1: 9, r3: 1 }), 'totals are summed per rule', JSON.stringify(merged.totals));

// ── The committed baseline ──────────────────────────────────────────────────
const bl = JSON.parse(read(here, 'a11y-baseline.json'));
const webPkg = JSON.parse(read(WEB, 'package.json'));
const axeVersion = JSON.parse(read(WEB, 'node_modules', 'axe-core', 'package.json')).version;
check(eq(bl.tags, AXE_TAGS) && eq(AXE_TAGS, ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']), 'the baseline is for WCAG 2.0, 2.1 and 2.2, A and AA (A-1)');
check(bl.axe === axeVersion, 'the baseline names the installed axe version', `${bl.axe} vs ${axeVersion}`);
const counts = Object.values(bl.pages).flatMap((r) => Object.values(r));
check(counts.every((n) => Number.isInteger(n) && n > 0), 'every tolerated count is a positive integer');
check(eq(mergeBaseline(bl.pages, {}).totals, bl.totals), 'the totals agree with the pages');
check(Object.keys(bl.pages).every((k) => /^(desktop|phone)\/(light|dark) \/\S*$/.test(k) || /^other \/\S*$/.test(k)), 'every key is a viewport, a theme and a route');
console.log(`  baseline: ${counts.reduce((a, b) => a + b, 0)} tolerated violation nodes on ${Object.keys(bl.pages).length} page views`);

// ── axe is a pinned development dependency (owner decision 7) ───────────────
check(webPkg.devDependencies?.['axe-core'] === axeVersion && !webPkg.dependencies?.['axe-core'], 'axe-core is a devDependency at an exact version, never a runtime one', webPkg.devDependencies?.['axe-core']);
const appCode = ['app', 'components', 'lib', 'hooks'];
const { spawnSync } = await import('node:child_process');
// The generated docs bundle quotes the documentation, which names axe; it is text, not an import.
const hits = spawnSync('grep', ['-rlnE', "from ['\"]axe-core|require\\(['\"]axe-core", '--exclude=docs-content.generated.ts', ...appCode], { cwd: WEB, encoding: 'utf8' }).stdout.trim();
check(hits === '', 'nothing the console ships imports axe', hits);

// ── The suite's wiring ──────────────────────────────────────────────────────
const ui = read(here, 'e2e-ui.mjs');
const goBody = ui.slice(ui.indexOf('async function go(page, href) {'), ui.indexOf('\n}\n', ui.indexOf('async function go(page, href) {')));
check(/await a11yScan\(page\);/.test(goBody), 'every page the suite opens through go() is scanned');
check(/a11yReport\(\);/.test(ui) && /A11Y=off: the accessibility scan was skipped/.test(ui), 'the report runs, and skipping the scan fails the run');
check(/ctx\.a11yCombo = `\$\{vp\}\/\$\{theme\}`;/.test(ui), 'each context is keyed by its viewport and theme');
check(/check\(problems\.length === 0, `axe: \$\{key\} has no violation beyond the baseline`/.test(ui), 'a violation beyond the baseline is a failed check');

// ── Colour tokens (A-2) ─────────────────────────────────────────────────────
const css = read(WEB, 'app', 'globals.css');
function block(sel) {
  const i = css.indexOf(`${sel} {`);
  return css.slice(i, css.indexOf('\n  }', i));
}
function tokens(sel) {
  const out = {};
  for (const m of block(sel).matchAll(/--([a-z-]+):\s*([\d.]+)\s+([\d.]+)%\s+([\d.]+)%/g)) out[m[1]] = [Number(m[2]), Number(m[3]), Number(m[4])];
  return out;
}
const light = tokens(':root');
const dark = { ...light, ...tokens('.dark') };
const rgb = ([h, s, l]) => {
  s /= 100; l /= 100;
  const k = (n) => (n + h / 30) % 12, a = s * Math.min(l, 1 - l);
  return [0, 8, 4].map((n) => l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1))));
};
const lum = (c) => { const [r, g, b] = rgb(c).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4)); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((m, n) => n - m); return (x + 0.05) / (y + 0.05); };
const PAIRS = [
  ['foreground', 'background'], ['foreground', 'card'], ['foreground', 'popover'],
  ['muted-foreground', 'card'], ['muted-foreground', 'background'], ['muted-foreground', 'muted'],
  ['primary-foreground', 'primary'], ['primary', 'card'], ['primary', 'background'],
  // 0.138 (ux.button-hover-contrast): a primary button's ink on its hover shade.
  ['primary-foreground', 'primary-hover'],
  ['destructive-foreground', 'destructive'], ['destructive', 'card'], ['destructive', 'background'],
  ...['info', 'success', 'warning', 'critical', 'pending', 'unknown'].flatMap((s) => [[`status-${s}`, 'card'], [`status-${s}`, 'background']]),
];
for (const [theme, t] of [['light', light], ['dark', dark]]) {
  for (const [fg, bg] of PAIRS) {
    if (!t[fg] || !t[bg]) { check(false, `${theme}: --${fg} and --${bg} are defined`); continue; }
    const r = ratio(t[fg], t[bg]);
    check(r >= 4.5, `${theme}: --${fg} on --${bg} is at least 4.5:1`, r.toFixed(2));
  }
}
// 0.99 (P0-2): status words on their own tint (4.5:1), and a status fill, icon or bar against every surface (3:1, non-text).
for (const [theme, t] of [['light', light], ['dark', dark]]) {
  for (const st of ['info', 'success', 'warning', 'critical', 'pending', 'unknown']) {
    const r = ratio(t[`status-${st}`], t[`status-${st}-soft`]);
    check(r >= 4.5, `${theme}: --status-${st} on --status-${st}-soft is at least 4.5:1`, r.toFixed(2));
    // 0.100: a tinted banner's secondary line is muted text on the tint.
    const m = ratio(t['muted-foreground'], t[`status-${st}-soft`]);
    check(m >= 4.5, `${theme}: --muted-foreground on --status-${st}-soft is at least 4.5:1`, m.toFixed(2));
    for (const bg of ['background', 'card', 'popover']) {
      const b = ratio(t[`status-${st}-base`], t[bg]);
      check(b >= 3, `${theme}: --status-${st}-base on --${bg} is at least 3:1 (non-text)`, b.toFixed(2));
    }
  }
}
// 0.138 (ux.button-hover-contrast): a filled primary control hovers onto the solid --primary-hover, never a
// translucent primary (primary/90 blended toward the light page to #3B73ED, white 4.3:1), anywhere in the console.
{
  const btn = read(WEB, 'components', 'ui', 'button.tsx');
  check(/default: 'bg-primary text-primary-foreground hover:bg-primary-hover',/.test(btn), 'the Button default variant hovers onto --primary-hover');
  check(/hover: 'hsl\(var\(--primary-hover\)\)'/.test(read(WEB, 'tailwind.config.ts')), 'tailwind names primary.hover as the --primary-hover token');
  const translucent = spawnSync('grep', ['-rnE', 'hover:bg-primary/[0-9]+', '--include=*.tsx', '--include=*.ts', 'app', 'components', 'lib', 'hooks', '--exclude=docs-content.generated.ts'], { cwd: WEB, encoding: 'utf8' }).stdout.trim();
  check(translucent === '', 'no control hovers onto a translucent primary', translucent);
  for (const [theme, t] of [['light', light], ['dark', dark]]) {
    // What the old class drew: primary at 90% over the page and over a card.
    const mix = (fg, bg, a) => { const f = rgb(fg), g = rgb(bg); return f.map((x, i) => x * a + g[i] * (1 - a)); };
    const lumRgb = (c) => { const [r, g, b] = c.map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4)); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
    const old = Math.min(...['background', 'card'].map((bg) => { const [x, y] = [lumRgb(mix(t.primary, t[bg], 0.9)), lum(t['primary-foreground'])].sort((m, n) => n - m); return (x + 0.05) / (y + 0.05); }));
    const now = ratio(t['primary-foreground'], t['primary-hover']);
    check(now >= 4.5, `${theme}: a hovered primary button is at least 4.5:1`, `${now.toFixed(2)} (primary/90 was ${old.toFixed(2)})`);
    console.log(`  ${theme}: hovered primary ${now.toFixed(2)}:1 (primary/90 was ${old.toFixed(2)}:1 at worst)`);
  }
}

check(Math.round(ratio(light['destructive'], light['background']) * 10) / 10 >= 5.9 && ratio(dark['destructive'], dark['background']) >= 6.5,
  'destructive text is readable on the page background in both themes (0.98: #DC2626 was 4.49:1 light, 3.9:1 dark)');

console.log(`${fail ? '\x1b[31m' : '\x1b[32m'}unit-a11y: ${pass} passed, ${fail} failed\x1b[0m`);
if (fail) process.exit(1);
