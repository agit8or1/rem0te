#!/usr/bin/env node
// Design-token drift check (0.99, UX P0-2; directive §4, §5).
//
//   node scripts/check-design-tokens.mjs            # check
//   node scripts/check-design-tokens.mjs --lower    # lower the ceilings to today's counts
//
// 1. The console's colour variables (apps/web/app/globals.css) agree with the
//    planning values in docs/ux/design-tokens.json, in both themes, for every
//    variable the file maps below. A deliberate difference is listed in
//    DEVIATIONS with its reason; anything else that differs fails.
// 2. The counts COMPONENT_INVENTORY.md tracks may not rise: hex literals,
//    amber / yellow / orange / emerald palette classes (status colours
//    belong in text-status-*), text under 12 px, window.confirm and (0.249)
//    window.prompt. The ceilings live in scripts/design-drift.json; --lower
//    brings them down after a sweep and never raises one.

import { readFileSync, writeFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const WEB = join(ROOT, 'apps', 'web');
const CEILINGS = join(ROOT, 'scripts', 'design-drift.json');
const tokens = JSON.parse(readFileSync(join(ROOT, 'docs', 'ux', 'design-tokens.json'), 'utf8')).color;
const css = readFileSync(join(WEB, 'app', 'globals.css'), 'utf8');

let pass = 0, fail = 0;
const check = (ok, name, detail = '') => {
  if (ok) { pass++; return; }
  fail++;
  console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ''}`);
};

// ── 1. Variables against the tokens ─────────────────────────────────────────
function block(sel) {
  const i = css.indexOf(`${sel} {`);
  if (i < 0) throw new Error(`no ${sel} block in globals.css`);
  return css.slice(i, css.indexOf('\n  }', i));
}
function vars(sel) {
  const out = {};
  // Comments name variables in prose; only declarations count.
  for (const m of block(sel).replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/--([a-z0-9-]+):\s*([^;]+);/g)) out[m[1]] = m[2].trim();
  return out;
}
const hslToRgb = (h, s, l) => {
  s /= 100; l /= 100;
  const k = (n) => (n + h / 30) % 12, a = s * Math.min(l, 1 - l);
  return [0, 8, 4].map((n) => Math.round(255 * (l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1))))));
};
const hexToRgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
function rgbOf(value) {
  const hsl = value.match(/^([\d.]+)\s+([\d.]+)%\s+([\d.]+)%$/);
  if (hsl) return hslToRgb(Number(hsl[1]), Number(hsl[2]), Number(hsl[3]));
  if (/^#[0-9a-fA-F]{6}$/.test(value)) return hexToRgb(value);
  return null;
}
const hex = (rgb) => `#${rgb.map((x) => x.toString(16).padStart(2, '0')).join('').toUpperCase()}`;
const near = (a, b) => a && b && a.every((x, i) => Math.abs(x - b[i]) <= 2);

const light = vars(':root');
const dark = { ...light, ...vars('.dark') };
const S = tokens.status, L = tokens.light, D = tokens.dark, B = tokens.brand;
const v = (t) => t.$value;

/** CSS variable → token, per theme. */
const MAP = { light: {}, dark: {} };
for (const st of ['info', 'success', 'warning', 'critical', 'pending', 'unknown']) {
  for (const th of ['light', 'dark']) {
    MAP[th][`status-${st}`] = v(S[st][`text-${th}`]);
    MAP[th][`status-${st}-base`] = v(S[st].base);
    MAP[th][`status-${st}-soft`] = v(S[st][`soft-${th}`]);
  }
}
Object.assign(MAP.light, {
  background: v(L.background), card: v(L.surface), popover: v(L.surface), muted: v(L['surface-sunken']), secondary: v(L['surface-sunken']),
  foreground: v(L.text), 'card-foreground': v(L.text), 'muted-foreground': v(L['text-muted']), border: v(L.border), input: v(L['border-strong']),
  primary: v(L.primary), 'primary-foreground': v(L['primary-fg']), ring: v(L['focus-ring']),
  // 0.138 (ux.button-hover-contrast): a primary button's hover.
  'primary-hover': v(L['primary-hover']),
  // 0.98: destructive is the critical status's text colour in each theme (as text it must be 4.5:1).
  destructive: v(S.critical['text-light']),
});
Object.assign(MAP.dark, {
  background: v(D.background), card: v(D.surface), popover: v(D['surface-raised']), muted: v(D['surface-raised']), secondary: v(D['surface-raised']),
  foreground: v(D.text), 'card-foreground': v(D.text), 'muted-foreground': v(D['text-muted']), border: v(D.border), input: v(D['border-strong']),
  primary: v(D['primary-text']), ring: v(D['focus-ring']),
  // 0.138: dark --primary is primary-text, so its hover is the draft's dark primary, one step darker, with the same dark ink.
  'primary-hover': v(D.primary),
  destructive: v(S.critical['text-dark']), 'destructive-foreground': v(D.background),
});
for (const th of ['light', 'dark']) Object.assign(MAP[th], { 'nav-bg': v(B.navigation), 'nav-fg': v(B['navigation-fg']), 'nav-fg-muted': v(B['navigation-fg-muted']) });

/**
 * Deliberate differences from the token draft, each with its reason. The
 * shipped value is checked, and so is that it still differs from the draft
 * (once the draft agrees, the entry goes and MAP holds it).
 */
const DEVIATIONS = {
  'dark primary-foreground': { want: v(D.background), draft: v(D['primary-fg']), why: "dark --primary is the draft's primary-text (#60A5FA) with dark ink, not #3B82F6 with white (3.7:1); UI_DESIGN_SYSTEM.md" },
  'dark status-pending-base': { want: '#8B5CF6', draft: v(S.pending.base), why: 'the draft base #7C3AED is 2.86:1 on the dark card; a fill or icon needs 3:1' },
  'dark status-critical-base': { want: '#EF4444', draft: v(S.critical.base), why: 'the draft base #DC2626 is 2.99:1 on a dark popover' },
  'light status-warning-base': { want: '#CA6A05', draft: v(S.warning.base), why: 'the draft base #D97706 is 2.97:1 on the light page background' },
  'light status-critical-soft': { want: '#FEEAEA', draft: v(S.critical['soft-light']), why: "muted text on the draft's #FEE2E2 is 4.44:1 (a tinted banner's secondary line)" },
  'light status-warning-soft': { want: '#FFF7E0', draft: v(S.warning['soft-light']), why: "warning text on the draft's #FEF3C7 is 4.50:1, with no margin for rounding" },
};
for (const [key, d] of Object.entries(DEVIATIONS)) {
  const [th, name] = key.split(' ');
  const got = rgbOf((th === 'light' ? light : dark)[name] ?? '');
  check(got !== null && near(got, hexToRgb(d.want)), `${th}: --${name} is ${d.want} (a deviation: ${d.why})`, got ? hex(got) : 'undefined');
  check(got !== null && !near(got, hexToRgb(d.draft)), `the deviation ${key} still differs from the draft's ${d.draft}`);
  delete MAP[th][name];
}
for (const th of ['light', 'dark']) {
  const have = th === 'light' ? light : dark;
  for (const [name, want] of Object.entries(MAP[th])) {
    const got = have[name] === undefined ? null : rgbOf(have[name]);
    check(got !== null, `${th}: --${name} is defined as a colour`, have[name]);
    if (got) check(near(got, hexToRgb(want)), `${th}: --${name} is the token's ${want}`, `globals.css has ${hex(got)}`);
  }
}
check(Object.keys(MAP.dark).length >= 30 && Object.keys(MAP.light).length >= 30, 'the map covers the surface, text, border, focus, primary, destructive, navigation and status variables');

// ── The showcase (/admin/ux) ────────────────────────────────────────────────
// Fixture text only: it reads and changes nothing on the server, and its
// helper is pure, so the page can never show a value that did not ship.
const showcase = readFileSync(join(WEB, 'app', '(app)', 'admin', 'ux', 'page.tsx'), 'utf8');
const helper = readFileSync(join(WEB, 'lib', 'design-showcase.ts'), 'utf8');
check(!/api-client|useQuery|useMutation|fetch\(|axios|XMLHttpRequest|EventSource|WebSocket/.test(showcase), 'the showcase makes no request of its own');
check(/isPlatformAdmin/.test(showcase), 'the showcase is a Platform Admin\'s');
check(!/^import /m.test(helper) && !/Date\.now|new Date|fetch\(/.test(helper), 'lib/design-showcase.ts is pure (no import, no clock, no request)');
const statusSwatches = [...showcase.matchAll(/(info|success|warning|critical|pending|unknown): \{ text: 'text-status-\1', soft: 'bg-status-\1-soft', base: 'bg-status-\1-base' \}/g)].length;
check(statusSwatches === 6, 'the showcase draws all six statuses with their text, soft and base classes', String(statusSwatches));

// ── 2. Counts that may not rise ─────────────────────────────────────────────
const MEASURES = {
  hexLiterals: /#[0-9a-fA-F]{6}\b/g,
  amberClasses: /\b(?:bg|text|border|ring|from|to|via|fill|stroke|outline|divide|decoration|shadow|accent|caret)-amber-\d/g,
  yellowClasses: /\b(?:bg|text|border|ring|from|to|via|fill|stroke|outline|divide|decoration|shadow|accent|caret)-yellow-\d/g,
  orangeClasses: /\b(?:bg|text|border|ring|from|to|via|fill|stroke|outline|divide|decoration|shadow|accent|caret)-orange-\d/g,
  emeraldClasses: /\b(?:bg|text|border|ring|from|to|via|fill|stroke|outline|divide|decoration|shadow|accent|caret)-emerald-\d/g,
  // 0.100 (P0-3): the other palette hues that stood for a status (red critical, green healthy, blue/sky info, purple/indigo pending).
  otherStatusHueClasses: /\b(?:bg|text|border|ring|from|to|via|fill|stroke|outline|divide|decoration|shadow|accent|caret)-(?:red|rose|green|lime|sky|blue|purple|indigo|violet)-\d/g,
  textUnder12px: /\btext-\[(?:[0-9]|1[01])(?:\.\d+)?px\]/g,
  // window.confirm and the bare global confirm( (0.100: five of the thirteen were bare); never a method such as api.confirm(.
  windowConfirm: /(?<![\w.$])(?:window\.)?confirm\(/g,
  // 0.249 (ux.patching-reason-prompts): window.prompt, and the bare global prompt( — a reason is asked through
  // useConfirm({ reason }). Added at its ceiling of 0 after the last five were replaced; never a method such as ai.prompt(.
  windowPrompt: /(?<![\w.$])(?:window\.|globalThis\.|self\.)?prompt\(/g,
};
// The generated docs bundle is prose; the design system's own showcase names colours on purpose.
const SKIP = new Set(['lib/docs-content.generated.ts']);
function* files(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { if (name !== 'node_modules' && name !== '.next') yield* files(p); }
    else if (/\.(tsx?|jsx?|css)$/.test(name)) yield p;
  }
}
const counts = Object.fromEntries(Object.keys(MEASURES).map((k) => [k, 0]));
const byFile = {};
for (const sub of ['app', 'components', 'lib', 'hooks']) {
  for (const p of files(join(WEB, sub))) {
    const rel = relative(WEB, p);
    if (SKIP.has(rel)) continue;
    // globals.css documents each variable's hex in a comment; colours belong there.
    const text = rel === 'app/globals.css' ? '' : readFileSync(p, 'utf8');
    for (const [k, re] of Object.entries(MEASURES)) {
      const n = (text.match(re) ?? []).length;
      if (n) { counts[k] += n; (byFile[k] ??= {})[rel] = n; }
    }
  }
}

const ceil = JSON.parse(readFileSync(CEILINGS, 'utf8'));
if (process.argv.includes('--lower')) {
  const next = { ...ceil, ceilings: Object.fromEntries(Object.entries(ceil.ceilings).map(([k, c]) => [k, Math.min(c, counts[k])])) };
  writeFileSync(CEILINGS, `${JSON.stringify(next, null, 2)}\n`);
  console.log(`lowered: ${JSON.stringify(next.ceilings)}`);
  process.exit(0);
}
check(Object.keys(ceil.ceilings).sort().join() === Object.keys(MEASURES).sort().join(), 'design-drift.json has a ceiling for every measure');
const lower = [];
for (const [k, n] of Object.entries(counts)) {
  const c = ceil.ceilings[k];
  const top = Object.entries(byFile[k] ?? {}).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([f, x]) => `${f} ${x}`).join(', ');
  check(n <= c, `${k}: ${n}, at most ${c}`, `It rose. Use a token or a shared component instead. Most in: ${top}`);
  if (n < c) lower.push(`${k} ${c}→${n}`);
}
console.log(`  counts: ${Object.entries(counts).map(([k, n]) => `${k} ${n}`).join(', ')}`);
if (lower.length) console.log(`  below the ceiling (run with --lower to hold the gain): ${lower.join(', ')}`);

console.log(`${fail ? '\x1b[31m' : '\x1b[32m'}check-design-tokens: ${pass} passed, ${fail} failed\x1b[0m`);
if (fail) process.exit(1);
