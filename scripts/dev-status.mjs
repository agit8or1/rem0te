#!/usr/bin/env node
/**
 * Development status: validates docs/roadmap.json (the one authoritative
 * roadmap and feature inventory) and generates, deterministically, from it
 * alone:
 *
 *   ROADMAP.md                         the detailed roadmap, one row per item
 *   docs/dev-status.json               the figures, machine-readable
 *   docs/dev-status.svg                the progress card (light and dark in one file)
 *   README.md                          the block between the dev-status markers
 *   apps/web/lib/dev-status.generated.ts   the same figures for System status
 *
 *   node scripts/dev-status.mjs            write the files
 *   node scripts/dev-status.mjs --check    fail if any file is not what it would write (CI)
 *
 * The methodology is docs/development-status.md (schema 2, 0.107). In short:
 * three separate indicators, never combined into one figure.
 *
 *  - Development completion: how much is built. complete 100, substantial
 *    75, partial 50, early 25, not started 0. Being untested, unreviewed or
 *    unaccepted does not lower it.
 *  - Testing and validation: validated on a real machine (production or a
 *    lab run) 100, automated tests that CI runs 50, none 0.
 *  - Production readiness: in production use 100, proven in a lab 50,
 *    neither 0.
 *
 *  Each figure is the mean over the current release's items, where an item
 *  naming platforms counts as the mean of its current platforms. Items and
 *  platforms in `future` scope are listed but excluded, each with its
 *  reason. Percentages are rounded down.
 *
 * Claims are checked, not trusted: "automated" names test files that exist
 * and that CI runs; "validated" needs lab or production readiness and the
 * reverse; readiness needs the thing to be built. Nothing here reads a
 * clock: the date is the roadmap's `asOf` and the version is version.json's.
 */
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const SCHEMA = 2;
export const IMPLEMENTATION = ['complete', 'substantial', 'partial', 'early', 'not_started'];
export const IMPLEMENTATION_CREDIT = { complete: 100, substantial: 75, partial: 50, early: 25, not_started: 0 };
export const IMPLEMENTATION_LABEL = { complete: 'Complete', substantial: 'Substantially built', partial: 'Partly built', early: 'Early', not_started: 'Not started' };
export const IMPLEMENTATION_MEANING = {
  complete: 'Fully built. Untested, unreviewed or with minor or cosmetic bugs still counts as complete.',
  substantial: 'Built, with a real piece of functionality missing or a major defect.',
  partial: 'About half of it is built.',
  early: 'A first part is built.',
  not_started: 'Nothing of it is built. Placeholders and stubs count as not started.',
};
export const TESTING = ['validated', 'automated', 'none'];
export const TESTING_CREDIT = { validated: 100, automated: 50, none: 0 };
export const TESTING_LABEL = { validated: 'Validated', automated: 'Automated tests', none: 'Not tested' };
export const TESTING_MEANING = {
  validated: 'Proven on a real machine: in production use, or a recorded lab run.',
  automated: 'Covered by unit, API, simulation or browser tests that CI runs on every push. Never proven on a real machine.',
  none: 'No test exercises it.',
};
export const READINESS = ['production', 'lab', 'none'];
export const READINESS_CREDIT = { production: 100, lab: 50, none: 0 };
export const READINESS_LABEL = { production: 'In production', lab: 'Lab-proven', none: 'Not ready' };
export const READINESS_MEANING = {
  production: 'In production use, with evidence.',
  lab: 'Proven in a controlled lab run on a real machine, not yet in production use.',
  none: 'Neither in production use nor proven in a lab.',
};
export const PLATFORMS = ['windows', 'linux', 'macos'];
export const PLATFORM_LABEL = { windows: 'Windows agent', linux: 'Linux agent', macos: 'macOS agent' };
export const INDICATORS = [
  ['development', 'Development completion'], ['testing', 'Testing and validation'], ['readiness', 'Production readiness'],
];

const versionNum = (v) => String(v).split('.').map((n) => Number(n));
const versionLe = (a, b) => {
  const x = versionNum(a), y = versionNum(b);
  for (let i = 0; i < 3; i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return d < 0; }
  return true;
};

/** The grades of an item: one per platform it names, or its own. */
export function gradesOf(it) {
  return it.platforms ? Object.entries(it.platforms) : [['', it]];
}
const isFuture = (it, g) => it.scope === 'future' || g?.scope === 'future';

/**
 * Every problem with the roadmap, as sentences. An empty list is a valid
 * roadmap. `fileExists(path)` and `ciRuns(path)` answer for test files.
 */
export function validate(rm, { version, fileExists = () => true, ciRuns = () => true } = {}) {
  const errs = [];
  if (!rm || typeof rm !== 'object') return ['the roadmap is not an object'];
  if (rm.schema !== SCHEMA) errs.push(`schema must be ${SCHEMA}`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(rm.asOf ?? '')) errs.push('asOf must be a YYYY-MM-DD date');
  const areas = new Set();
  for (const a of rm.areas ?? []) {
    if (!/^[a-z0-9-]+$/.test(a.id ?? '')) errs.push(`area id ${JSON.stringify(a.id)} is not lower-case-with-dashes`);
    if (areas.has(a.id)) errs.push(`area ${a.id} is listed twice`);
    if (!a.title) errs.push(`area ${a.id} has no title`);
    areas.add(a.id);
  }
  if (!areas.size) errs.push('there are no areas');
  const ids = new Set(), used = new Set(), titles = new Set();
  if (!Array.isArray(rm.items) || !rm.items.length) errs.push('there are no items');
  for (const it of rm.items ?? []) {
    const at = `item ${it.id ?? '(no id)'}`;
    if (!/^[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(it.id ?? '')) errs.push(`${at}: id must be lower case, dots and dashes`);
    if (ids.has(it.id)) errs.push(`${at}: id is used twice`);
    ids.add(it.id);
    const t = String(it.title ?? '').trim().toLowerCase();
    if (titles.has(t)) errs.push(`${at}: another item has the same title (a feature is counted once)`);
    titles.add(t);
    if (!areas.has(it.area)) errs.push(`${at}: unknown area ${JSON.stringify(it.area)}`); else used.add(it.area);
    if (!it.title || it.title.length > 120) errs.push(`${at}: title missing or over 120 characters`);
    if (!it.docs || !fileExists(it.docs)) errs.push(`${at}: docs ${JSON.stringify(it.docs)} does not exist`);
    for (const old of ['status', 'evidence', 'reason']) if (it[old] !== undefined) errs.push(`${at}: "${old}" is schema 1; grade implementation, testing and readiness`);
    if (it.release !== undefined) {
      if (!/^\d+\.\d+(?:\.\d+)?$/.test(it.release)) errs.push(`${at}: release ${JSON.stringify(it.release)} is not a version`);
      else if (version && !versionLe(it.release, version)) errs.push(`${at}: release ${it.release} is after the current version ${version}`);
    }
    const scopeOk = (s, reason, w) => {
      if (s === undefined || s === 'current') return;
      if (s !== 'future') errs.push(`${w}: scope must be current or future, not ${JSON.stringify(s)}`);
      else if (typeof reason !== 'string' || reason.trim().length < 10) errs.push(`${w}: future scope needs a scopeReason`);
    };
    scopeOk(it.scope, it.scopeReason, at);
    const hasP = it.platforms !== undefined, hasS = it.implementation !== undefined;
    if (hasP === hasS) { errs.push(`${at}: grade either the item or its platforms, not ${hasP ? 'both' : 'neither'}`); continue; }
    if (hasP) {
      if (!Object.keys(it.platforms).length) errs.push(`${at}: platforms is empty`);
      for (const p of Object.keys(it.platforms)) if (!PLATFORMS.includes(p)) errs.push(`${at}: unknown platform ${JSON.stringify(p)}`);
      for (const k of ['testing', 'readiness', 'tests']) if (it[k] !== undefined) errs.push(`${at}: ${k} belongs on each platform`);
    }
    for (const [p, g] of gradesOf(it)) {
      const w = p ? `${at} on ${p}` : at;
      if (p) scopeOk(g.scope, g.scopeReason, w);
      if (!IMPLEMENTATION.includes(g.implementation)) { errs.push(`${w}: unknown implementation ${JSON.stringify(g.implementation)}`); continue; }
      if (!TESTING.includes(g.testing)) { errs.push(`${w}: unknown testing ${JSON.stringify(g.testing)}`); continue; }
      if (!READINESS.includes(g.readiness)) { errs.push(`${w}: unknown readiness ${JSON.stringify(g.readiness)}`); continue; }
      const tests = g.tests ?? [];
      if (!Array.isArray(tests)) { errs.push(`${w}: tests must be a list of files`); continue; }
      if (g.testing === 'automated' && !tests.length) errs.push(`${w}: automated testing must name its tests`);
      for (const f of tests) {
        if (!fileExists(f)) errs.push(`${w}: test ${f} does not exist`);
        else if (!ciRuns(f)) errs.push(`${w}: test ${f} is not run by CI (.github/workflows/ci.yml or scripts/run-e2e.sh)`);
      }
      if (g.testing === 'validated' && g.readiness === 'none') errs.push(`${w}: validated means proven in production or a lab; set readiness to production or lab`);
      if (g.readiness !== 'none' && g.testing !== 'validated') errs.push(`${w}: ${g.readiness} readiness is evidence from a real machine, so testing is validated`);
      if (g.implementation === 'not_started' && (g.testing !== 'none' || g.readiness !== 'none' || tests.length)) errs.push(`${w}: nothing is built, so nothing is tested or ready`);
      if (g.readiness !== 'none' && IMPLEMENTATION_CREDIT[g.implementation] < 75) errs.push(`${w}: ${g.readiness} readiness needs at least a substantial build`);
    }
  }
  for (const a of areas) if (!used.has(a)) errs.push(`area ${a} has no items`);
  return errs;
}

const floor = (n) => Math.floor(n + 1e-9);
const pct = (sum, n) => (n ? floor(sum / n) : 0);
const zero = (list) => Object.fromEntries(list.map((k) => [k, 0]));

/** One item's credit on each indicator: the mean over its current platforms, or null when it is future. */
export function itemCredit(it) {
  if (it.scope === 'future') return null;
  const gs = gradesOf(it).filter(([, g]) => !isFuture(it, g)).map(([, g]) => g);
  if (!gs.length) return null;
  const mean = (f) => gs.reduce((s, g) => s + f(g), 0) / gs.length;
  return {
    development: mean((g) => IMPLEMENTATION_CREDIT[g.implementation]),
    testing: mean((g) => TESTING_CREDIT[g.testing]),
    readiness: mean((g) => READINESS_CREDIT[g.readiness]),
  };
}

function figures(credits) {
  const n = credits.length;
  const out = { items: n };
  for (const [k] of INDICATORS) out[k] = pct(credits.reduce((s, c) => s + c[k], 0), n);
  return out;
}

export function calculate(rm, version) {
  const items = rm.items.map((it) => {
    const c = itemCredit(it);
    return { id: it.id, area: it.area, scope: c ? 'current' : 'future', ...(c ? Object.fromEntries(Object.entries(c).map(([k, v]) => [k, Math.round(v * 10) / 10])) : {}) };
  });
  const current = rm.items.map((it) => itemCredit(it)).filter(Boolean);
  const levels = { implementation: zero(IMPLEMENTATION), testing: zero(TESTING), readiness: zero(READINESS) };
  let grades = 0;
  for (const it of rm.items) for (const [, g] of gradesOf(it)) {
    if (isFuture(it, g)) continue;
    grades++;
    levels.implementation[g.implementation]++; levels.testing[g.testing]++; levels.readiness[g.readiness]++;
  }
  const builtUntested = [], incomplete = [];
  for (const it of rm.items) for (const [p, g] of gradesOf(it)) {
    if (isFuture(it, g)) continue;
    const name = p ? `${it.id} (${p})` : it.id;
    if (IMPLEMENTATION_CREDIT[g.implementation] >= 75 && g.testing !== 'validated') builtUntested.push(name);
    if (g.implementation !== 'complete') incomplete.push(name);
  }
  const future = [];
  for (const it of rm.items) for (const [p, g] of gradesOf(it)) {
    if (!isFuture(it, g)) continue;
    future.push({ id: p ? `${it.id} (${p})` : it.id, reason: (it.scope === 'future' ? it.scopeReason : g.scopeReason) ?? '' });
  }
  const areas = rm.areas.map((a) => {
    const cs = rm.items.filter((i) => i.area === a.id).map(itemCredit).filter(Boolean);
    return { id: a.id, title: a.title, ...figures(cs) };
  });
  const platforms = PLATFORMS.map((p) => {
    const cs = [];
    for (const it of rm.items) { const g = it.platforms?.[p]; if (g && !isFuture(it, g)) cs.push({ development: IMPLEMENTATION_CREDIT[g.implementation], testing: TESTING_CREDIT[g.testing], readiness: READINESS_CREDIT[g.readiness] }); }
    return { id: p, title: PLATFORM_LABEL[p], ...figures(cs) };
  });
  return {
    schema: SCHEMA,
    version,
    asOf: rm.asOf,
    unit: 'roadmap item in the current release',
    rule: 'Three separate indicators, each the mean credit over the current release\'s items (an item on several platforms is the mean of its current platforms); future items and platforms are excluded. Development: complete 100, substantial 75, partial 50, early 25, not started 0. Testing: validated 100, automated 50, none 0. Readiness: production 100, lab 50, none 0. Rounded down. docs/development-status.md.',
    overall: figures(current),
    tracked: rm.items.length,
    futureItems: rm.items.length - current.length,
    grades,
    levels,
    builtUntested,
    incomplete,
    future,
    platforms,
    areas,
    items,
  };
}

// ── The card ────────────────────────────────────────────────────────────────
// Hex lives only here, in the generated SVG; values are docs/ux/design-tokens.json's.
const LIGHT = { bg: '#FFFFFF', border: '#D8E0EA', text: '#172033', muted: '#5B6B82', track: '#EEF2F7', development: '#16A34A', testing: '#7C3AED', readiness: '#0284C7' };
const DARK = { bg: '#152033', border: '#2A3A52', text: '#E2E8F0', muted: '#94A3B8', track: '#1C2A40', development: '#4ADE80', testing: '#A78BFA', readiness: '#38BDF8' };
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const r1 = (n) => Math.round(n * 10) / 10;
const SUB = {
  development: (st) => `${st.levels.implementation.complete} of ${st.grades} built in full`,
  testing: (st) => `${st.levels.testing.validated} validated on a real machine, ${st.levels.testing.automated} by automated tests only`,
  readiness: (st) => `${st.levels.readiness.production} in production, ${st.levels.readiness.lab} lab-proven`,
};

export function svg(st) {
  const W = 880, pad = 24, barW = W - 2 * pad;
  const css = (t) => [`.bg{fill:${t.bg};stroke:${t.border}}`, `.t{fill:${t.text}}`, `.m{fill:${t.muted}}`, `.k{fill:${t.track}}`, ...INDICATORS.map(([k]) => `.f-${k}{fill:${t[k]}}`)].join('');
  const out = [];
  out.push(`<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="H" viewBox="0 0 ${W} H" role="img" aria-labelledby="title desc">`);
  const summary = `Rem0te ${st.version}, current release (${st.overall.items} items; ${st.futureItems} future items excluded): `
    + INDICATORS.map(([k, l]) => `${l} ${st.overall[k]}%`).join(', ') + '.';
  out.push(`<title id="title">Rem0te development status</title><desc id="desc">${esc(summary)}</desc>`);
  out.push(`<style>text{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}${css(LIGHT)}@media (prefers-color-scheme:dark){${css(DARK)}}</style>`);
  out.push(`<rect class="bg" x="0.5" y="0.5" width="${W - 1}" height="H1" rx="8"/>`);
  let y = 38;
  out.push(`<text class="t" x="${pad}" y="${y}" font-size="18" font-weight="600">Development status</text>`);
  out.push(`<text class="m" x="${W - pad}" y="${y}" font-size="13" text-anchor="end">v${esc(st.version)} · roadmap as of ${esc(st.asOf)}</text>`);
  y += 20;
  out.push(`<text class="m" x="${pad}" y="${y}" font-size="13">Current release: ${st.overall.items} items. ${st.futureItems} future items are listed in the roadmap and not counted.</text>`);
  y += 18;
  for (const [k, label] of INDICATORS) {
    y += 32;
    out.push(`<text class="t" x="${pad}" y="${y}" font-size="15" font-weight="600">${esc(label)}</text>`);
    out.push(`<text class="t" x="${W - pad}" y="${y}" font-size="22" font-weight="700" text-anchor="end">${st.overall[k]}%</text>`);
    y += 10;
    out.push(`<rect class="k" x="${pad}" y="${y}" width="${barW}" height="12" rx="3"/>`);
    if (st.overall[k]) out.push(`<rect class="f-${k}" x="${pad}" y="${y}" width="${r1((barW * st.overall[k]) / 100)}" height="12" rx="3"/>`);
    y += 28;
    out.push(`<text class="m" x="${pad}" y="${y}" font-size="12">${esc(SUB[k](st))}</text>`);
  }
  y += 34;
  const colX = [pad, pad + 300, pad + 300 + 175, pad + 300 + 350];
  const head = (title) => {
    out.push(`<text class="m" x="${colX[0]}" y="${y}" font-size="12" font-weight="600" letter-spacing="0.5">${esc(title.toUpperCase())}</text>`);
    ['Development', 'Testing', 'Readiness'].forEach((h, i) => out.push(`<text class="m" x="${colX[i + 1]}" y="${y}" font-size="12" font-weight="600">${h}</text>`));
    y += 22;
  };
  const row = (r) => {
    out.push(`<text class="t" x="${colX[0]}" y="${y}" font-size="13">${esc(r.title)} <tspan class="m" font-size="12">(${r.items})</tspan></text>`);
    INDICATORS.forEach(([k], i) => {
      const bw = 110, x0 = colX[i + 1];
      out.push(`<rect class="k" x="${x0}" y="${y - 9}" width="${bw}" height="8" rx="2"/>`);
      if (r[k]) out.push(`<rect class="f-${k}" x="${x0}" y="${y - 9}" width="${r1((bw * r[k]) / 100)}" height="8" rx="2"/>`);
      out.push(`<text class="m" x="${x0 + bw + 8}" y="${y}" font-size="12">${r[k]}%</text>`);
    });
    y += 22;
  };
  head('Platforms (current item × platform)');
  for (const p of st.platforms) row(p);
  y += 14;
  head('Feature areas (current items)');
  for (const a of st.areas) row(a);
  y += 4;
  out.push(`<text class="m" x="${pad}" y="${y}" font-size="12">Development counts what is built. Testing and readiness count only evidence. The three are never combined.</text>`);
  y += 20;
  return out.join('\n').replace(/height="H1"/, `height="${y - 1}"`).replace(/"0 0 (\d+) H"/, `"0 0 $1 ${y}"`).replace(/height="H"/, `height="${y}"`) + '\n</svg>\n';
}

// ── ROADMAP.md ──────────────────────────────────────────────────────────────
const cell = (s) => String(s ?? '').replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\n/g, ' ');
const gradeText = (it, g) => (g ? (isFuture(it, g) ? 'Future' : `${IMPLEMENTATION_LABEL[g.implementation]} · ${TESTING_LABEL[g.testing]} · ${READINESS_LABEL[g.readiness]}`) : '—');

export function roadmapMd(rm, st) {
  const L = [];
  L.push('# Rem0te roadmap', '');
  L.push('<!-- Generated by scripts/dev-status.mjs from docs/roadmap.json. Edit that file, never this one. -->', '');
  L.push(`Version ${st.version}, roadmap as of ${st.asOf}. The current release has **${st.overall.items} items**; ${st.futureItems} future items are listed below and not counted.`, '');
  L.push('| Indicator | Current release | What it counts |', '|---|---|---|');
  L.push(`| **Development completion** | **${st.overall.development}%** | How much is built. ${SUB.development(st)}. |`);
  L.push(`| **Testing and validation** | **${st.overall.testing}%** | Evidence that it works. ${SUB.testing(st)}. |`);
  L.push(`| **Production readiness** | **${st.overall.readiness}%** | Use on real machines. ${SUB.readiness(st)}. |`);
  L.push('', '<img src="docs/dev-status.svg" alt="Development status: development, testing and readiness by platform and feature area">', '');
  L.push('The figures are also in [docs/dev-status.json](docs/dev-status.json) and on *Admin → System status* in the console. The methodology is [docs/development-status.md](docs/development-status.md).', '');
  L.push('## How an item is graded', '');
  L.push('Each item, or each platform of an item, is graded three times, separately:', '');
  L.push('| Implementation | Credit | Meaning |', '|---|---|---|');
  for (const k of IMPLEMENTATION) L.push(`| ${IMPLEMENTATION_LABEL[k]} | ${IMPLEMENTATION_CREDIT[k]}% | ${IMPLEMENTATION_MEANING[k]} |`);
  L.push('', '| Testing | Credit | Meaning |', '|---|---|---|');
  for (const k of TESTING) L.push(`| ${TESTING_LABEL[k]} | ${TESTING_CREDIT[k]}% | ${TESTING_MEANING[k]} |`);
  L.push('', '| Readiness | Credit | Meaning |', '|---|---|---|');
  for (const k of READINESS) L.push(`| ${READINESS_LABEL[k]} | ${READINESS_CREDIT[k]}% | ${READINESS_MEANING[k]} |`);
  L.push('');
  L.push('- **Each indicator is the mean credit over the current release\'s items.** An item on several platforms counts once, as the mean of its current platforms. Rounded down.');
  L.push('- **Future items and platforms are excluded**, each with its reason, so adding long-term work does not lower the current figures. Moving an item to the future is a roadmap change named in the changelog, like any other.');
  L.push('- **Claims are checked.** *Automated tests* must name test files that exist and that CI runs. *Validated* needs production or lab readiness, and the reverse. An item is never removed.');
  L.push('', '## By platform', '', 'Each current (item, platform) pair counts once for that platform.', '');
  L.push('| Platform | Pairs | Development | Testing | Readiness |', '|---|---|---|---|---|');
  for (const p of st.platforms) L.push(`| ${p.title} | ${p.items} | ${p.development}% | ${p.testing}% | ${p.readiness}% |`);
  L.push('', '## By feature area', '', '| Area | Items | Development | Testing | Readiness |', '|---|---|---|---|---|');
  for (const a of st.areas) L.push(`| [${a.title}](#${a.id}) | ${a.items} | ${a.development}% | ${a.testing}% | ${a.readiness}% |`);
  L.push('', '## Built, awaiting validation', '', `Built (at least substantially) but not yet proven on a real machine: ${st.builtUntested.length}.`, '');
  L.push(st.builtUntested.length ? st.builtUntested.map((x) => `\`${x}\``).join(', ') : 'None.');
  L.push('', '## Not yet complete', '', `Current items or platforms not built in full: ${st.incomplete.length}.`, '');
  L.push(st.incomplete.length ? st.incomplete.map((x) => `\`${x}\``).join(', ') : 'None.');
  L.push('', '## Future (excluded from the figures)', '');
  L.push('| Item | Why it is not in the current release |', '|---|---|');
  for (const f of st.future) L.push(`| \`${f.id}\` | ${cell(f.reason)} |`);
  const byId = new Map(st.items.map((i) => [i.id, i]));
  for (const a of rm.areas) {
    const area = st.areas.find((x) => x.id === a.id);
    L.push('', `<a id="${a.id}"></a>`, `## ${a.title}`, '', `Development ${area.development}%, testing ${area.testing}%, readiness ${area.readiness}% over ${area.items} current items.`, '');
    L.push('| Item | Development | Windows | Linux | macOS | Evidence and notes |', '|---|---|---|---|---|---|');
    for (const it of rm.items.filter((i) => i.area === a.id)) {
      const p = it.platforms, c = byId.get(it.id);
      const notes = [];
      if (!p && it.scope !== 'future') notes.push(`${gradeText(it, it)}.`);
      if (it.scope === 'future') notes.push(`Future: ${it.scopeReason}`);
      for (const k of ['note', 'blockedBy']) if (it[k]) notes.push(k === 'blockedBy' ? `Blocked: ${it[k]}` : it[k]);
      if (p) for (const pl of PLATFORMS) {
        const g = p[pl]; if (!g) continue;
        const who = PLATFORM_LABEL[pl].replace(' agent', '');
        if (g.scope === 'future') notes.push(`${who}: future. ${g.scopeReason}`);
        for (const k of ['note', 'blockedBy']) if (g[k]) notes.push(`${who}: ${k === 'blockedBy' ? `blocked: ${g[k]}` : g[k]}`);
      }
      if (it.release) notes.push(`Since ${it.release}.`);
      const title = `[${cell(it.title)}](${it.docs})`;
      const plat = (pl) => (p ? cell(gradeText(it, p[pl])) : '—');
      const dev = c.scope === 'future' ? 'Future' : `**${c.development}%**`;
      L.push(`| ${title} | ${dev} | ${plat('windows')} | ${plat('linux')} | ${plat('macos')} | ${cell(notes.join(' '))} |`);
    }
  }
  return L.join('\n') + '\n';
}

// ── README block ────────────────────────────────────────────────────────────
export const README_START = '<!-- dev-status:start (generated by scripts/dev-status.mjs; do not edit) -->';
export const README_END = '<!-- dev-status:end -->';
export function readmeBlock(st) {
  const line = INDICATORS.map(([k, l]) => `${l} ${st.overall[k]}%`).join(', ');
  return [
    README_START,
    `<a href="ROADMAP.md"><img src="docs/dev-status.svg" alt="${esc(`Development status: ${line}`)}" width="880"></a>`,
    '',
    `**Development ${st.overall.development}%** · **Testing ${st.overall.testing}%** · **Production readiness ${st.overall.readiness}%** (current release, ${st.overall.items} items; ${st.futureItems} future items not counted) · [Roadmap](ROADMAP.md) · [How it is measured](docs/development-status.md)`,
    README_END,
  ].join('\n');
}
export function withReadme(readme, st) {
  const a = readme.indexOf(README_START), b = readme.indexOf(README_END);
  if (a < 0 || b < a) throw new Error('README.md has no dev-status markers');
  return readme.slice(0, a) + readmeBlock(st) + readme.slice(b + README_END.length);
}

// ── The console copy ────────────────────────────────────────────────────────
export function webTs(st) {
  const data = {
    version: st.version, asOf: st.asOf, overall: st.overall, futureItems: st.futureItems, grades: st.grades, levels: st.levels,
    platforms: st.platforms, areas: st.areas,
  };
  return [
    '// Generated by scripts/dev-status.mjs from docs/roadmap.json. Do not edit.',
    '// The development figures System status shows; the same numbers as docs/dev-status.json.',
    '',
    `export const DEV_INDICATORS = ${JSON.stringify(INDICATORS)} as const;`,
    'export type DevIndicator = (typeof DEV_INDICATORS)[number][0];',
    `export const DEV_STATUS = ${JSON.stringify(data, null, 2)} as const;`,
    '',
  ].join('\n');
}

// ── CLI ─────────────────────────────────────────────────────────────────────
/** Whether CI runs a test file: named in ci.yml or run-e2e.sh, or in run-e2e.sh's `for t in …` list of e2e suites. */
export function ciRunner(ciYml, runE2e) {
  const loops = runE2e.split('\n').filter((l) => /^\s*for t in /.test(l)).map((l) => l.replace(/;\s*do.*$/, ''));
  return (p) => {
    const base = p.split('/').pop();
    if (ciYml.includes(base) || runE2e.includes(base)) return true;
    const m = base.match(/^e2e-(.+)\.mjs$/);
    return !!m && loops.some((l) => l.split(/\s+/).includes(m[1]));
  };
}

export function build(root) {
  const read = (p) => readFileSync(join(root, p), 'utf8');
  const rm = JSON.parse(read('docs/roadmap.json'));
  const version = JSON.parse(read('version.json')).version;
  const errs = validate(rm, {
    version,
    fileExists: (p) => !/(^|\/)\.\.(\/|$)/.test(p) && existsSync(join(root, p)),
    ciRuns: ciRunner(read('.github/workflows/ci.yml'), read('scripts/run-e2e.sh')),
  });
  if (errs.length) return { errs };
  const st = calculate(rm, version);
  return {
    errs,
    files: {
      'ROADMAP.md': roadmapMd(rm, st),
      'docs/dev-status.json': JSON.stringify(st, null, 2) + '\n',
      'docs/dev-status.svg': svg(st),
      'README.md': withReadme(read('README.md'), st),
      'apps/web/lib/dev-status.generated.ts': webTs(st),
    },
  };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const check = process.argv.includes('--check');
  const { errs, files } = build(root);
  if (errs.length) { console.error(`docs/roadmap.json is not valid:\n${errs.map((e) => `  ✗ ${e}`).join('\n')}`); process.exit(1); }
  const stale = [];
  for (const [p, body] of Object.entries(files)) {
    const cur = existsSync(join(root, p)) ? readFileSync(join(root, p), 'utf8') : null;
    if (cur === body) continue;
    if (check) stale.push(p); else writeFileSync(join(root, p), body);
  }
  if (check && stale.length) {
    console.error(`dev-status: out of date — run node scripts/dev-status.mjs and commit:\n${stale.map((p) => `  ✗ ${p}`).join('\n')}`);
    process.exit(1);
  }
  const st = JSON.parse(files['docs/dev-status.json']);
  console.log(`dev-status: development ${st.overall.development}%, testing ${st.overall.testing}%, readiness ${st.overall.readiness}% (${st.overall.items} current items, ${st.futureItems} future)${check ? '; generated files current' : ''}`);
}
