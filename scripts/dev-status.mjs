#!/usr/bin/env node
/**
 * Development status: validates docs/roadmap.json (the one authoritative
 * roadmap) and generates, deterministically, from it alone:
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
 * The rules, which ROADMAP.md repeats under "How an item is graded":
 *
 *  - The unit is the roadmap item. Completion is items verified complete
 *    divided by every tracked item, deferred and planned included. Commits,
 *    lines and releases count for nothing.
 *  - An item that names platforms is complete only when it is complete on
 *    every one of them. Working on one platform makes it partial, never
 *    complete.
 *  - Complete needs evidence from a real machine: production use, or a
 *    controlled lab run (docs/readiness.md's levels). Simulation, API, pwsh
 *    and unit evidence can only reach "awaiting verification".
 *  - Platform figures count (item, platform) pairs for that platform only,
 *    and are kept apart from the feature figures.
 *  - Percentages are rounded down.
 *
 * No clock is read: the date is the roadmap's `asOf` and the version is
 * version.json's, so the same inputs always give the same bytes.
 */
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const STATUSES = ['complete', 'operational', 'awaiting_verification', 'in_progress', 'partial', 'blocked', 'planned', 'deferred'];
export const STATUS_LABEL = {
  complete: 'Complete', operational: 'Operational', awaiting_verification: 'Awaiting verification', in_progress: 'In progress',
  partial: 'Partial', blocked: 'Blocked', planned: 'Planned', deferred: 'Deferred',
};
export const STATUS_MEANING = {
  complete: 'Built and verified on a real machine: in production use, or a controlled lab run.',
  operational: 'In production use, but not every part of it has been proven.',
  awaiting_verification: 'Built and tested in simulation, against the API or in unit tests; never proven on a real machine.',
  in_progress: 'Being built now.',
  partial: 'Part of it is built, or it works on some of its platforms only.',
  blocked: 'Cannot move until something outside this project changes.',
  planned: 'Not started.',
  deferred: 'Deliberately postponed, with the reason recorded.',
};
/** Strongest first; docs/readiness.md, with Fleet renamed Production. */
export const EVIDENCE = ['production', 'lab', 'runner', 'sim', 'pwsh', 'api', 'unit', 'none'];
export const EVIDENCE_LABEL = { production: 'Production', lab: 'Lab', runner: 'CI runner', sim: 'Simulation', pwsh: 'PowerShell 7', api: 'API', unit: 'Unit', none: 'None' };
export const PLATFORMS = ['windows', 'linux', 'macos'];
export const PLATFORM_LABEL = { windows: 'Windows agent', linux: 'Linux agent', macos: 'macOS agent' };
const VERIFIED = new Set(['production', 'lab']);
const BUILT_UNVERIFIED = new Set(['lab', 'runner', 'sim', 'pwsh', 'api', 'unit']);

const RANK = { complete: 7, operational: 6, awaiting_verification: 5, in_progress: 4, partial: 3, blocked: 2, planned: 1, deferred: 0 };

const versionNum = (v) => String(v).split('.').map((n) => Number(n));
const versionLe = (a, b) => {
  const x = versionNum(a), y = versionNum(b);
  for (let i = 0; i < 3; i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return d < 0; }
  return true;
};

/** Every problem with the roadmap, as sentences. An empty list is a valid roadmap. */
export function validate(rm, { version, fileExists = () => true } = {}) {
  const errs = [];
  if (!rm || typeof rm !== 'object') return ['the roadmap is not an object'];
  if (rm.schema !== 1) errs.push('schema must be 1');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(rm.asOf ?? '')) errs.push('asOf must be a YYYY-MM-DD date');
  const areas = new Set();
  for (const a of rm.areas ?? []) {
    if (!/^[a-z0-9-]+$/.test(a.id ?? '')) errs.push(`area id ${JSON.stringify(a.id)} is not lower-case-with-dashes`);
    if (areas.has(a.id)) errs.push(`area ${a.id} is listed twice`);
    if (!a.title) errs.push(`area ${a.id} has no title`);
    areas.add(a.id);
  }
  if (!areas.size) errs.push('there are no areas');
  const ids = new Set();
  const used = new Set();
  if (!Array.isArray(rm.items) || !rm.items.length) errs.push('there are no items');
  for (const it of rm.items ?? []) {
    const at = `item ${it.id ?? '(no id)'}`;
    if (!/^[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(it.id ?? '')) errs.push(`${at}: id must be lower case, dots and dashes`);
    if (ids.has(it.id)) errs.push(`${at}: id is used twice`);
    ids.add(it.id);
    if (!areas.has(it.area)) errs.push(`${at}: unknown area ${JSON.stringify(it.area)}`); else used.add(it.area);
    if (!it.title || it.title.length > 120) errs.push(`${at}: title missing or over 120 characters`);
    if (!it.docs || !fileExists(it.docs)) errs.push(`${at}: docs ${JSON.stringify(it.docs)} does not exist`);
    if (it.release !== undefined) {
      if (!/^\d+\.\d+(?:\.\d+)?$/.test(it.release)) errs.push(`${at}: release ${JSON.stringify(it.release)} is not a version`);
      else if (version && !versionLe(it.release, version)) errs.push(`${at}: release ${it.release} is after the current version ${version}`);
    }
    const hasP = it.platforms !== undefined, hasS = it.status !== undefined;
    if (hasP === hasS) { errs.push(`${at}: give either a status or platforms, not ${hasP ? 'both' : 'neither'}`); continue; }
    const grades = hasP ? Object.entries(it.platforms) : [['', it]];
    if (hasP) {
      if (!grades.length) errs.push(`${at}: platforms is empty`);
      for (const [p] of grades) if (!PLATFORMS.includes(p)) errs.push(`${at}: unknown platform ${JSON.stringify(p)}`);
      for (const k of ['evidence', 'reason', 'blockedBy']) if (it[k] !== undefined) errs.push(`${at}: ${k} belongs on each platform`);
    }
    for (const [p, g] of grades) {
      const w = p ? `${at} on ${p}` : at;
      if (!STATUSES.includes(g.status)) { errs.push(`${w}: unknown status ${JSON.stringify(g.status)}`); continue; }
      if (!EVIDENCE.includes(g.evidence)) { errs.push(`${w}: unknown evidence ${JSON.stringify(g.evidence)}`); continue; }
      if (g.status === 'complete' && !VERIFIED.has(g.evidence)) errs.push(`${w}: complete needs production or lab evidence, not ${g.evidence}`);
      if (g.status === 'operational' && g.evidence !== 'production') errs.push(`${w}: operational means in production use; evidence must be production`);
      if (g.status === 'awaiting_verification' && !BUILT_UNVERIFIED.has(g.evidence)) errs.push(`${w}: awaiting verification needs evidence that it was built (lab down to unit), not ${g.evidence}`);
      if (g.status === 'planned' && g.evidence !== 'none') errs.push(`${w}: a planned item has no evidence`);
      if (g.status === 'blocked' && !g.blockedBy) errs.push(`${w}: blocked needs blockedBy`);
      if (g.status === 'deferred' && !g.reason) errs.push(`${w}: deferred needs a reason`);
    }
  }
  for (const a of areas) if (!used.has(a)) errs.push(`area ${a} has no items`);
  return errs;
}

/** One status for an item: all its platforms' weakest, except that a platform done and another not is partial. */
export function rollUp(it) {
  if (!it.platforms) return it.status;
  const s = Object.values(it.platforms).map((g) => g.status);
  if (s.every((x) => x === s[0])) return s[0];
  if (s.includes('blocked')) return 'blocked';
  if (s.some((x) => RANK[x] >= RANK.operational)) return 'partial';
  return s.reduce((a, b) => (RANK[b] < RANK[a] ? b : a));
}

const pct = (n, d) => (d ? Math.floor((100 * n) / d) : 0);
const zero = () => Object.fromEntries(STATUSES.map((s) => [s, 0]));

export function calculate(rm, version) {
  const counts = zero();
  const items = rm.items.map((it) => {
    const status = rollUp(it);
    counts[status]++;
    return { id: it.id, area: it.area, status };
  });
  const total = items.length;
  const areas = rm.areas.map((a) => {
    const mine = items.filter((i) => i.area === a.id);
    const c = zero(); for (const i of mine) c[i.status]++;
    return { id: a.id, title: a.title, complete: c.complete, total: mine.length, percent: pct(c.complete, mine.length), counts: c };
  });
  const platforms = PLATFORMS.map((p) => {
    const c = zero(); let n = 0;
    for (const it of rm.items) { const g = it.platforms?.[p]; if (g) { c[g.status]++; n++; } }
    return { id: p, title: PLATFORM_LABEL[p], complete: c.complete, total: n, percent: pct(c.complete, n), counts: c };
  });
  return {
    schema: 1,
    version,
    asOf: rm.asOf,
    unit: 'roadmap item',
    rule: 'Completion = items verified complete / all tracked items. An item naming platforms is complete only when complete on every one. Percentages are rounded down.',
    overall: { complete: counts.complete, total, percent: pct(counts.complete, total) },
    counts,
    platforms,
    areas,
    items,
  };
}

// ── The card ────────────────────────────────────────────────────────────────
// Hex lives only here, in the generated SVG; values are docs/ux/design-tokens.json's.
const LIGHT = {
  bg: '#FFFFFF', border: '#D8E0EA', text: '#172033', muted: '#5B6B82', track: '#EEF2F7',
  complete: '#16A34A', operational: '#0D9488', awaiting_verification: '#7C3AED', in_progress: '#0284C7',
  partial: '#D97706', blocked: '#DC2626', planned: '#8A9BB0', deferred: '#D8E0EA',
};
const DARK = {
  bg: '#152033', border: '#2A3A52', text: '#E2E8F0', muted: '#94A3B8', track: '#1C2A40',
  complete: '#4ADE80', operational: '#2DD4BF', awaiting_verification: '#A78BFA', in_progress: '#38BDF8',
  partial: '#FBBF24', blocked: '#F87171', planned: '#56677F', deferred: '#2A3A52',
};
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const r1 = (n) => Math.round(n * 10) / 10;

export function svg(st) {
  const W = 880, pad = 24, barW = W - 2 * pad;
  const css = (t) => [
    `.bg{fill:${t.bg};stroke:${t.border}}`, `.t{fill:${t.text}}`, `.m{fill:${t.muted}}`, `.k{fill:${t.track}}`,
    ...STATUSES.map((s) => `.s-${s}{fill:${t[s]}}`),
  ].join('');
  const out = [];
  out.push(`<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="H" viewBox="0 0 ${W} H" role="img" aria-labelledby="title desc">`);
  const summary = `Rem0te ${st.version}: ${st.overall.percent}% complete, ${st.overall.complete} of ${st.overall.total} roadmap items verified complete. `
    + STATUSES.map((s) => `${STATUS_LABEL[s]} ${st.counts[s]}`).join(', ') + '. '
    + st.platforms.map((p) => `${p.title} ${p.complete} of ${p.total}`).join(', ') + '.';
  out.push(`<title id="title">Rem0te development status</title><desc id="desc">${esc(summary)}</desc>`);
  out.push(`<style>text{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}${css(LIGHT)}@media (prefers-color-scheme:dark){${css(DARK)}}</style>`);
  out.push(`<rect class="bg" x="0.5" y="0.5" width="${W - 1}" height="H1" rx="8"/>`);
  let y = 38;
  out.push(`<text class="t" x="${pad}" y="${y}" font-size="18" font-weight="600">Development status</text>`);
  out.push(`<text class="m" x="${W - pad}" y="${y}" font-size="13" text-anchor="end">v${esc(st.version)} · roadmap as of ${esc(st.asOf)}</text>`);
  y += 40;
  out.push(`<text class="t" x="${pad}" y="${y}" font-size="30" font-weight="700">${st.overall.percent}%</text>`);
  out.push(`<text class="m" x="${pad + 78}" y="${y - 2}" font-size="14">${st.overall.complete} of ${st.overall.total} roadmap items verified complete</text>`);
  y += 16;
  out.push(`<rect class="k" x="${pad}" y="${y}" width="${barW}" height="14" rx="3"/>`);
  let x = pad;
  for (const s of STATUSES) {
    const n = st.counts[s]; if (!n) continue;
    const w = r1((barW * n) / st.overall.total);
    out.push(`<rect class="s-${s}" x="${r1(x)}" y="${y}" width="${w}" height="14"><title>${esc(STATUS_LABEL[s])}: ${n}</title></rect>`);
    x += w;
  }
  y += 36;
  const colW = barW / 4;
  STATUSES.forEach((s, i) => {
    const cx = pad + (i % 4) * colW, cy = y + Math.floor(i / 4) * 22;
    out.push(`<rect class="s-${s}" x="${cx}" y="${cy - 10}" width="10" height="10" rx="2"/>`);
    out.push(`<text class="t" x="${cx + 16}" y="${cy}" font-size="13">${esc(STATUS_LABEL[s])} <tspan font-weight="600">${st.counts[s]}</tspan></text>`);
  });
  y += 2 * 22 + 18;
  const rows = (title, list, x0, y0, w) => {
    out.push(`<text class="m" x="${x0}" y="${y0}" font-size="12" font-weight="600" letter-spacing="0.5">${esc(title.toUpperCase())}</text>`);
    let yy = y0 + 24;
    const labelW = 190, figW = 92, bw = w - labelW - figW;
    for (const r of list) {
      out.push(`<text class="t" x="${x0}" y="${yy}" font-size="13">${esc(r.title)}</text>`);
      out.push(`<rect class="k" x="${x0 + labelW}" y="${yy - 9}" width="${bw}" height="8" rx="2"/>`);
      if (r.complete) out.push(`<rect class="s-complete" x="${x0 + labelW}" y="${yy - 9}" width="${r1((bw * r.complete) / r.total)}" height="8" rx="2"/>`);
      out.push(`<text class="m" x="${x0 + w}" y="${yy}" font-size="12" text-anchor="end">${r.complete}/${r.total} · ${r.percent}%</text>`);
      yy += 22;
    }
    return yy;
  };
  const half = (barW - 32) / 2;
  const yl = rows('Platforms (item × platform)', st.platforms, pad, y, half);
  const yr = rows('Feature areas (items)', st.areas, pad + half + 32, y, half);
  y = Math.max(yl, yr) + 4;
  out.push(`<text class="m" x="${pad}" y="${y}" font-size="12">Complete means verified in production or a lab run on a real machine. An item is complete only on every platform it names.</text>`);
  y += 20;
  return out.join('\n').replace(/height="H1"/, `height="${y - 1}"`).replace(/"0 0 (\d+) H"/, `"0 0 $1 ${y}"`).replace(/height="H"/, `height="${y}"`) + '\n</svg>\n';
}

// ── ROADMAP.md ──────────────────────────────────────────────────────────────
const cell = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
const grade = (g) => (g ? `${STATUS_LABEL[g.status]} (${EVIDENCE_LABEL[g.evidence]})` : '—');

export function roadmapMd(rm, st) {
  const L = [];
  L.push('# Rem0te roadmap', '');
  L.push('<!-- Generated by scripts/dev-status.mjs from docs/roadmap.json. Edit that file, never this one. -->', '');
  L.push(`Version ${st.version}, roadmap as of ${st.asOf}. **${st.overall.percent}% complete: ${st.overall.complete} of ${st.overall.total} items verified complete.**`, '');
  L.push('<img src="docs/dev-status.svg" alt="Development status: progress by status, platform and feature area">', '');
  L.push('The figures are also in [docs/dev-status.json](docs/dev-status.json) and on *Admin → System status* in the console.', '');
  L.push('| Status | Items | Meaning |', '|---|---|---|');
  for (const s of STATUSES) L.push(`| ${STATUS_LABEL[s]} | ${st.counts[s]} | ${STATUS_MEANING[s]} |`);
  L.push('', '## By platform', '', 'Each (item, platform) pair counts once for that platform. These figures are separate from the feature figures: an item that works on Windows only is complete for the Windows agent and partial overall.', '');
  L.push('| Platform | Complete | Tracked | % |', '|---|---|---|---|');
  for (const p of st.platforms) L.push(`| ${p.title} | ${p.complete} | ${p.total} | ${p.percent}% |`);
  L.push('', '## By feature area', '', '| Area | Complete | Tracked | % |', '|---|---|---|---|');
  for (const a of st.areas) L.push(`| [${a.title}](#${a.id}) | ${a.complete} | ${a.total} | ${a.percent}% |`);
  L.push('', '## How an item is graded', '');
  L.push('- **The unit is the roadmap item.** Completion is items verified complete divided by every tracked item, planned and deferred included. Commits, lines of code and releases count for nothing.');
  L.push('- **Complete needs a real machine.** Production use or a recorded lab run. Simulation, API, PowerShell 7 and unit tests reach *Awaiting verification* at most. The evidence levels are [docs/readiness.md](docs/readiness.md)\'s.');
  L.push('- **Every platform, or partial.** An item that names platforms is complete only when it is complete on each one. Done on one and not another is *Partial*.');
  L.push('- **Percentages are rounded down.**');
  L.push('- **A status changes in the same commit as the work that changes it.** Edit `docs/roadmap.json`, run `node scripts/dev-status.mjs`, and commit the generated files with the work. CI (`--check`) fails when they disagree.');
  const byArea = new Map(st.items.map((i) => [i.id, i.status]));
  for (const a of rm.areas) {
    const area = st.areas.find((x) => x.id === a.id);
    L.push('', `<a id="${a.id}"></a>`, `## ${a.title}`, '', `${area.complete} of ${area.total} complete (${area.percent}%).`, '');
    L.push('| Item | Status | Windows | Linux | macOS | Evidence and notes |', '|---|---|---|---|---|---|');
    for (const it of rm.items.filter((i) => i.area === a.id)) {
      const p = it.platforms;
      const notes = [];
      if (!p) notes.push(`${EVIDENCE_LABEL[it.evidence]}.`);
      for (const k of ['note', 'blockedBy', 'reason']) if (it[k]) notes.push(it[k]);
      if (p) for (const pl of PLATFORMS) { const g = p[pl]; if (g) for (const k of ['note', 'blockedBy', 'reason']) if (g[k]) notes.push(`${PLATFORM_LABEL[pl].replace(' agent', '')}: ${g[k]}`); }
      if (it.release) notes.push(`Since ${it.release}.`);
      const title = `[${cell(it.title)}](${it.docs})`;
      const plat = (pl) => (p ? cell(grade(p[pl])) : '—');
      L.push(`| ${title} | **${STATUS_LABEL[byArea.get(it.id)]}** | ${plat('windows')} | ${plat('linux')} | ${plat('macos')} | ${cell(notes.join(' '))} |`);
    }
  }
  return L.join('\n') + '\n';
}

// ── README block ────────────────────────────────────────────────────────────
export const README_START = '<!-- dev-status:start (generated by scripts/dev-status.mjs; do not edit) -->';
export const README_END = '<!-- dev-status:end -->';
export function readmeBlock(st) {
  const alt = `Development status: ${st.overall.percent}% complete, ${st.overall.complete} of ${st.overall.total} roadmap items verified complete`;
  return [
    README_START,
    `<a href="ROADMAP.md"><img src="docs/dev-status.svg" alt="${esc(alt)}" width="880"></a>`,
    '',
    `**${st.overall.percent}% complete** (${st.overall.complete} of ${st.overall.total} roadmap items verified on a real machine) · `
      + st.platforms.map((p) => `${p.title} ${p.percent}%`).join(' · ') + ' · [Roadmap](ROADMAP.md)',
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
  const data = { version: st.version, asOf: st.asOf, overall: st.overall, counts: st.counts, platforms: st.platforms.map(({ counts, ...r }) => r), areas: st.areas.map(({ counts, ...r }) => r) };
  return [
    '// Generated by scripts/dev-status.mjs from docs/roadmap.json. Do not edit.',
    '// The development figures System status shows; the same numbers as docs/dev-status.json.',
    '',
    `export const DEV_STATUSES = ${JSON.stringify(STATUSES)} as const;`,
    'export type DevStatus = (typeof DEV_STATUSES)[number];',
    `export const DEV_STATUS_LABEL: Record<DevStatus, string> = ${JSON.stringify(STATUS_LABEL)};`,
    `export const DEV_STATUS = ${JSON.stringify(data, null, 2)} as const;`,
    '',
  ].join('\n');
}

// ── CLI ─────────────────────────────────────────────────────────────────────
export function build(root) {
  const read = (p) => readFileSync(join(root, p), 'utf8');
  const rm = JSON.parse(read('docs/roadmap.json'));
  const version = JSON.parse(read('version.json')).version;
  const errs = validate(rm, { version, fileExists: (p) => !/(^|\/)\.\.(\/|$)/.test(p) && existsSync(join(root, p)) });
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
  console.log(`dev-status: ${st.overall.percent}% (${st.overall.complete}/${st.overall.total})${check ? ', generated files current' : stale.length ? '' : ''}`);
}
