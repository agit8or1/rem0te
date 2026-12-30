// Stack profiles, the control-to-test matrix and the file inventory (0.324, §346, §347).
//
// Pure helpers shared by scripts/gen-security-matrix.mjs,
// scripts/security-file-inventory.mjs and their unit test. Nothing here
// fetches anything or writes a file; the callers pass text in.
//
// The rule these exist for: a test file proves only that a test exists. A
// mapping says whether CI runs it, from the workflow text itself (the same
// rule the roadmap validator uses, scripts/dev-status.mjs ciRunner), and a
// tool's version pin is checked against the file that pins it, so a profile
// that drifts from the workflows fails instead of going quietly stale.

export const MATRIX_STATUSES = ['COMPLETE', 'PARTIAL', 'BLOCKED', 'NOT APPLICABLE', 'NOT VERIFIED'];

/** Whether one path segment matches one glob segment (`*`, `?`, `{a,b}`), without building a RegExp. */
function segMatch(g, t) {
  if (g === '') return t === '';
  const c = g[0];
  if (c === '{') {
    const end = g.indexOf('}');
    if (end < 0) throw new Error(`unclosed { in ${g}`);
    const rest = g.slice(end + 1);
    return g.slice(1, end).split(',').some((alt) => segMatch(alt + rest, t));
  }
  if (c === '*') {
    for (let i = 0; i <= t.length; i++) if (segMatch(g.slice(1), t.slice(i))) return true;
    return false;
  }
  if (t === '') return false;
  if (c === '?' || c === t[0]) return segMatch(g.slice(1), t.slice(1));
  return false;
}

function partsMatch(gs, ps) {
  if (!gs.length) return !ps.length;
  if (gs[0] === '**') {
    for (let i = 0; i <= ps.length; i++) if (partsMatch(gs.slice(1), ps.slice(i))) return true;
    return false;
  }
  return ps.length > 0 && segMatch(gs[0], ps[0]) && partsMatch(gs.slice(1), ps.slice(1));
}

/** A glob (`**` for any number of directories, `*`, `?`, `{a,b}` within one) as a predicate over a repository-relative path. */
export function globMatcher(glob) {
  const gs = glob.split('/');
  return (p) => partsMatch(gs, p.split('/'));
}

export function matcher(globs = []) {
  const ms = globs.map(globMatcher);
  return (p) => ms.some((m) => m(p));
}

/** The text of one job of a workflow (from `  <job>:` to the next job at the same depth), or null. */
export function jobBlock(workflowText, job) {
  const lines = workflowText.split('\n');
  const jobsAt = lines.findIndex((l) => /^jobs:\s*$/.test(l));
  if (jobsAt < 0) return null;
  const start = lines.findIndex((l, i) => i > jobsAt && l === `  ${job}:`);
  if (start < 0) return null;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) if (/^  [A-Za-z0-9_-]+:\s*$/.test(lines[i]) || /^\S/.test(lines[i])) { end = i; break; }
  return lines.slice(start, end).join('\n');
}

/** Whether a workflow has the job and, if named, a step of exactly that name in it. */
export function hasStep(workflowText, job, step) {
  const b = jobBlock(workflowText, job);
  if (b === null) return false;
  if (!step) return true;
  return b.split('\n').some((l) => {
    const m = /^\s*-?\s*name:\s*(.+?)\s*$/.exec(l);
    return !!m && m[1].replace(/^(['"])(.*)\1$/, '$2') === step;
  });
}

/**
 * Validates security/stack-profiles.json against the repository.
 * `ctx`: { read(path) -> text|null, exists(path) -> bool, files: string[] }.
 */
export function validateProfiles(doc, ctx) {
  const errs = [];
  if (doc?.schema !== 1) errs.push('stack-profiles: schema must be 1');
  const ids = new Set();
  for (const p of doc?.profiles ?? []) {
    const w = `stack profile ${p.id}`;
    if (!/^[a-z][a-z0-9-]*$/.test(p.id ?? '')) errs.push(`${w}: id must be lower-case`);
    if (ids.has(p.id)) errs.push(`${w}: duplicate id`);
    ids.add(p.id);
    for (const k of ['title', 'stack']) if (typeof p[k] !== 'string' || !p[k].trim()) errs.push(`${w}: ${k} is required`);
    if (!Array.isArray(p.fileTypes) || !p.fileTypes.length) errs.push(`${w}: fileTypes is required`);
    if (!Array.isArray(p.covers) || !p.covers.length) errs.push(`${w}: covers (the globs its tools read) is required`);
    else if (!ctx.files.some(matcher(p.covers))) errs.push(`${w}: covers matches no tracked file`);
    if (!Array.isArray(p.limits) || !p.limits.length) errs.push(`${w}: limits must say what it does not cover`);
    if (!Array.isArray(p.tools) || !p.tools.length) errs.push(`${w}: at least one tool`);
    for (const t of p.tools ?? []) {
      const tw = `${w} tool ${t.name}`;
      for (const k of ['name', 'version', 'rules', 'command']) if (typeof t[k] !== 'string' || !t[k].trim()) errs.push(`${tw}: ${k} is required`);
      if (!t.pin || typeof t.pin.file !== 'string' || typeof t.pin.text !== 'string') errs.push(`${tw}: pin { file, text } is required (where the version is fixed)`);
      else {
        const text = ctx.read(t.pin.file);
        if (text === null) errs.push(`${tw}: pin file ${t.pin.file} does not exist`);
        else if (!text.includes(t.pin.text)) errs.push(`${tw}: ${t.pin.file} no longer contains ${JSON.stringify(t.pin.text)} (the pin moved; update the profile)`);
      }
      if (!Array.isArray(t.runs) || !t.runs.length) errs.push(`${tw}: runs (workflow, job, step) is required`);
      for (const r of t.runs ?? []) {
        const wf = ctx.read(r.workflow);
        if (wf === null) errs.push(`${tw}: workflow ${r.workflow} does not exist`);
        else if (!hasStep(wf, r.job, r.step)) errs.push(`${tw}: ${r.workflow} has no job ${r.job}${r.step ? ` with a step named "${r.step}"` : ''}`);
      }
    }
  }
  return errs;
}

/**
 * Validates security/control-matrix.json and resolves each area's evidence:
 * which tests exist and which CI runs. `ctx` adds ciRuns(path) -> bool and
 * invariants (the set of §n numbers the invariants page or script names).
 */
export function resolveMatrix(doc, ctx) {
  const errs = [];
  if (doc?.schema !== 1) errs.push('control-matrix: schema must be 1');
  const ids = new Set();
  const areas = [];
  for (const a of doc?.areas ?? []) {
    const w = `control area ${a.id}`;
    if (!/^[a-z][a-z0-9.-]*$/.test(a.id ?? '')) errs.push(`${w}: id must be lower-case`);
    if (ids.has(a.id)) errs.push(`${w}: duplicate id`);
    ids.add(a.id);
    for (const k of ['title', 'directive', 'status', 'reason']) if (typeof a[k] !== 'string' || !a[k].trim()) errs.push(`${w}: ${k} is required`);
    if (!MATRIX_STATUSES.includes(a.status)) errs.push(`${w}: status must be one of ${MATRIX_STATUSES.join(', ')}`);
    const inv = a.invariants ?? [];
    for (const n of inv) if (!ctx.invariants.has(n)) errs.push(`${w}: §${n} is not a section of docs/security-invariants.md or the invariants script`);
    const tests = (a.tests ?? []).map((path) => {
      const exists = ctx.exists(path);
      if (!exists) errs.push(`${w}: test ${path} does not exist`);
      return { path, exists, ciRuns: exists && ctx.ciRuns(path) };
    });
    const steps = (a.ciSteps ?? []).map((s) => {
      const wf = ctx.read(s.workflow);
      const ok = wf !== null && hasStep(wf, s.job, s.step);
      if (!ok) errs.push(`${w}: CI step ${s.workflow} ${s.job} "${s.step ?? ''}" does not exist`);
      return { ...s, exists: ok };
    });
    for (const r of a.roadmap ?? []) if (ctx.roadmapIds && !ctx.roadmapIds.has(r)) errs.push(`${w}: roadmap item ${r} does not exist`);
    // What a status may claim. COMPLETE needs evidence CI runs; anything
    // short of it must say what is missing.
    if (a.status === 'COMPLETE') {
      if (!tests.length || tests.some((t) => !t.ciRuns)) errs.push(`${w}: COMPLETE needs tests, every one run by CI`);
      if (!steps.length) errs.push(`${w}: COMPLETE needs a CI step`);
      if ((a.gaps ?? []).length) errs.push(`${w}: COMPLETE cannot list gaps`);
    }
    if (['PARTIAL', 'BLOCKED', 'NOT VERIFIED'].includes(a.status) && !(a.gaps ?? []).length) errs.push(`${w}: ${a.status} must list its gaps`);
    if (a.status === 'NOT APPLICABLE' && (tests.length || inv.length)) errs.push(`${w}: NOT APPLICABLE carries no evidence`);
    areas.push({ ...a, invariants: inv, tests, ciSteps: steps, gaps: a.gaps ?? [], roadmap: a.roadmap ?? [] });
  }
  return { errs, areas };
}

/** The §n numbers named by docs/security-invariants.md's `§n (` openings and the script's checks. */
export function invariantSections(pageText, scriptText) {
  const s = new Set();
  for (const m of pageText.matchAll(/(?:^|\n)§(\d+) \(/g)) s.add(Number(m[1]));
  for (const m of scriptText.matchAll(/§(\d+)/g)) s.add(Number(m[1]));
  return s;
}

const csvCell = (v) => {
  const t = Array.isArray(v) ? v.join('; ') : String(v ?? '');
  return /[",\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
};

/** The CSV export: one row per control area. */
export function matrixCsv(areas) {
  const head = ['id', 'title', 'directive', 'status', 'reason', 'invariants', 'tests_run_by_ci', 'tests_not_run_by_ci', 'ci_steps', 'gaps', 'roadmap'];
  const rows = areas.map((a) => [
    a.id, a.title, a.directive, a.status, a.reason,
    a.invariants.map((n) => `§${n}`),
    a.tests.filter((t) => t.ciRuns).map((t) => t.path),
    a.tests.filter((t) => !t.ciRuns).map((t) => t.path),
    a.ciSteps.map((s) => `${s.workflow}#${s.job}${s.step ? `/${s.step}` : ''}`),
    a.gaps, a.roadmap,
  ].map(csvCell).join(','));
  return [head.join(','), ...rows].join('\n') + '\n';
}

/**
 * Classifies tracked files. `rules.categories` is ordered: the first whose
 * `match` takes a path wins. `profiles` are the stack profiles; a file is
 * checked by a profile whose `covers` takes it (and whose `excludes`, each
 * with a reason, do not). Returns { errs, categories, unclassified }.
 * `extraCover` maps a profile id to a set of paths it covers beyond its
 * globs (the shell profile's shebang-detected files).
 */
export function classify(files, rules, profiles, { extraCover = {} } = {}) {
  const errs = [];
  const cats = (rules.categories ?? []).map((c) => ({ ...c, test: matcher(c.match) }));
  const ids = new Set();
  for (const c of cats) {
    if (ids.has(c.id)) errs.push(`category ${c.id}: duplicate id`);
    ids.add(c.id);
    if (!c.kind || !c.description) errs.push(`category ${c.id}: kind and description are required`);
    if (c.kind === 'generated' && !c.generator) errs.push(`category ${c.id}: a generated category names its generator`);
    if (c.kind === 'vendored' && !c.source) errs.push(`category ${c.id}: a vendored category names its source`);
  }
  const prof = profiles.map((p) => ({
    id: p.id,
    covers: matcher(p.covers),
    excludes: (p.excludes ?? []).map((e) => {
      if (!e.reason) errs.push(`stack profile ${p.id}: exclusion ${e.glob} has no reason`);
      return { test: matcher([e.glob]), reason: e.reason };
    }),
    extra: extraCover[p.id] ?? new Set(),
  }));
  const by = new Map(cats.map((c) => [c.id, { c, files: [] }]));
  const unclassified = [];
  for (const f of files) {
    const c = cats.find((x) => x.test(f));
    if (!c) { unclassified.push(f); continue; }
    by.get(c.id).files.push(f);
  }
  const categories = [];
  for (const { c, files: fs } of by.values()) {
    if (!fs.length) { errs.push(`category ${c.id}: matches no tracked file (remove the rule or fix its globs)`); continue; }
    const profileCounts = {};
    let checked = 0;
    for (const f of fs) {
      const hits = prof.filter((p) => (p.covers(f) || p.extra.has(f)) && !p.excludes.some((e) => e.test(f))).map((p) => p.id);
      if (hits.length) checked++;
      for (const h of hits) profileCounts[h] = (profileCounts[h] ?? 0) + 1;
    }
    const unchecked = fs.length - checked;
    if (unchecked > 0 && !c.uncheckedReason) errs.push(`category ${c.id}: ${unchecked} file(s) no stack profile checks, and no uncheckedReason`);
    categories.push({
      id: c.id, kind: c.kind, component: c.component ?? null, description: c.description,
      generator: c.generator ?? null, source: c.source ?? null,
      files: fs.length, checked, unchecked,
      profiles: Object.fromEntries(Object.entries(profileCounts).sort()),
      uncheckedReason: unchecked > 0 ? c.uncheckedReason : null,
    });
  }
  return { errs, categories, unclassified, byCategory: by };
}
