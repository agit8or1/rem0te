#!/usr/bin/env node
/**
 * Weekly quality report (0.233, §225; docs/quality-metrics.md).
 *
 *   node scripts/quality-report.mjs --results DIR --needs FILE_OR_JSON \
 *        --out quality-report.json [--summary FILE]
 *
 * Aggregates what weekly-quality.yml's jobs measured into one JSON report
 * (quality-report.json, an artifact) and a Markdown step summary.
 *
 * DIR holds the result files scripts/quality-measure.mjs wrote (one check, or
 * { checks: [...] }). --needs is the workflow's `toJSON(needs)`: each job's
 * `result` (success, failure, cancelled, skipped), which is the only
 * evidence that a job ran at all.
 *
 * The rule this exists for: a check is PASS only when its job's result is
 * `success` AND the check itself wrote PASS. A job that was cancelled, skipped
 * or is missing from `needs` gives NOT RUN, whatever file it left; a job that
 * succeeded without writing its result gives UNAVAILABLE; a job that failed
 * gives FAIL. The overall state is PASS only when every check is PASS or
 * NOT APPLICABLE. Exit status: 1 when the overall state is FAIL.
 */
import { existsSync, readFileSync, readdirSync, writeFileSync, appendFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export const STATES = ['PASS', 'FAIL', 'WARNING', 'NOT RUN', 'NOT APPLICABLE', 'UNAVAILABLE'];

/**
 * Which job produces which checks. A check with no result file is judged from
 * its job's result alone (the security scans report to code scanning and
 * their own summaries, not here).
 */
export const CHECKS = [
  { check: 'security-scans', job: 'scans', file: false, title: 'Security scans (security-scans.yml: CodeQL, Gitleaks, OSV-Scanner, Trivy, Semgrep, govulncheck, ShellCheck, cargo-audit, Bandit, Ruff, remediation, SBOM)' },
  { check: 'dependency-audit-production', job: 'dependencies', title: 'pnpm audit, production dependencies' },
  { check: 'dependency-audit-development', job: 'dependencies', title: 'pnpm audit, development dependencies' },
  { check: 'deprecated-packages', job: 'dependencies', title: 'Deprecated packages in pnpm-lock.yaml' },
  { check: 'toolchain-support', job: 'dependencies', title: 'Toolchain support (Node, Go, Rust)' },
  // 0.302 (sec.app-lifecycle-table-review): scripts/quality-measure.mjs lifecycleTableStatus.
  { check: 'lifecycle-tables', job: 'dependencies', title: 'End-of-support tables reviewed within 180 days (applications, Windows)' },
  { check: 'duplication', job: 'maintainability', title: 'Duplication (jscpd)' },
  { check: 'complexity', job: 'maintainability', title: 'Complexity and oversized modules (ESLint)' },
  { check: 'regression', job: 'regression', title: 'Unit regression suites (every suite CI runs)' },
  { check: 'coverage', job: 'regression', title: 'API coverage (c8, apps/api/dist)' },
  // 0.307 (quality.coverage-web-agent): reported only, no baseline or threshold.
  { check: 'coverage-web', job: 'regression', title: 'Web coverage (c8, the apps/web TypeScript the web unit suites load), reported only' },
  { check: 'coverage-agent', job: 'regression', title: 'Go agent coverage (go test -coverprofile, Linux build), reported only' },
  { check: 'bundle-size', job: 'regression', title: 'Web client JavaScript size (next build)' },
  { check: 'startup', job: 'regression', title: 'API start-up time' },
  // 0.253.1 (§255, ops.e2e-alone-ci-sample): scripts/e2e-alone-sample.mjs.
  { check: 'e2e-alone-sample', job: 'alone-sample', title: 'End-to-end suites alone, each on a fresh database (a weekly rotating sample)' },
];

export const LIMITATIONS = [
  'Coverage is of the API (apps/api/dist, mapped to apps/api/src) under the unit suites, compared with a baseline; the web figure counts only the apps/web TypeScript the web unit suites load, and the Go agent figure only its Linux build, both reported without a baseline or threshold; the end-to-end and browser suites are not measured.',
  'Test counts are what each suite prints ("N passed, M failed"); a suite that prints no count is counted by its exit status only.',
  'The security scans are reported as their workflow\'s overall result; the findings are in code scanning and that workflow\'s summaries.',
  'Go and Rust toolchain support cannot be decided offline and is UNAVAILABLE.',
  'Nothing here runs against a real machine: it is CI evidence, never lab or production evidence.',
  'The end-to-end suites run alone are a sample: a few each week, from a pool of every suite run-e2e.sh runs (from 0.302 including the two that need the tools CI\'s e2e job fetches, by that job\'s own steps); the report names the week and the suites, and a suite not sampled this week is not checked here.',
  'API start-up time is a test stack\'s (NODE_ENV=test, every background sweep off, an empty freshly migrated database) on a shared runner: a trend for this repository, not the production start-up time.',
];

/**
 * The state of one check. `jobResult` is needs.<job>.result (undefined when
 * the job is absent); `file` is the check's result object or undefined.
 */
export function resolveCheckState(jobResult, file, { expectsFile = true } = {}) {
  if (jobResult === undefined || jobResult === null || jobResult === '') return { state: 'NOT RUN', reason: 'the job did not report a result' };
  if (jobResult === 'cancelled') return { state: 'NOT RUN', reason: 'the job was cancelled' };
  if (jobResult === 'skipped') return { state: 'NOT RUN', reason: 'the job was skipped' };
  // A failed job is FAIL whatever its file says: a PASS written before a
  // later step failed proves nothing about the run as a whole.
  if (jobResult === 'failure') return { state: 'FAIL', reason: file?.state === 'FAIL' ? file.summary ?? 'the job failed' : `the job failed${file ? ` (the check itself wrote ${file.state}: ${file.summary ?? ''})` : ''}` };
  if (jobResult !== 'success') return { state: 'UNAVAILABLE', reason: `unknown job result "${jobResult}"` };
  if (!expectsFile) return { state: 'PASS', reason: 'the job succeeded' };
  if (!file) return { state: 'UNAVAILABLE', reason: 'the job succeeded but wrote no result for this check' };
  if (!STATES.includes(file.state)) return { state: 'UNAVAILABLE', reason: `the check wrote an unknown state "${file.state}"` };
  return { state: file.state, reason: file.summary ?? '' };
}

/**
 * 0.236.1 (§232): a start-up result is believed only when it carries its own
 * evidence. One that says PASS or WARNING but reports a failed start, a failed
 * migration or no median is FAIL or UNAVAILABLE here, so a measuring script
 * that misjudged cannot put a failed start in the report as a pass.
 */
export function startupState(file) {
  if (!file || !['PASS', 'WARNING'].includes(file.state)) return null;
  const m = file.metrics ?? {};
  if (m.migrate === 'failed') return { state: 'FAIL', reason: 'the scratch database migration failed, yet the check wrote ' + file.state };
  if (typeof m.failedRuns !== 'number' || !Array.isArray(m.runs) || !m.runs.length) return { state: 'UNAVAILABLE', reason: 'the start-up result carries no runs' };
  if (m.failedRuns > 0 || m.runs.some((r) => !r.ok)) return { state: 'FAIL', reason: `${m.failedRuns || m.runs.filter((r) => !r.ok).length} of ${m.runs.length} starts failed, yet the check wrote ${file.state}` };
  if (typeof m.medianMs !== 'number') return { state: 'UNAVAILABLE', reason: 'the start-up result carries no median' };
  return null;
}

/** PASS only when every check is PASS or NOT APPLICABLE; FAIL wins; anything else is WARNING. */
export function overallState(states) {
  if (!states.length) return 'NOT RUN';
  if (states.includes('FAIL')) return 'FAIL';
  if (states.every((s) => s === 'PASS' || s === 'NOT APPLICABLE')) return 'PASS';
  return 'WARNING';
}

/** Result files in a directory, flattened to { checkName: result }. */
export function readResults(dir) {
  const out = {};
  if (!dir || !existsSync(dir)) return out;
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) { walk(p); continue; }
      if (!e.name.endsWith('.json')) continue;
      let j;
      try { j = JSON.parse(readFileSync(p, 'utf8')); } catch { continue; }
      for (const r of Array.isArray(j?.checks) ? j.checks : [j]) if (r && typeof r.check === 'string') out[r.check] = r;
    }
  };
  walk(dir);
  return out;
}

/** The report itself. Pure: everything it reads is passed in. */
export function buildReport({ needs = {}, results = {}, meta = {} }) {
  const checks = CHECKS.map((c) => {
    const file = c.file === false ? undefined : results[c.check];
    let { state, reason } = resolveCheckState(needs?.[c.job]?.result, file, { expectsFile: c.file !== false });
    if (c.check === 'startup' && (state === 'PASS' || state === 'WARNING')) { const s = startupState(file); if (s) ({ state, reason } = s); }
    return { check: c.check, title: c.title, job: c.job, jobResult: needs?.[c.job]?.result ?? null, state, reason, notes: file?.notes ?? [], tool: file?.tool ?? null, metrics: file?.metrics ?? null };
  });
  const by = Object.fromEntries(checks.map((c) => [c.check, c]));
  const tools = [];
  for (const c of checks) if (c.tool?.name) tools.push({ check: c.check, name: c.tool.name, version: c.tool.version ?? null });
  const reg = by.regression, cov = by.coverage;
  return {
    schema: 1,
    repo: meta.repo ?? null,
    version: meta.version ?? null,
    commit: meta.commit ?? null,
    date: meta.date ?? null,
    run: meta.run ?? null,
    overall: overallState(checks.map((c) => c.state)),
    tools,
    tests: reg.state === 'NOT RUN' || !reg.metrics ? { state: reg.state, passed: null, failed: null, skipped: null } : { state: reg.state, ...reg.metrics.tests, suites: reg.metrics.suites },
    coverage: cov.metrics ? { state: cov.state, overallLines: cov.metrics.overall?.lines?.pct ?? null, securityLines: cov.metrics.security?.lines?.pct ?? null, files: cov.metrics.overall?.files ?? null, notes: cov.notes } : { state: cov.state },
    coverageWeb: { state: by['coverage-web'].state, lines: by['coverage-web'].metrics?.overall?.lines?.pct ?? null, files: by['coverage-web'].metrics?.overall?.files ?? null },
    coverageAgent: { state: by['coverage-agent'].state, statements: by['coverage-agent'].metrics?.statements?.pct ?? null, packages: by['coverage-agent'].metrics?.packages?.length ?? null },
    dependencyFindings: ['dependency-audit-production', 'dependency-audit-development', 'deprecated-packages', 'toolchain-support']
      .map((k) => ({ check: k, state: by[k].state, summary: by[k].reason, metrics: by[k].metrics })),
    qualityWarnings: checks.filter((c) => c.state === 'WARNING' || c.state === 'FAIL').map((c) => ({ check: c.check, state: c.state, reason: c.reason, notes: c.notes })),
    performance: ['bundle-size', 'startup'].map((k) => ({ check: k, state: by[k].state, summary: by[k].reason, metrics: by[k].metrics })),
    startup: startupFigure(by.startup),
    notRun: checks.filter((c) => ['NOT RUN', 'UNAVAILABLE', 'NOT APPLICABLE'].includes(c.state)).map((c) => ({ check: c.check, state: c.state, reason: c.reason })),
    limitations: LIMITATIONS,
    checks,
  };
}

/** The start-up figure for the report: the median only when the check stands as PASS or WARNING. */
export function startupFigure(c) {
  const m = c?.metrics;
  const counted = (c?.state === 'PASS' || c?.state === 'WARNING') && typeof m?.medianMs === 'number';
  return {
    state: c?.state ?? 'NOT RUN',
    medianMs: counted ? m.medianMs : null,
    listenMedianMs: counted ? m.listenMedianMs ?? null : null,
    runs: Array.isArray(m?.runs) ? m.runs.length : 0,
    failedRuns: typeof m?.failedRuns === 'number' ? m.failedRuns : null,
    environment: m?.environment ?? null,
  };
}

const esc = (s) => String(s ?? '').replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\n/g, ' ');

export function markdown(r) {
  const L = [];
  L.push(`## Weekly quality report: ${r.overall}`, '');
  L.push(`${esc(r.repo)} ${esc(r.version)} at \`${esc((r.commit ?? '').slice(0, 12))}\`, ${esc(r.date)}`, '');
  L.push('| Check | State | Result |', '|---|---|---|');
  for (const c of r.checks) L.push(`| ${esc(c.title)} | **${c.state}** | ${esc(c.reason)}${c.notes?.length ? `<br>${c.notes.map(esc).join('<br>')}` : ''} |`);
  L.push('');
  if (r.tests.passed !== null && r.tests.passed !== undefined) L.push(`Tests: ${r.tests.passed} passed, ${r.tests.failed} failed, ${r.tests.skipped} skipped, in ${r.tests.suites?.total ?? '?'} suites (${r.tests.suites?.failed ?? '?'} failed).`, '');
  const perf = [];
  const bundle = r.performance.find((p) => p.check === 'bundle-size');
  if (bundle?.metrics?.clientJsBytes) perf.push(`- Web client JavaScript: ${bundle.metrics.clientJsBytes} bytes (${bundle.state})`);
  if (r.startup) perf.push(r.startup.medianMs === null
    ? `- API start-up time: ${r.startup.state}${r.startup.failedRuns ? ` (${r.startup.failedRuns} of ${r.startup.runs} starts failed)` : ''}`
    : `- API start-up time: median ${r.startup.medianMs} ms to a healthy /api/v1/healthz over ${r.startup.runs} starts, measured on ${r.startup.environment === 'ci' ? 'a CI runner' : `a ${esc(r.startup.environment)} host`} (${r.startup.state})`);
  if (perf.length) L.push('**Performance:**', '', ...perf, '');
  // 0.253.1: which suites ran alone, so a failure can be reproduced with the week and commit.
  const alone = r.checks.find((c) => c.check === 'e2e-alone-sample');
  if (Array.isArray(alone?.metrics?.suites) && alone.metrics.suites.length) {
    L.push(`**End-to-end suites alone (week ${esc(alone.metrics.week)}):** ${alone.metrics.suites.map((x) => `${esc(x.suite)} ${esc(x.state)}`).join(', ')}. Reproduce at ${esc(String(alone.metrics.commit ?? '').slice(0, 12))}: \`${esc(alone.metrics.reproduce)}\`.`, '');
  }
  if (r.notRun.length) { L.push('**Did not run or could not be measured:**', ''); for (const n of r.notRun) L.push(`- ${n.check}: ${n.state}: ${esc(n.reason)}`); L.push(''); }
  if (r.tools.length) L.push(`Tools: ${r.tools.map((t) => `${t.name} ${t.version ?? '?'}`).filter((v, i, a) => a.indexOf(v) === i).join(', ')}.`, '');
  L.push('**Limitations:**', '', ...r.limitations.map((l) => `- ${l}`), '');
  return L.join('\n');
}

function arg(name) { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : undefined; }

function main() {
  const needsArg = arg('--needs') ?? process.env.NEEDS_JSON ?? '{}';
  let needs;
  try { needs = JSON.parse(existsSync(needsArg) ? readFileSync(needsArg, 'utf8') : needsArg); } catch { needs = {}; }
  const results = readResults(arg('--results'));
  let commit = process.env.GITHUB_SHA ?? null;
  if (!commit) { try { commit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim(); } catch { /* none */ } }
  const meta = {
    repo: process.env.GITHUB_REPOSITORY ?? 'rem0te',
    version: JSON.parse(readFileSync(join(ROOT, 'version.json'), 'utf8')).version,
    commit,
    date: new Date().toISOString(),
    run: process.env.GITHUB_RUN_ID ? `${process.env.GITHUB_SERVER_URL}/${process.env.GITHUB_REPOSITORY}/actions/runs/${process.env.GITHUB_RUN_ID}` : null,
  };
  const report = buildReport({ needs, results, meta });
  writeFileSync(arg('--out') ?? 'quality-report.json', `${JSON.stringify(report, null, 2)}\n`);
  const md = markdown(report);
  const summary = arg('--summary') ?? process.env.GITHUB_STEP_SUMMARY;
  if (summary) appendFileSync(summary, `${md}\n`); else console.log(md);
  console.log(`overall: ${report.overall}`);
  process.exit(report.overall === 'FAIL' ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main();
