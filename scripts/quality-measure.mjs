#!/usr/bin/env node
/**
 * Quality measurements (0.233, §225; docs/quality-metrics.md).
 *
 *   node scripts/quality-measure.mjs <check> --out FILE [--record] [--exit-code]
 *
 * Checks:
 *   regression   every unit suite CI's `check` job runs (read from ci.yml, never
 *                a second list), each under NODE_V8_COVERAGE; then the c8
 *                report of apps/api/dist (needs a built API and c8)
 *                (0.307) and of the web unit suites, under
 *                scripts/lib/web-coverage-preload.cjs, mapped to apps/web
 *                (reported only: no baseline, no threshold)
 *   coverage     only the c8 report of a coverage directory regression wrote
 *   agent-coverage (0.307) go test -coverprofile over tools/windows-installer
 *                (the Linux build; the *_windows.go files are not compiled
 *                there), reported only
 *   duplication  jscpd over the API and web TypeScript
 *   complexity   ESLint `complexity` and `max-lines` in a run of its own (not
 *                the lint config): functions and files over the thresholds
 *   bundle       total client JavaScript of a `next build` (apps/web/.next/static)
 *   dependencies pnpm audit of production and of development dependencies,
 *                separately; deprecated packages in pnpm-lock.yaml; toolchain support
 *   startup      API start-up time (0.236.1, §232): `node dist/main.js` started
 *                STARTUP_RUNS times against a scratch PostgreSQL (DATABASE_URL
 *                must name a database with "scratch" or "test" in it), with
 *                scratch secrets made here and every background sweep off;
 *                each run timed from spawn to the first 200 {"status":"ok"} from
 *                /api/v1/healthz; the median is the figure. --migrate runs
 *                `prisma migrate deploy` first. A start that fails is FAIL.
 *                --record-from FILE records a CI run's result as the baseline.
 *
 * Each writes one result: { check, state, summary, tool, metrics, baseline,
 * details, limitations }. state is PASS, FAIL, WARNING, NOT RUN,
 * NOT APPLICABLE or UNAVAILABLE. A tool that cannot run gives UNAVAILABLE,
 * never PASS. It exits 0 once the file is written (1 on FAIL with
 * --exit-code): the weekly report judges, so one check's FAIL does not turn
 * its job's other checks into failures.
 *
 * Measured against docs/quality-baseline.json: coverage and duplication may
 * not move the wrong way by more than the file's tolerance, complexity counts
 * may not rise at all, the bundle warns above +10%. --record writes the
 * measurement into the baseline instead (a person commits it, with the reason).
 *
 * Paths can be overridden for a local run: C8_BIN, JSCPD_BIN.
 */
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:net';
import { cpus, totalmem } from 'node:os';
import { performance } from 'node:perf_hooks';
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { gzipSync } from 'node:zlib';
import { runScripts } from './lib/workflow-audit.mjs';
import { pnpmProdClosure } from './sbom.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const BASELINE_FILE = 'docs/quality-baseline.json';

/** API directories whose code decides who may do what, or proves what was done. */
export const SECURITY_DIRS = ['auth', 'mfa', 'passkeys', 'sso', 'sessions', 'apikeys', 'rbac', 'effective-permissions',
  'msa', 'offboarding', 'enrollment', 'approval-signer', 'update-trust', 'audit', 'containment', 'remote-access', 'launcher', 'config'];

export const COMPLEXITY_MAX = 20;       // ESLint's own default for `complexity`
export const FILE_LINES_MAX = 1000;     // code lines, blank lines and comments not counted
export const DUP_PATHS = ['apps/api/src', 'apps/web/app', 'apps/web/components', 'apps/web/lib'];
// Generated data (the docs bundle, the roadmap figures), not code anyone writes.
export const DUP_IGNORE = '**/*.generated.ts';
export const LINT_FILES = ['apps/api/src/**/*.ts', 'apps/web/app/**/*.{ts,tsx}', 'apps/web/components/**/*.{ts,tsx}', 'apps/web/lib/**/*.{ts,tsx}'];

/**
 * Node release lines with their end-of-life dates, from the Node.js release
 * schedule (github.com/nodejs/Release). Offline on purpose; a line not listed
 * is UNAVAILABLE, never assumed supported.
 */
export const NODE_EOL = { 18: '2025-04-30', 20: '2026-04-30', 22: '2027-04-30', 24: '2028-04-30' };

const STATES = new Set(['PASS', 'FAIL', 'WARNING', 'NOT RUN', 'NOT APPLICABLE', 'UNAVAILABLE']);
const pct = (covered, total) => (total ? Math.round((covered / total) * 10000) / 100 : 0);
const read = (p) => readFileSync(join(ROOT, p), 'utf8');
const git = (...a) => { try { return execFileSync('git', a, { cwd: ROOT, encoding: 'utf8' }).trim(); } catch { return null; } };

export function loadBaseline() {
  return existsSync(join(ROOT, BASELINE_FILE)) ? JSON.parse(read(BASELINE_FILE)) : null;
}

/** The unit suites CI's `check` job runs, as argv arrays, in its order. */
export function ciUnitSuites(ciYml) {
  const m = /\n {2}check:\n([\s\S]*?)(?=\n {2}[a-z][\w-]*:\n)/.exec(ciYml);
  if (!m) throw new Error('ci.yml has no check job');
  const out = [];
  for (const r of runScripts(m[1])) {
    for (const raw of r.body.split(/\n|&&/)) {
      const line = raw.trim();
      const s = /^node((?:\s+--[\w-]+)*)\s+((?:apps\/(?:api|web)\/)?scripts\/unit-[\w-]+\.mjs)\s*$/.exec(line);
      if (s) out.push([...s[1].trim().split(/\s+/).filter(Boolean), s[2]]);
    }
  }
  return out;
}

/** `N passed, M failed[, K skipped]`, the last one a suite printed; null when it prints none. */
export function parseCounts(text) {
  const all = [...text.matchAll(/(\d+) passed(?:,\s*(\d+) failed)?(?:,\s*(\d+) skipped)?/g)];
  if (!all.length) return null;
  const m = all[all.length - 1];
  return { passed: Number(m[1]), failed: Number(m[2] ?? 0), skipped: m[3] === undefined ? null : Number(m[3]) };
}

function binVersion(bin, pkgName) {
  try {
    let d = dirname(realpathSync(bin));
    for (let i = 0; i < 4; i++, d = dirname(d)) {
      const p = join(d, 'package.json');
      if (existsSync(p)) { const j = JSON.parse(readFileSync(p, 'utf8')); if (j.name === pkgName) return j.version; }
    }
  } catch { /* fall through */ }
  return null;
}
// c8's own entry, not node_modules/.bin/c8: pnpm's .bin entries are shell
// shims, which `node <shim>` cannot run (0.307: without C8_BIN the coverage
// step was UNAVAILABLE for that reason).
const c8Bin = () => process.env.C8_BIN || join(ROOT, 'node_modules/c8/bin/c8.js');
const jscpdBin = () => process.env.JSCPD_BIN || join(ROOT, 'node_modules/.bin/jscpd');

function result(check, state, summary, extra = {}) {
  if (!STATES.has(state)) throw new Error(`bad state ${state}`);
  return { check, state, summary, ...extra };
}

// ── coverage ────────────────────────────────────────────────────────────────

/** Sum an istanbul json-summary over the files whose path matches `keep`. */
export function sumCoverage(summary, keep = () => true) {
  const t = { files: 0, lines: [0, 0], statements: [0, 0], functions: [0, 0], branches: [0, 0] };
  for (const [file, s] of Object.entries(summary)) {
    if (file === 'total' || !keep(file)) continue;
    t.files++;
    for (const k of ['lines', 'statements', 'functions', 'branches']) { t[k][0] += s[k].covered; t[k][1] += s[k].total; }
  }
  const o = { files: t.files };
  for (const k of ['lines', 'statements', 'functions', 'branches']) o[k] = { covered: t[k][0], total: t[k][1], pct: pct(...t[k]) };
  return o;
}

export function isSecurityFile(file) {
  const rel = file.replace(/\\/g, '/').replace(/^.*?apps\/api\/(?:src|dist)\//, '');
  return SECURITY_DIRS.some((d) => rel.startsWith(`${d}/`));
}

/** Compare a measured coverage with the baseline and the targets. Pure. */
export function judgeCoverage(m, baseline) {
  const tol = baseline?.tolerances?.coveragePoints ?? 0.5;
  const targets = baseline?.targets ?? {};
  const base = baseline?.coverage;
  const notes = [];
  let state = 'PASS';
  if (!base?.overall) { state = 'WARNING'; notes.push('no committed coverage baseline to compare with'); }
  else {
    for (const [k, label] of [['overall', 'overall'], ['security', 'security-sensitive']]) {
      const was = base[k]?.lines?.pct, now = m[k].lines.pct;
      if (typeof was === 'number' && now < was - tol) { state = 'FAIL'; notes.push(`${label} line coverage fell from ${was}% to ${now}% (tolerance ${tol} points)`); }
    }
  }
  const gaps = [];
  if (targets.coverageOverall && m.overall.lines.pct < targets.coverageOverall) gaps.push(`overall ${m.overall.lines.pct}% is under the ${targets.coverageOverall}% target`);
  if (targets.coverageSecurity && m.security.lines.pct < targets.coverageSecurity) gaps.push(`security-sensitive ${m.security.lines.pct}% is under the ${targets.coverageSecurity}% target`);
  if (gaps.length && state === 'PASS') state = 'WARNING';
  return { state, notes: [...notes, ...gaps] };
}

function coverageReport(tempDir) {
  const bin = c8Bin();
  if (!existsSync(bin)) return { error: `c8 not found at ${bin}` };
  if (!existsSync(join(ROOT, 'apps/api/dist/main.js'))) return { error: 'apps/api/dist is not built' };
  const outDir = join(tempDir, '..', 'c8-report');
  rmSync(outDir, { recursive: true, force: true });
  // --all counts every compiled file, loaded by a suite or not; --exclude
  // replaces c8's default list (test/**, *.spec.*, …) so no production file
  // is dropped by its name. Source maps put the figures on apps/api/src.
  const r = spawnSync(process.execPath, [bin, 'report', '--temp-directory', tempDir, '--reports-dir', outDir,
    '--reporter', 'json-summary', '--all', '--src', 'apps/api/dist', '--include', 'apps/api/dist/**', '--include', 'apps/api/src/**',
    '--exclude', '**/node_modules/**', '--exclude', '**/*.d.ts'], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 << 20 });
  const file = join(outDir, 'coverage-summary.json');
  if (r.status !== 0 || !existsSync(file)) return { error: `c8 report failed: ${(r.stderr || r.stdout || '').slice(-400)}` };
  const summary = JSON.parse(readFileSync(file, 'utf8'));
  const keep = (f) => /apps\/api\/src\//.test(f.replace(/\\/g, '/'));
  const distFiles = walk(join(ROOT, 'apps/api/dist')).filter((f) => f.endsWith('.js')).length;
  return {
    tool: { name: 'c8', version: binVersion(bin, 'c8') },
    overall: sumCoverage(summary, keep),
    security: sumCoverage(summary, (f) => keep(f) && isSecurityFile(f)),
    distFiles,
  };
}

function walk(dir) {
  if (!existsSync(dir)) return [];
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p)); else out.push(p);
  }
  return out;
}

// ── web and agent coverage (0.307, quality.coverage-web-agent) ─────────────

export const WEB_COVERAGE_PRELOAD = 'scripts/lib/web-coverage-preload.cjs';
export const WEB_COVERAGE_DIRS = ['apps/web/lib', 'apps/web/app', 'apps/web/components'];
export const isWebSuite = (argv) => /^apps\/web\/scripts\//.test(argv[argv.length - 1]);

/** The web unit suites' coverage: the TypeScript they transpile, mapped back by the preload's source maps. */
function webCoverageReport(covDir, webSrc) {
  const bin = c8Bin();
  if (!existsSync(bin)) return { error: `c8 not found at ${bin}` };
  if (!existsSync(webSrc) || !readdirSync(webSrc).length) return { error: 'no web unit suite loaded any apps/web TypeScript under the preload' };
  const outDir = join(covDir, '..', 'c8-web-report');
  rmSync(outDir, { recursive: true, force: true });
  const r = spawnSync(process.execPath, [bin, 'report', '--allowExternal', '--exclude-after-remap', '--temp-directory', covDir, '--reports-dir', outDir,
    '--reporter', 'json-summary', ...WEB_COVERAGE_DIRS.flatMap((d) => ['--include', `**/${d}/**`])], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 << 20 });
  const file = join(outDir, 'coverage-summary.json');
  if (r.status !== 0 || !existsSync(file)) return { error: `c8 report failed: ${(r.stderr || r.stdout || '').slice(-400)}` };
  const summary = JSON.parse(readFileSync(file, 'utf8'));
  const inWeb = (f) => WEB_COVERAGE_DIRS.some((d) => f.replace(/\\/g, '/').includes(`/${d}/`));
  const measured = sumCoverage(summary, inWeb);
  // Not in the denominator: a .ts file no suite loads cannot be mapped (there is
  // no compiled copy to count). Reported, so the figure is not read as the whole app.
  const libFiles = walk(join(ROOT, 'apps/web/lib')).filter((f) => /\.tsx?$/.test(f) && !f.endsWith('.d.ts') && !f.endsWith('.generated.ts')).length;
  const libLoaded = Object.keys(summary).filter((f) => f.replace(/\\/g, '/').includes('/apps/web/lib/')).length;
  return { tool: { name: 'c8', version: binVersion(bin, 'c8') }, overall: measured, lib: { files: libFiles, loaded: libLoaded } };
}

/** Sum a Go cover profile, per package and in all. Blocks repeated across packages count once (the highest count). Pure. */
export function goCoverage(profile) {
  const blocks = new Map();
  for (const line of profile.split('\n')) {
    const m = /^(\S+\.go):(\d+\.\d+,\d+\.\d+) (\d+) (\d+)$/.exec(line.trim());
    if (!m) continue;
    const key = `${m[1]}:${m[2]}`;
    const prev = blocks.get(key);
    blocks.set(key, { file: m[1], stmts: Number(m[3]), hit: (prev?.hit ?? false) || Number(m[4]) > 0 });
  }
  const pkgs = {};
  let total = 0, covered = 0;
  for (const b of blocks.values()) {
    const pkg = b.file.slice(0, b.file.lastIndexOf('/'));
    pkgs[pkg] ??= { statements: 0, covered: 0 };
    pkgs[pkg].statements += b.stmts; total += b.stmts;
    if (b.hit) { pkgs[pkg].covered += b.stmts; covered += b.stmts; }
  }
  const packages = Object.entries(pkgs).sort(([a], [b]) => (a < b ? -1 : 1)).map(([name, p]) => ({ name, ...p, pct: pct(p.covered, p.statements) }));
  return { statements: { covered, total, pct: pct(covered, total) }, packages };
}

function agentCoverage(tmp) {
  const dir = join(ROOT, 'tools/windows-installer');
  const go = process.env.GO_BIN || 'go';
  const v = spawnSync(go, ['version'], { encoding: 'utf8' });
  if (v.status !== 0) return { error: `go not found (${go})` };
  const prof = join(tmp, 'agent-cover.out');
  rmSync(prof, { force: true });
  const r = spawnSync(go, ['test', '-count=1', `-coverprofile=${prof}`, './...'], { cwd: dir, encoding: 'utf8', maxBuffer: 64 << 20, timeout: 30 * 60_000 });
  if (!existsSync(prof)) return { error: `go test wrote no profile: ${(r.stderr || r.stdout || '').slice(-400)}` };
  const failed = ((r.stdout ?? '').match(/^(?:FAIL|---\s*FAIL)\b.*$/gm) ?? []).slice(0, 10);
  return { tool: { name: 'go', version: (v.stdout || '').trim().replace(/^go version /, '') }, exit: r.status, failed, ...goCoverage(readFileSync(prof, 'utf8')) };
}

function runSuites(covDir, webSrc) {
  const suites = ciUnitSuites(read('.github/workflows/ci.yml'));
  const rows = [];
  for (const suite of suites) {
    const t0 = Date.now();
    const web = !!(covDir && webSrc && isWebSuite(suite));
    const argv = web ? ['--require', join(ROOT, WEB_COVERAGE_PRELOAD), ...suite] : suite;
    const env = { ...process.env, ...(covDir ? { NODE_V8_COVERAGE: covDir } : {}), ...(web ? { WEB_COVERAGE_SRC: webSrc } : {}) };
    const r = spawnSync(process.execPath, argv, { cwd: ROOT, env, encoding: 'utf8', maxBuffer: 64 << 20, timeout: 15 * 60_000 });
    const out = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
    const counts = parseCounts(out);
    const status = r.status === 0 ? 'passed' : 'failed';
    rows.push({ suite: suite[suite.length - 1], status, exit: r.status, signal: r.signal ?? null, ms: Date.now() - t0, counts, tail: status === 'failed' ? out.trim().split('\n').slice(-6).join('\n') : undefined });
    process.stderr.write(`${status === 'passed' ? 'ok  ' : 'FAIL'} ${suite.join(' ')} (${Date.now() - t0} ms)${counts ? ` ${counts.passed} passed, ${counts.failed} failed` : ''}\n`);
  }
  const tests = { passed: 0, failed: 0, skipped: 0, uncounted: [] };
  for (const s of rows) {
    if (!s.counts) { tests.uncounted.push(s.suite); continue; }
    tests.passed += s.counts.passed; tests.failed += s.counts.failed; tests.skipped += s.counts.skipped ?? 0;
  }
  return {
    suites: { total: rows.length, passed: rows.filter((s) => s.status === 'passed').length, failed: rows.filter((s) => s.status === 'failed').length },
    tests,
    rows,
  };
}

// ── duplication ─────────────────────────────────────────────────────────────

export function judgeDuplication(percent, baseline) {
  const tol = baseline?.tolerances?.duplicationPoints ?? 0.25;
  const was = baseline?.duplication?.percent;
  const target = baseline?.targets?.duplicationPercent ?? 5;
  if (typeof was !== 'number') return { state: 'WARNING', notes: ['no committed duplication baseline to compare with'] };
  if (percent > was + tol) return { state: 'FAIL', notes: [`duplicated lines rose from ${was}% to ${percent}% (tolerance ${tol} points)`] };
  if (percent >= target) return { state: 'WARNING', notes: [`${percent}% duplicated lines is not under the ${target}% target`] };
  return { state: 'PASS', notes: [] };
}

function measureDuplication(tmp) {
  const bin = jscpdBin();
  if (!existsSync(bin)) return { error: `jscpd not found at ${bin}` };
  const out = join(tmp, 'jscpd');
  rmSync(out, { recursive: true, force: true });
  const r = spawnSync(bin, ['--format', 'typescript,tsx', '--ignore', DUP_IGNORE, '--reporters', 'json,silent', '--output', out, ...DUP_PATHS],
    { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 << 20 });
  const file = join(out, 'jscpd-report.json');
  if (r.status !== 0 || !existsSync(file)) return { error: `jscpd failed: ${(r.stderr || r.stdout || '').slice(-400)}` };
  const rep = JSON.parse(readFileSync(file, 'utf8'));
  const t = rep.statistics.total;
  const version = (spawnSync(bin, ['--version'], { encoding: 'utf8' }).stdout || '').trim().replace(/^jscpd\s+/, '') || binVersion(bin, 'jscpd');
  const top = [...rep.duplicates].sort((a, b) => b.lines - a.lines).slice(0, 15)
    .map((d) => `${d.lines} lines: ${relative(ROOT, resolve(ROOT, d.firstFile.name))}:${d.firstFile.start} = ${relative(ROOT, resolve(ROOT, d.secondFile.name))}:${d.secondFile.start}`);
  return {
    tool: { name: 'jscpd', version },
    metrics: { percent: Math.round(t.percentage * 100) / 100, percentTokens: Math.round(t.percentageTokens * 100) / 100, clones: t.clones, duplicatedLines: t.duplicatedLines, lines: t.lines, files: t.sources },
    top,
  };
}

// ── complexity ──────────────────────────────────────────────────────────────

export function judgeComplexity(m, baseline) {
  const b = baseline?.complexity;
  if (!b || typeof b.functionsOverThreshold !== 'number') return { state: 'WARNING', notes: ['no committed complexity baseline to compare with'] };
  const notes = [];
  if (m.functionsOverThreshold > b.functionsOverThreshold) notes.push(`functions over complexity ${COMPLEXITY_MAX}: ${b.functionsOverThreshold} → ${m.functionsOverThreshold}`);
  if (m.filesOverLines > b.filesOverLines) notes.push(`files over ${FILE_LINES_MAX} code lines: ${b.filesOverLines} → ${m.filesOverLines}`);
  return notes.length ? { state: 'FAIL', notes } : { state: 'PASS', notes: [] };
}

async function measureComplexity() {
  // ESLint and the TypeScript parser come from the API's own devDependencies:
  // the versions CI lints with. The config is inline and stands alone: no
  // config file is read, and inline directives are ignored, so a disable
  // comment cannot hide a function from the count.
  const req = createRequire(join(ROOT, 'apps/api/package.json'));
  let ESLint, tseslint, version;
  try {
    ({ ESLint } = await import(pathToFileURL(req.resolve('eslint')).href));
    tseslint = (await import(pathToFileURL(req.resolve('typescript-eslint')).href)).default;
    version = JSON.parse(readFileSync(req.resolve('eslint/package.json'), 'utf8')).version;
  } catch (e) { return { error: `ESLint not installed: ${e.message}` }; }
  const eslint = new ESLint({
    cwd: ROOT,
    overrideConfigFile: true,
    overrideConfig: [{ ignores: [DUP_IGNORE] }, {
      files: ['**/*.ts', '**/*.tsx'],
      languageOptions: { parser: tseslint.parser, parserOptions: { ecmaVersion: 'latest', sourceType: 'module', ecmaFeatures: { jsx: true } } },
      linterOptions: { noInlineConfig: true, reportUnusedDisableDirectives: 'off', reportUnusedInlineConfigs: 'off' },
      rules: {
        complexity: ['warn', { max: COMPLEXITY_MAX }],
        'max-lines': ['warn', { max: FILE_LINES_MAX, skipBlankLines: true, skipComments: true }],
      },
    }],
  });
  const results = await eslint.lintFiles(LINT_FILES);
  const functions = [], files = [], errors = [];
  for (const r of results) {
    const rel = relative(ROOT, r.filePath);
    for (const msg of r.messages) {
      if (msg.ruleId === 'complexity') {
        const n = Number(/complexity of (\d+)/.exec(msg.message)?.[1] ?? NaN);
        functions.push({ file: rel, line: msg.line, complexity: n, what: msg.message.replace(/ has a complexity.*$/, '') });
      } else if (msg.ruleId === 'max-lines') {
        files.push({ file: rel, lines: Number(/\((\d+)\)/.exec(msg.message)?.[1] ?? NaN) });
      } else if (msg.fatal) errors.push(`${rel}:${msg.line}: ${msg.message}`);
    }
  }
  functions.sort((a, b) => b.complexity - a.complexity);
  files.sort((a, b) => b.lines - a.lines);
  return {
    tool: { name: 'eslint', version, rules: { complexity: COMPLEXITY_MAX, 'max-lines': FILE_LINES_MAX } },
    metrics: { filesLinted: results.length, functionsOverThreshold: functions.length, filesOverLines: files.length, maxComplexity: functions[0]?.complexity ?? 0, parseErrors: errors.length },
    functions, files, errors,
  };
}

// ── bundle ──────────────────────────────────────────────────────────────────

export function judgeBundle(bytes, baseline) {
  const was = baseline?.bundle?.clientJsBytes;
  const warnPct = baseline?.tolerances?.bundleWarnPercent ?? 10;
  if (typeof was !== 'number') return { state: 'WARNING', notes: ['no committed bundle baseline to compare with'] };
  const change = Math.round(((bytes - was) / was) * 10000) / 100;
  return change > warnPct
    ? { state: 'WARNING', notes: [`client JavaScript grew ${change}% over the baseline (${was} → ${bytes} bytes; warns above ${warnPct}%)`] }
    : { state: 'PASS', notes: [], change };
}

function measureBundle() {
  const dir = join(ROOT, 'apps/web/.next/static');
  if (!existsSync(join(ROOT, 'apps/web/.next/BUILD_ID'))) return { error: 'apps/web/.next has no completed build' };
  const js = walk(dir).filter((f) => f.endsWith('.js'));
  let raw = 0, gz = 0;
  for (const f of js) { const b = readFileSync(f); raw += b.length; gz += gzipSync(b, { level: 9 }).length; }
  const next = JSON.parse(readFileSync(createRequire(join(ROOT, 'apps/web/package.json')).resolve('next/package.json'), 'utf8')).version;
  return { tool: { name: 'next build', version: next }, metrics: { clientJsBytes: raw, clientJsGzipBytes: gz, clientJsFiles: js.length } };
}

// ── startup ─────────────────────────────────────────────────────────────────

export const STARTUP_RUNS = 5;
export const STARTUP_TIMEOUT_MS = 120_000;
/** Production (3000, 3001, 443) and the docs stack (4000, 4001): never listened on here. */
export const STARTUP_FORBIDDEN_PORTS = [443, 3000, 3001, 4000, 4001];
export const HEALTH_PATH = '/api/v1/healthz';

/**
 * Every background switch the API reads, from its own source: each one is
 * set off for a timed start, so a sweep added later is off here without
 * anyone remembering this list. `*_SECONDS`, `*_MS` and `*_BATCH` are
 * intervals, not switches.
 */
export function sweepSwitches(sources) {
  const out = new Set(['AUDIT_SEALER']);
  for (const text of sources) {
    for (const m of text.matchAll(/(?:process\.env\.|['"`])([A-Z][A-Z0-9_]*_SWEEP)\b(?!_)/g)) out.add(m[1]);
  }
  return [...out].sort();
}

function apiSources() {
  return walk(join(ROOT, 'apps/api/src')).filter((f) => f.endsWith('.ts')).map((f) => readFileSync(f, 'utf8'));
}

/** The database name of a postgres URL, or null. */
export function databaseName(url) {
  try { return decodeURIComponent(new URL(url).pathname.replace(/^\//, '')) || null; } catch { return null; }
}
/** As scripts/run-e2e.sh: only a database whose name says scratch or test. */
export const isScratchDatabase = (url) => /scratch|test/.test(databaseName(url) ?? '');

/** Three different 32-byte hex secrets: JWT, launcher (never the JWT secret, §173) and encryption key. */
export function scratchSecrets(rand = () => randomBytes(32).toString('hex')) {
  for (;;) {
    const s = { JWT_SECRET: rand(), LAUNCHER_TOKEN_SECRET: rand(), ENCRYPTION_KEY: rand() };
    if (new Set(Object.values(s)).size === 3) return s;
  }
}

/** The environment of one timed start: a test stack's, with every sweep off. */
export function startupEnv({ port, databaseUrl, secrets, switches, base = {} }) {
  const env = {
    PATH: base.PATH ?? process.env.PATH, HOME: base.HOME ?? process.env.HOME,
    NODE_ENV: 'test', I_KNOW_THIS_IS_NOT_PRODUCTION: '1', NO_COLOR: '1',
    PORT: String(port), DATABASE_URL: databaseUrl,
    ...secrets,
    FRONTEND_URL: 'http://scratch.example.com:3100', PUBLIC_API_URL: `http://127.0.0.1:${port}`,
    HBBS_PRESENCE_HOST: '127.0.0.2', TRUSTED_PROXIES: 'loopback',
    VERSION_FILE: join(ROOT, 'version.json'),
    AGENT_AUTO_UPDATE: 'off', MSA_GRANTS: 'off',
  };
  for (const k of switches) env[k] = 'off';
  return env;
}

export function median(values) {
  if (!values.length) return null;
  const v = [...values].sort((a, b) => a - b);
  const mid = v.length >> 1;
  return v.length % 2 ? v[mid] : Math.round(((v[mid - 1] + v[mid]) / 2) * 10) / 10;
}

/**
 * The judgement. A migration or any start that failed is FAIL, whatever the
 * other runs did: a median of the starts that worked says nothing about the
 * one that did not. Compared only with a baseline measured in the same kind
 * of environment (a CI runner with a CI runner); otherwise WARNING, never PASS.
 */
export function judgeStartup({ runs = [], migrate = null, environment }, baseline) {
  if (migrate === 'failed') return { state: 'FAIL', notes: ['prisma migrate deploy failed on the scratch database; the API was not started'] };
  if (!runs.length) return { state: 'UNAVAILABLE', notes: ['no start was attempted'] };
  const failed = runs.filter((r) => !r.ok);
  if (failed.length) return { state: 'FAIL', notes: [`${failed.length} of ${runs.length} starts failed: ${failed[0].error ?? 'no healthy response'}`] };
  const m = median(runs.map((r) => r.healthyMs));
  const b = baseline?.startup;
  const warnPct = baseline?.tolerances?.startupWarnPercent ?? 50;
  if (typeof b?.medianMs !== 'number' || b.environment !== environment) {
    return { state: 'WARNING', medianMs: m, notes: [`no committed ${environment} baseline to compare with (record a CI run's result: node scripts/quality-measure.mjs startup --record-from startup.json)`] };
  }
  const change = Math.round(((m - b.medianMs) / b.medianMs) * 10000) / 100;
  return change > warnPct
    ? { state: 'WARNING', medianMs: m, change, notes: [`start-up median ${m} ms is ${change}% over the baseline ${b.medianMs} ms (warns above ${warnPct}%)`] }
    : { state: 'PASS', medianMs: m, change, notes: [] };
}

function freePort() {
  return new Promise((res, rej) => {
    const srv = createServer();
    srv.unref();
    srv.on('error', rej);
    srv.listen(0, '127.0.0.1', () => { const { port } = srv.address(); srv.close(() => res(port)); });
  });
}

/** One timed start: spawn → the first healthy answer, then stop it. */
async function timeOneStart({ env, port, redact }) {
  const log = [];
  let listenMs = null, exited = null;
  const t0 = performance.now();
  const child = spawn(process.execPath, ['dist/main.js'], { cwd: join(ROOT, 'apps/api'), env, stdio: ['ignore', 'pipe', 'pipe'] });
  const onData = (d) => {
    const text = d.toString();
    if (listenMs === null && /listening on/.test(text)) listenMs = Math.round(performance.now() - t0);
    log.push(...text.split('\n').filter(Boolean));
    if (log.length > 40) log.splice(0, log.length - 40);
  };
  child.stdout.on('data', onData);
  child.stderr.on('data', onData);
  const gone = new Promise((r) => child.on('exit', (code, sig) => { exited = sig ?? code; r(); }));
  let healthyMs = null, error = null;
  while (performance.now() - t0 < STARTUP_TIMEOUT_MS) {
    if (exited !== null) { error = `the API exited (${exited}) before it answered`; break; }
    try {
      const r = await fetch(`http://127.0.0.1:${port}${HEALTH_PATH}`, { signal: AbortSignal.timeout(2000) });
      if (r.status === 200 && (await r.json().catch(() => null))?.status === 'ok') { healthyMs = Math.round((performance.now() - t0) * 10) / 10; break; }
    } catch { /* not listening yet */ }
    await new Promise((r) => setTimeout(r, 25));
  }
  if (healthyMs === null && !error) error = `no healthy answer within ${STARTUP_TIMEOUT_MS / 1000} s`;
  if (exited === null) {
    child.kill('SIGTERM');
    const t = setTimeout(() => child.kill('SIGKILL'), 10_000);
    await gone;
    clearTimeout(t);
  }
  return { ok: healthyMs !== null, healthyMs, listenMs, error, log: healthyMs === null ? log.map(redact) : undefined };
}

async function measureStartup({ runs = STARTUP_RUNS, migrate = false } = {}) {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) return { error: 'DATABASE_URL is not set: start-up needs a scratch PostgreSQL' };
  if (!isScratchDatabase(databaseUrl)) return { error: `refusing database "${databaseName(databaseUrl) ?? '?'}": the name must contain "scratch" or "test"` };
  if (!existsSync(join(ROOT, 'apps/api/dist/main.js'))) return { error: 'apps/api/dist/main.js is missing: build the API first' };
  let rules;
  try { rules = await import(pathToFileURL(join(ROOT, 'apps/api/dist/config/secret-rules.js')).href); } catch (e) { return { error: `cannot load the API's secret rules: ${e.message}` }; }
  const switches = sweepSwitches(apiSources());
  const secretValues = [];
  try { const pw = decodeURIComponent(new URL(databaseUrl).password); if (pw) secretValues.push(pw); } catch { /* not a URL */ }
  const redact = (line) => secretValues.reduce((l, v) => l.split(v).join('[redacted]'), line.split(databaseUrl).join('[database]'));
  let migrateState = null;
  if (migrate) {
    const prisma = existsSync(join(ROOT, 'apps/api/node_modules/.bin/prisma')) ? join(ROOT, 'apps/api/node_modules/.bin/prisma') : 'prisma';
    const r = spawnSync(prisma, ['migrate', 'deploy'], { cwd: join(ROOT, 'apps/api'), env: { ...process.env, DATABASE_URL: databaseUrl }, encoding: 'utf8' });
    migrateState = r.status === 0 ? 'ok' : 'failed';
    if (migrateState === 'failed') return { migrate: migrateState, runs: [], switches, migrateLog: `${r.stdout ?? ''}${r.stderr ?? ''}`.split('\n').slice(-20).map(redact) };
  }
  const out = [];
  for (let i = 0; i < runs; i++) {
    const port = await freePort();
    if (STARTUP_FORBIDDEN_PORTS.includes(port)) { i--; continue; }
    const secrets = scratchSecrets();
    secretValues.push(...Object.values(secrets));
    const problems = rules.secretProblems(secrets);
    if (problems.length) return { error: `the scratch secrets break secret-rules.ts: ${problems.map((p) => p.path).join(', ')}` };
    out.push({ run: i + 1, ...(await timeOneStart({ env: startupEnv({ port, databaseUrl, secrets, switches }), port, redact })) });
  }
  const environment = process.env.GITHUB_ACTIONS === 'true' ? 'ci' : 'local';
  const cpu = cpus();
  return {
    migrate: migrateState, runs: out, switches, environment,
    host: { environment, runner: process.env.RUNNER_NAME ?? null, os: process.env.RUNNER_OS ?? process.platform, cpus: cpu.length, cpuModel: cpu[0]?.model ?? null, memoryGb: Math.round(totalmem() / 2 ** 30 * 10) / 10, node: process.version },
  };
}

// ── dependencies ────────────────────────────────────────────────────────────

/** Advisory counts by severity from `pnpm audit --json`. */
export function auditCounts(json) {
  const v = json?.metadata?.vulnerabilities;
  if (!v) return null;
  const out = { critical: 0, high: 0, moderate: 0, low: 0, info: 0 };
  for (const k of Object.keys(out)) out[k] = Number(v[k] ?? 0);
  return out;
}

function pnpmAudit(flag) {
  const r = spawnSync('pnpm', ['audit', flag, '--json'], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 << 20, timeout: 5 * 60_000 });
  try {
    const j = JSON.parse(r.stdout);
    const counts = auditCounts(j);
    if (!counts) return { error: `pnpm audit ${flag}: no metadata (${(r.stderr || '').slice(-200)})` };
    const advisories = Object.values(j.advisories ?? {}).map((a) => ({ id: a.github_advisory_id ?? a.id, module: a.module_name, severity: a.severity, vulnerable: a.vulnerable_versions, patched: a.patched_versions }));
    return { counts, advisories };
  } catch { return { error: `pnpm audit ${flag} did not return JSON (exit ${r.status}): ${(r.stderr || r.stdout || '').slice(-300)}` }; }
}

/** Deprecated packages in pnpm-lock.yaml, each marked production or development. Pure. */
export function lockDeprecations(lock) {
  const out = [];
  let pkg = null, inPackages = false;
  for (const line of lock.split('\n')) {
    if (/^\S/.test(line)) { inPackages = line.startsWith('packages:'); pkg = null; continue; }
    if (!inPackages) continue;
    const m = /^ {2}('?)(.+?)\1:\s*$/.exec(line);
    if (m) { pkg = m[2]; continue; }
    const d = /^ {4}deprecated: (.*)$/.exec(line);
    if (d && pkg) out.push({ package: pkg, message: d[1].replace(/^'(.*)'$/, '$1') });
  }
  const prod = pnpmProdClosure(lock);
  for (const o of out) o.production = prod.has(o.package.replace(/\(.*$/, ''));
  return out;
}

/** Toolchain support from the repository's own pins. Pure, given today's date. */
/**
 * 0.302 (sec.app-lifecycle-table-review): the two hand-kept end-of-support tables, each with the day it was last
 * checked against its sources: the application table (apps/api/src/security-center/app-lifecycle.ts,
 * LIFECYCLE_TABLE_REVIEWED) and Windows end of servicing (apps/api/src/diagnostics-catalog/interpret.ts,
 * OS_TABLE_REVIEWED). Older than LIFECYCLE_REVIEW_DAYS is WARNING (re-check the sources and move the date);
 * past the 365 days after which the product itself stops trusting the table (every match turns Unknown)
 * is FAIL; a date that cannot be read is UNAVAILABLE, never PASS.
 */
export const LIFECYCLE_REVIEW_DAYS = 180;
export const LIFECYCLE_TRUST_DAYS = 365;
export function lifecycleTableStatus({ appSrc, osSrc, today }) {
  const day = Date.parse(`${today}T00:00:00Z`);
  const rows = [
    { table: 'Application end of support (app-lifecycle.ts)', re: /export const LIFECYCLE_TABLE_REVIEWED = '(\d{4}-\d{2}-\d{2})';/, src: appSrc },
    { table: 'Windows end of servicing (interpret.ts)', re: /export const OS_TABLE_REVIEWED = '(\d{4}-\d{2}-\d{2})';/, src: osSrc },
  ];
  return rows.map(({ table, re, src }) => {
    const reviewed = re.exec(src ?? '')?.[1] ?? null;
    const at = reviewed ? Date.parse(`${reviewed}T00:00:00Z`) : NaN;
    if (!reviewed || Number.isNaN(at) || Number.isNaN(day)) return { table, reviewed, ageDays: null, state: 'UNAVAILABLE', note: 'the review date could not be read' };
    const ageDays = Math.floor((day - at) / 86_400_000);
    if (ageDays > LIFECYCLE_TRUST_DAYS) return { table, reviewed, ageDays, state: 'FAIL', note: `checked ${ageDays} days ago: past ${LIFECYCLE_TRUST_DAYS} days every match is Unknown; re-check every date against its source and move the review date` };
    if (ageDays > LIFECYCLE_REVIEW_DAYS) return { table, reviewed, ageDays, state: 'WARNING', note: `checked ${ageDays} days ago (more than ${LIFECYCLE_REVIEW_DAYS}): re-check the dates against their sources and move the review date` };
    return { table, reviewed, ageDays, state: 'PASS', note: `checked ${ageDays} days ago` };
  });
}

export function toolchainStatus({ ciYml, goMod, today }) {
  const rows = [];
  const nodes = [...new Set([...ciYml.matchAll(/node-version:\s*'?(\d+)'?/g)].map((m) => Number(m[1])))].sort();
  for (const n of nodes) {
    const eol = NODE_EOL[n];
    if (!eol) { rows.push({ toolchain: `Node ${n}`, state: 'UNAVAILABLE', note: 'not in the offline release schedule' }); continue; }
    const days = Math.round((Date.parse(eol) - Date.parse(today)) / 86_400_000);
    rows.push({ toolchain: `Node ${n}`, eol, state: days < 0 ? 'FAIL' : days < 120 ? 'WARNING' : 'PASS', note: days < 0 ? `end of life since ${eol}` : `supported until ${eol} (${days} days)` });
  }
  const go = /^toolchain go(\S+)/m.exec(goMod)?.[1] ?? /^go (\S+)/m.exec(goMod)?.[1];
  rows.push({ toolchain: `Go ${go ?? '?'}`, state: 'UNAVAILABLE', note: 'Go supports the two newest releases; which those are is not knowable offline. scanner-versions.yml and govulncheck see the toolchain.' });
  rows.push({ toolchain: 'Rust (launcher)', state: 'UNAVAILABLE', note: 'no rust-toolchain pin in the repository; CI uses the runner\'s stable toolchain' });
  return rows;
}

// ── main ────────────────────────────────────────────────────────────────────

function arg(name) { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : undefined; }

/** How each figure is measured: written into the baseline with it. */
export const HOW = {
  coverage: 'node scripts/quality-measure.mjs regression: every unit suite CI\'s check job runs (parsed from ci.yml), each with NODE_V8_COVERAGE, against a fresh `nest build` of apps/api; then c8 report --all over apps/api/dist (every compiled file, loaded or not; c8\'s default exclusions replaced), mapped to apps/api/src by the build\'s source maps. Line coverage is the compared figure; security-sensitive is the same report restricted to the API directories in SECURITY_DIRS.',
  duplication: 'node scripts/quality-measure.mjs duplication: jscpd (default detection: exact clones, 50 tokens minimum) over the TypeScript and TSX of apps/api/src, apps/web/app, apps/web/components and apps/web/lib, *.generated.ts left out; the figure is duplicated lines as a percentage of all lines.',
  complexity: 'node scripts/quality-measure.mjs complexity: ESLint (the API\'s own version) with an inline config of two rules only, complexity > 20 per function and max-lines > 1000 code lines per file (blank lines and comments not counted), the typescript-eslint parser without type information, inline directives ignored, over apps/api/src and apps/web/{app,components,lib}, *.generated.ts left out.',
  bundle: 'node scripts/quality-measure.mjs bundle: after `next build` of apps/web, the sum of every .js file under apps/web/.next/static (all client JavaScript the browser can load), raw bytes and gzip -9 bytes. The compared figure is raw bytes.',
  startup: 'node scripts/quality-measure.mjs startup --migrate: prisma migrate deploy on a fresh scratch PostgreSQL, then `node dist/main.js` (a fresh `nest build`) started five times, each with new scratch secrets, NODE_ENV=test and every background sweep the API reads switched off, on a free loopback port; each run is timed from spawn to the first 200 {"status":"ok"} from /api/v1/healthz (polled every 25 ms), then stopped. The compared figure is the median of the five; compared only with a baseline from the same kind of environment.',
};

function record(section, value) {
  const b = loadBaseline();
  if (!b) throw new Error(`${BASELINE_FILE} missing`);
  b[section] = { ...b[section], ...value, how: HOW[section], measuredAt: new Date().toISOString().slice(0, 10), commit: git('rev-parse', 'HEAD'), version: JSON.parse(read('version.json')).version };
  writeFileSync(join(ROOT, BASELINE_FILE), `${JSON.stringify(b, null, 2)}\n`);
}

/** The start-up baseline from a run's result: a CI runner's figure only. */
function recordStartup(r, source) {
  const b = loadBaseline();
  if (!b) throw new Error(`${BASELINE_FILE} missing`);
  const { local } = b.startup ?? {};
  b.startup = {
    environment: 'ci', medianMs: r.metrics.medianMs, listenMedianMs: r.metrics.listenMedianMs, runs: r.metrics.runs.map((x) => x.healthyMs), host: r.metrics.host,
    how: HOW.startup, measuredAt: new Date().toISOString().slice(0, 10), commit: r.commit ?? null, version: JSON.parse(read('version.json')).version, source,
    ...(local ? { local } : {}),
  };
  writeFileSync(join(ROOT, BASELINE_FILE), `${JSON.stringify(b, null, 2)}\n`);
}

async function main() {
  const check = process.argv[2];
  const outFile = arg('--out');
  const recording = process.argv.includes('--record');
  const tmp = arg('--tmp') ?? join(process.env.RUNNER_TEMP ?? '/tmp', 'rem0te-quality');
  mkdirSync(tmp, { recursive: true });
  const baseline = loadBaseline();
  const out = [];
  const emit = (r) => out.push(r);

  if (check === 'regression' || check === 'coverage') {
    const covDir = arg('--coverage-dir') ?? join(tmp, 'v8');
    const webSrc = join(covDir, '..', 'web-coverage-src');
    if (check === 'regression') {
      rmSync(covDir, { recursive: true, force: true });
      rmSync(webSrc, { recursive: true, force: true });
      mkdirSync(covDir, { recursive: true });
      const s = runSuites(covDir, webSrc);
      emit(result('regression', s.suites.total === 0 ? 'UNAVAILABLE' : s.suites.failed ? 'FAIL' : 'PASS',
        `${s.suites.passed}/${s.suites.total} unit suites passed; ${s.tests.passed} tests passed, ${s.tests.failed} failed, ${s.tests.skipped} skipped${s.tests.uncounted.length ? ` (${s.tests.uncounted.length} suites print no count)` : ''}`,
        { tool: { name: 'node', version: process.version }, metrics: { suites: s.suites, tests: s.tests }, details: s.rows.filter((r) => r.status === 'failed') }));
    }
    const c = coverageReport(covDir);
    if (c.error) emit(result('coverage', 'UNAVAILABLE', c.error));
    else {
      const metrics = { overall: c.overall, security: { ...c.security, dirs: SECURITY_DIRS }, distFiles: c.distFiles };
      const j = judgeCoverage(metrics, baseline);
      if (c.overall.files < c.distFiles) { j.state = 'FAIL'; j.notes.unshift(`only ${c.overall.files} of ${c.distFiles} compiled files are in the denominator`); }
      emit(result('coverage', j.state, `lines ${c.overall.lines.pct}% overall (${c.overall.files} files), ${c.security.lines.pct}% security-sensitive (${c.security.files} files)`,
        { tool: c.tool, metrics, baseline: baseline?.coverage ?? null, notes: j.notes }));
      if (recording) record('coverage', { overall: c.overall, security: { ...c.security, dirs: SECURITY_DIRS }, tool: c.tool });
    }
    const w = webCoverageReport(covDir, webSrc);
    if (w.error) emit(result('coverage-web', 'UNAVAILABLE', w.error));
    else {
      emit(result('coverage-web', 'PASS', `lines ${w.overall.lines.pct}% of the apps/web TypeScript the web unit suites load (${w.overall.files} files; ${w.lib.loaded} of ${w.lib.files} apps/web/lib files)`,
        { tool: w.tool, metrics: { overall: w.overall, lib: w.lib, dirs: WEB_COVERAGE_DIRS },
          notes: ['reported only: no baseline and no threshold', 'a file no web unit suite loads is not in the denominator (it has no compiled copy to count); components and pages are tested by the browser suite, which is not measured'] }));
    }
  } else if (check === 'agent-coverage') {
    const a = agentCoverage(tmp);
    if (a.error) emit(result('coverage-agent', 'UNAVAILABLE', a.error));
    else {
      const notes = ['reported only: no baseline and no threshold', 'the Linux build of tools/windows-installer: the *_windows.go files are not compiled, so not counted'];
      if (a.exit !== 0) notes.unshift(`go test exited ${a.exit}${a.failed.length ? `: ${a.failed.join('; ')}` : ''}`);
      emit(result('coverage-agent', a.exit === 0 ? 'PASS' : 'FAIL', `statements ${a.statements.pct}% of the Go agent (${a.packages.length} packages, ${a.statements.total} statements)`,
        { tool: a.tool, metrics: { statements: a.statements, packages: a.packages }, notes }));
    }
  } else if (check === 'duplication') {
    const d = measureDuplication(tmp);
    if (d.error) emit(result('duplication', 'UNAVAILABLE', d.error));
    else {
      const j = judgeDuplication(d.metrics.percent, baseline);
      emit(result('duplication', j.state, `${d.metrics.percent}% duplicated lines (${d.metrics.clones} clones in ${d.metrics.files} files)`, { tool: d.tool, metrics: d.metrics, baseline: baseline?.duplication ?? null, notes: j.notes, details: d.top }));
      if (recording) record('duplication', { ...d.metrics, tool: d.tool, paths: DUP_PATHS, ignore: DUP_IGNORE });
    }
  } else if (check === 'complexity') {
    const c = await measureComplexity();
    if (c.error) emit(result('complexity', 'UNAVAILABLE', c.error));
    else {
      const j = judgeComplexity(c.metrics, baseline);
      if (c.metrics.parseErrors) { j.state = 'FAIL'; j.notes.push(`${c.metrics.parseErrors} files could not be parsed`); }
      emit(result('complexity', j.state, `${c.metrics.functionsOverThreshold} functions over complexity ${COMPLEXITY_MAX}, ${c.metrics.filesOverLines} files over ${FILE_LINES_MAX} code lines (${c.metrics.filesLinted} files)`,
        { tool: c.tool, metrics: c.metrics, baseline: baseline?.complexity ? { functionsOverThreshold: baseline.complexity.functionsOverThreshold, filesOverLines: baseline.complexity.filesOverLines } : null, notes: j.notes, details: { functions: c.functions, files: c.files, errors: c.errors } }));
      if (recording) record('complexity', { ...c.metrics, tool: c.tool, files: LINT_FILES });
    }
  } else if (check === 'bundle') {
    const b = measureBundle();
    if (b.error) emit(result('bundle-size', 'UNAVAILABLE', b.error));
    else {
      const j = judgeBundle(b.metrics.clientJsBytes, baseline);
      emit(result('bundle-size', j.state, `${b.metrics.clientJsBytes} bytes of client JavaScript (${b.metrics.clientJsGzipBytes} gzipped) in ${b.metrics.clientJsFiles} files`, { tool: b.tool, metrics: { ...b.metrics, changePercent: j.change ?? null }, baseline: baseline?.bundle ?? null, notes: j.notes }));
      if (recording) record('bundle', { ...b.metrics, tool: b.tool });
    }
  } else if (check === 'startup') {
    const from = arg('--record-from');
    if (from) {
      // Record a run's result (a CI artifact's startup.json) as the baseline.
      const r = JSON.parse(readFileSync(from, 'utf8'));
      const ok = r?.check === 'startup' && ['PASS', 'WARNING'].includes(r.state) && typeof r.metrics?.medianMs === 'number' && r.metrics.failedRuns === 0;
      if (!ok) { console.error(`refusing to record ${from}: not a startup result with every start healthy`); process.exit(2); }
      if (r.metrics.environment !== 'ci') { console.error(`refusing to record ${from}: measured in a "${r.metrics.environment}" environment; the compared baseline is a CI runner's`); process.exit(2); }
      recordStartup(r, from);
      console.log(`recorded start-up baseline: median ${r.metrics.medianMs} ms (${r.metrics.runs.length} runs, ${r.commit ?? 'commit ?'})`);
      process.exit(0);
    }
    const runs = Number(arg('--runs') ?? STARTUP_RUNS);
    const m = await measureStartup({ runs: Number.isInteger(runs) && runs > 0 && runs <= 20 ? runs : STARTUP_RUNS, migrate: process.argv.includes('--migrate') });
    if (m.error) emit(result('startup', 'UNAVAILABLE', m.error));
    else {
      const j = judgeStartup(m, baseline);
      const healthy = m.runs.filter((r) => r.ok);
      const metrics = {
        environment: m.environment ?? null, medianMs: j.medianMs ?? null, changePercent: j.change ?? null,
        listenMedianMs: median(healthy.map((r) => r.listenMs).filter((v) => typeof v === 'number')),
        failedRuns: m.runs.length - healthy.length, migrate: m.migrate,
        runs: m.runs.map(({ run, ok, healthyMs, listenMs, error }) => ({ run, ok, healthyMs, listenMs, error })),
        switchesOff: m.switches?.length ?? 0, host: m.host ?? null,
      };
      const summary = j.state === 'FAIL' ? j.notes[0]
        : `median ${j.medianMs} ms from process start to a healthy ${HEALTH_PATH} (${healthy.length} runs, ${m.environment}; listening at a median ${metrics.listenMedianMs} ms)`;
      emit(result('startup', j.state, summary, {
        tool: { name: 'node dist/main.js', version: process.version }, metrics, baseline: baseline?.startup ?? null, notes: j.notes,
        commit: git('rev-parse', 'HEAD'), details: { failedLogs: m.runs.filter((r) => !r.ok).map((r) => ({ run: r.run, log: r.log })), migrateLog: m.migrateLog ?? null, switches: m.switches },
      }));
      if (recording && m.environment === 'ci' && j.state !== 'FAIL') recordStartup(out[out.length - 1], 'this run');
    }
  } else if (check === 'dependencies') {
    const pnpmVersion = (spawnSync('pnpm', ['--version'], { encoding: 'utf8' }).stdout || '').trim() || null;
    const prod = pnpmAudit('--prod'), dev = pnpmAudit('--dev');
    const tool = { name: 'pnpm audit', version: pnpmVersion };
    for (const [name, a, isProd] of [['dependency-audit-production', prod, true], ['dependency-audit-development', dev, false]]) {
      if (a.error) { emit(result(name, 'UNAVAILABLE', a.error, { tool })); continue; }
      const c = a.counts, any = Object.values(c).some((n) => n > 0);
      const state = isProd && (c.critical || c.high) ? 'FAIL' : any ? 'WARNING' : 'PASS';
      emit(result(name, state, `${c.critical} critical, ${c.high} high, ${c.moderate} moderate, ${c.low} low`, { tool, metrics: c, details: a.advisories }));
    }
    const dep = lockDeprecations(read('pnpm-lock.yaml'));
    emit(result('deprecated-packages', dep.length ? 'WARNING' : 'PASS',
      `${dep.length} deprecated packages in pnpm-lock.yaml (${dep.filter((d) => d.production).length} in a production install)`, { tool: { name: 'pnpm-lock.yaml', version: null }, metrics: { total: dep.length, production: dep.filter((d) => d.production).length }, details: dep }));
    const tc = toolchainStatus({ ciYml: read('.github/workflows/ci.yml'), goMod: read('tools/windows-installer/go.mod'), today: new Date().toISOString().slice(0, 10) });
    const worst = tc.some((t) => t.state === 'FAIL') ? 'FAIL' : tc.some((t) => t.state === 'WARNING') ? 'WARNING' : tc.some((t) => t.state === 'UNAVAILABLE') ? 'UNAVAILABLE' : 'PASS';
    emit(result('toolchain-support', worst, tc.map((t) => `${t.toolchain}: ${t.state}`).join('; '), { details: tc }));
    // 0.302 (sec.app-lifecycle-table-review): the end-of-support tables' review dates.
    const lt = lifecycleTableStatus({ appSrc: read('apps/api/src/security-center/app-lifecycle.ts'), osSrc: read('apps/api/src/diagnostics-catalog/interpret.ts'), today: new Date().toISOString().slice(0, 10) });
    const ltWorst = lt.some((t) => t.state === 'FAIL') ? 'FAIL' : lt.some((t) => t.state === 'UNAVAILABLE') ? 'UNAVAILABLE' : lt.some((t) => t.state === 'WARNING') ? 'WARNING' : 'PASS';
    emit(result('lifecycle-tables', ltWorst, lt.map((t) => `${t.table}: ${t.reviewed ?? '?'} (${t.state})`).join('; '), { tool: { name: 'review dates in the source', version: null }, details: lt }));
  } else {
    console.error('usage: quality-measure.mjs regression|coverage|agent-coverage|duplication|complexity|bundle|dependencies|startup --out FILE [--record] [--migrate] [--runs N] | startup --record-from FILE');
    process.exit(2);
  }

  const doc = out.length === 1 ? out[0] : { checks: out };
  if (outFile) { mkdirSync(dirname(resolve(outFile)), { recursive: true }); writeFileSync(outFile, `${JSON.stringify(doc, null, 2)}\n`); }
  for (const r of out) console.log(`${r.state.padEnd(14)} ${r.check}: ${r.summary}${r.notes?.length ? `\n               ${r.notes.join('\n               ')}` : ''}`);
  // The judgement is the file's; quality-report.mjs turns a FAIL red. A crash
  // (exit 2, no file) leaves the check UNAVAILABLE there, never PASS.
  process.exit(process.argv.includes('--exit-code') && out.some((r) => r.state === 'FAIL') ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((e) => { console.error(e); process.exit(2); });
}
