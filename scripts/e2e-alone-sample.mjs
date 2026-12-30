#!/usr/bin/env node
/**
 * End-to-end suites alone, a rotating weekly sample (0.253.1,
 * ops.e2e-alone-ci-sample, §255; docs/quality-metrics.md).
 *
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> \
 *     node scripts/e2e-alone-sample.mjs [--week 2026-W52] [--count 6] \
 *       [--suites a,b,c] [--out FILE] [--logs DIR] [--keep] [--list]
 *
 * scripts/run-e2e.sh runs every suite on one database, one after another, so
 * a suite that relies on what an earlier suite left behind passes there and
 * fails anywhere else. Three were found by hand (0.236.2's password fallback
 * and update-trust mode, 0.248.1's presets). This runs a sample of the suites
 * each ALONE: for each one a fresh database, migrated, seeded and given
 * run-e2e.sh's own preamble (the same script, with E2E_ONLY naming the one
 * suite), and nothing else.
 *
 * The sample is deterministic from the ISO week: the pool (every suite
 * run-e2e.sh runs, sorted, less NOT_IN_POOL) is cut into consecutive groups
 * of --count, and week N (weeks counted from Monday 1970-01-05) takes group
 * N mod groups, wrapping at the end. Every suite is sampled once per
 * ceil(pool / count) weeks. A failure is reproduced with the week the report
 * names, at the commit it names: `--week 2026-W52`. --suites runs named
 * suites instead (a suite found failing, rerun).
 *
 * Each sampled suite is PASS (run-e2e.sh ran it and it exited 0), FAIL, or
 * NOT RUN (run-e2e.sh skipped it for a missing tool, or its database could
 * not be made). The result's state: FAIL if any suite failed; PASS only when
 * every sampled suite ran and passed; NOT RUN when none ran; otherwise
 * WARNING. It never reports a suite that did not run as passed.
 *
 * The database: DATABASE_URL names a scratch database the role can connect
 * to; each suite gets `<that name>_alone<i>`, dropped first and after. By
 * default the role itself drops and creates it (CI's service user can). On a
 * host where it cannot, ALONE_RECREATE_DB names an executable that is called
 * as `<cmd> drop <name>` and `<cmd> create <name>` and does it (for example
 * with `sudo -u postgres dropdb/createdb -O <role>`). Never a live database:
 * the base name and every name made here must contain "scratch" or "test".
 *
 * It exits 0 once the result is written (1 on FAIL with --exit-code), as
 * scripts/quality-measure.mjs does: the weekly report judges.
 *
 * Needs what run-e2e.sh needs: pnpm install, a generated Prisma client and a
 * built API. RELEASE_BIN, ACTION_SIM, REMOTE_SIM and pwsh are passed through
 * to it, as in CI's e2e job; without them the suites that need them are NOT
 * RUN when sampled, never passed.
 */
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** Suites a week's sample takes. */
export const SAMPLE_SIZE = 6;

/**
 * Suites run-e2e.sh runs that the weekly job cannot: each needs a tool only
 * CI's e2e job fetches (pinned there by hash; copying the pins here would
 * let the two drift). Listed, with the reason, so nothing leaves the pool
 * silently. --suites still runs them where the tools are present.
 */
// 0.302 (ops.e2e-alone-sample-tool-suites): empty. mdm-apple (mdmb, step-ca) and assist-caddy (Caddy) were
// left out because only CI's e2e job fetched their tools; weekly-quality.yml now runs that job's own two fetch
// steps (scripts/ci-run-step.mjs), so they are in the pool. A suite added here needs its reason.
export const NOT_IN_POOL = {};

const DAY = 86_400_000;
/** Monday 1970-01-05, the first ISO week start after the epoch: week 0 of the rotation. */
const EPOCH_MONDAY = Date.UTC(1970, 0, 5);

/** The ISO 8601 week of a date (UTC): { year, week, key: 'YYYY-Www' }. */
export function isoWeek(date) {
  const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
  const dow = d.getUTCDay() || 7;            // Monday 1 … Sunday 7
  d.setUTCDate(d.getUTCDate() + 4 - dow);    // the Thursday of this week decides its year
  const year = d.getUTCFullYear();
  const week = Math.ceil(((d.getTime() - Date.UTC(year, 0, 1)) / DAY + 1) / 7);
  return { year, week, key: `${year}-W${String(week).padStart(2, '0')}` };
}

/** The Monday (UTC) an ISO week key starts on, or null for a key that is not one. */
export function isoWeekMonday(key) {
  const m = /^(\d{4})-W(\d{2})$/.exec(String(key ?? ''));
  if (!m) return null;
  const year = Number(m[1]), week = Number(m[2]);
  if (week < 1 || week > 53) return null;
  const jan4 = new Date(Date.UTC(year, 0, 4));
  const monday = Date.UTC(year, 0, 4 - ((jan4.getUTCDay() || 7) - 1)) + (week - 1) * 7 * DAY;
  return isoWeek(new Date(monday)).key === key ? new Date(monday) : null; // W53 of a 52-week year is not a week
}

/** Weeks since Monday 1970-01-05: consecutive across a year's end, so the rotation never jumps. */
export function weekIndex(key) {
  const monday = isoWeekMonday(key);
  if (!monday) throw new Error(`not an ISO week: ${key}`);
  return Math.round((monday.getTime() - EPOCH_MONDAY) / (7 * DAY));
}

/**
 * Every suite run-e2e.sh runs, read from the script (never a second list):
 * its `for t in …; do` lists and its `run <name> node …` lines. Sorted.
 */
export function runE2eSuites(text) {
  const names = new Set();
  for (const line of text.split('\n')) {
    if (/^\s*#/.test(line)) continue;
    const loop = /^\s*for t in ([a-z0-9 -]+); do/.exec(line);
    if (loop) for (const n of loop[1].trim().split(/\s+/)) names.add(n);
    for (const m of line.matchAll(/\brun ([a-z0-9-]+) node /g)) names.add(m[1]);
  }
  return [...names].sort();
}

/** The pool a week's sample is drawn from: run-e2e.sh's suites less NOT_IN_POOL. */
export function suitePool(text, notInPool = NOT_IN_POOL) {
  return runE2eSuites(text).filter((n) => !(n in notInPool));
}

/**
 * The week's sample: group (weekIndex mod groups) of the sorted pool, in
 * groups of `count`, wrapping at the end so every week has `count` suites.
 */
export function sampleFor(pool, key, count = SAMPLE_SIZE) {
  const sorted = [...new Set(pool)].sort();
  if (!sorted.length) return { key, index: weekIndex(key), groups: 0, group: null, suites: [] };
  const n = Math.min(Math.max(1, Math.floor(count)), sorted.length);
  const groups = Math.ceil(sorted.length / n);
  const index = weekIndex(key);
  const group = index % groups;
  const suites = Array.from({ length: n }, (_, j) => sorted[(group * n + j) % sorted.length]);
  return { key, index, groups, group, suites };
}

/** A short digest of the pool, in the result: the same week at a commit with another pool is another sample. */
export const poolDigest = (pool) => createHash('sha256').update([...new Set(pool)].sort().join('\n')).digest('hex').slice(0, 16);

/** A database run here: scratch or test in the name, a plain identifier, within PostgreSQL's 63 bytes. */
export const isScratchName = (name) => /^[a-z0-9_]{1,63}$/.test(name ?? '') && /scratch|test/.test(name);

export function databaseName(url) {
  try { return decodeURIComponent(new URL(url).pathname.replace(/^\//, '')) || null; } catch { return null; }
}

/** The URL of the i-th suite's database: the base's, renamed `<base>_alone<i>`. */
export function aloneUrl(baseUrl, i) {
  const u = new URL(baseUrl);
  const name = `${databaseName(baseUrl)}_alone${i}`;
  if (!isScratchName(name)) throw new Error(`refusing database name "${name}"`);
  u.pathname = `/${name}`;
  return { url: u.toString(), name };
}

/**
 * One suite's state from run-e2e.sh's exit status and output. Only a run
 * that exited 0 and printed the suite's own `exit 0` line is PASS.
 */
export function suiteState(name, exitCode, output) {
  // The suite's own lines, matched without building a pattern from its name:
  // a line that starts with the name and then whitespace.
  const own = String(output ?? '').split('\n').filter((l) => l.startsWith(name) && /^\s/.test(l.slice(name.length)))
    .map((l) => l.slice(name.length).trim());
  const skippedLine = own.map((l) => /^SKIPPED \(([^)]*)\)/.exec(l)).find(Boolean);
  if (skippedLine) return { state: 'NOT RUN', reason: `run-e2e.sh skipped it: ${skippedLine[1]}` };
  const exitLine = own.map((l) => /^exit (\d+)\s*(.*)$/.exec(l)).find(Boolean);
  const line = exitLine ? [null, exitLine[1], exitLine[2]] : null;
  if (exitCode === 0 && line && line[1] === '0') return { state: 'PASS', reason: line[2].trim() || 'exit 0' };
  if (exitCode === 2 && !line) return { state: 'NOT RUN', reason: 'run-e2e.sh refused to start' };
  if (line) return { state: 'FAIL', reason: `exit ${line[1]}${line[2] ? ` (${line[2].trim()})` : ''}` };
  return { state: 'FAIL', reason: `run-e2e.sh exited ${exitCode} before the suite reported (migration, seed or preamble)` };
}

/** The sample's state. FAIL wins; PASS only when every sampled suite ran and passed; nothing run is NOT RUN. */
export function judgeSample(results) {
  const list = Array.isArray(results) ? results : [];
  const by = (s) => list.filter((r) => r.state === s);
  if (!list.length) return { state: 'NOT RUN', summary: 'no suite was sampled' };
  if (by('FAIL').length) return { state: 'FAIL', summary: `${by('FAIL').length} of ${list.length} failed alone: ${by('FAIL').map((r) => r.suite).join(', ')}` };
  if (by('PASS').length === list.length) return { state: 'PASS', summary: `${list.length} of ${list.length} passed alone on a fresh database` };
  if (!by('PASS').length) return { state: 'NOT RUN', summary: `none of the ${list.length} ran: ${list.map((r) => `${r.suite} (${r.reason})`).join('; ')}` };
  const other = list.filter((r) => r.state !== 'PASS');
  return { state: 'WARNING', summary: `${by('PASS').length} of ${list.length} passed alone; did not run: ${other.map((r) => `${r.suite} (${r.reason})`).join('; ')}` };
}

// ── running ────────────────────────────────────────────────────────────────

function arg(name) { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : undefined; }
const sanitize = (s) => String(s ?? '').replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '');

async function recreate(baseUrl, name, { drop = false } = {}) {
  const cmd = process.env.ALONE_RECREATE_DB;
  if (cmd) {
    const d = spawnSync(cmd, ['drop', name], { encoding: 'utf8' });
    if (d.status !== 0) throw new Error(`${cmd} drop ${name}: ${sanitize(d.stderr).slice(-400)}`);
    if (drop) return;
    const c = spawnSync(cmd, ['create', name], { encoding: 'utf8' });
    if (c.status !== 0) throw new Error(`${cmd} create ${name}: ${sanitize(c.stderr).slice(-400)}`);
    return;
  }
  const { PrismaClient } = createRequire(join(ROOT, 'apps/api/package.json'))('@prisma/client');
  const prisma = new PrismaClient({ datasourceUrl: baseUrl });
  try {
    // A name checked by isScratchName: lower-case letters, digits and _ only, so quoting it is enough.
    await prisma.$executeRawUnsafe(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
    if (!drop) await prisma.$executeRawUnsafe(`CREATE DATABASE "${name}"`);
  } finally { await prisma.$disconnect(); }
}

function runSuite(suite, url, logs) {
  return new Promise((done) => {
    const env = { ...process.env, DATABASE_URL: url, E2E_ONLY: suite, E2E_OUT: join(logs, suite) };
    const p = spawn('bash', [join(ROOT, 'scripts/run-e2e.sh')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    p.stdout.on('data', (d) => { out += d; process.stdout.write(d); });
    p.stderr.on('data', (d) => { out += d; process.stderr.write(d); });
    p.on('close', (code) => done({ code: code ?? 1, out }));
  });
}

async function main() {
  const text = readFileSync(join(ROOT, 'scripts/run-e2e.sh'), 'utf8');
  const pool = suitePool(text);
  const key = arg('--week') ?? isoWeek(new Date()).key;
  if (!isoWeekMonday(key)) { console.error(`--week ${sanitize(key)}: not an ISO week (YYYY-Www)`); process.exit(2); }
  const count = Number(arg('--count') ?? SAMPLE_SIZE);
  const named = arg('--suites');
  const all = runE2eSuites(text);
  let sample;
  if (named) {
    const suites = named.split(',').map((s) => s.trim()).filter(Boolean);
    const unknown = suites.filter((s) => !all.includes(s));
    if (unknown.length) { console.error(`not suites run-e2e.sh runs: ${unknown.map(sanitize).join(', ')}`); process.exit(2); }
    sample = { key, index: weekIndex(key), groups: null, group: null, suites, named: true };
  } else sample = sampleFor(pool, key, count);
  let commit = process.env.GITHUB_SHA ?? null;
  if (!commit) { const g = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }); commit = g.status === 0 ? g.stdout.trim() : null; }

  console.log(`Week ${sample.key} (rotation week ${sample.index}${sample.groups ? `, group ${sample.group + 1} of ${sample.groups}` : ''}), pool ${pool.length}, at ${commit ?? 'an unknown commit'}`);
  console.log(`Sample: ${sample.suites.join(', ')}`);
  const reproduce = `node scripts/e2e-alone-sample.mjs ${named ? `--suites ${sample.suites.join(',')}` : `--week ${sample.key} --count ${sample.suites.length}`}`;
  console.log(`Reproduce (at the same commit): ${reproduce}`);
  if (process.argv.includes('--list')) return;

  const out = arg('--out');
  const write = (r) => { if (!out) return; mkdirSync(dirname(resolve(out)), { recursive: true }); writeFileSync(out, `${JSON.stringify(r, null, 2)}\n`); };
  const base = {
    check: 'e2e-alone-sample', tool: { name: 'scripts/e2e-alone-sample.mjs', version: process.version },
    limitations: ['A sample: each week runs a few suites alone; a suite is sampled once in every rotation of the pool.', ...Object.entries(NOT_IN_POOL).map(([k, v]) => `${k} is not in the pool: ${v}.`)],
  };
  const dbUrl = process.env.DATABASE_URL ?? '';
  const baseName = databaseName(dbUrl);
  if (!isScratchName(baseName ?? '')) {
    const why = `refusing database "${sanitize(baseName ?? 'unset')}": DATABASE_URL must name a scratch database ("scratch" or "test" in the name)`;
    console.error(why);
    write({ ...base, state: 'UNAVAILABLE', summary: why, metrics: { week: sample.key, commit, reproduce, suites: [] }, notes: [`not run: ${sample.suites.join(', ')}`] });
    process.exit(2);
  }
  const logs = resolve(arg('--logs') ?? join(ROOT, '.e2e-logs', 'alone'));
  mkdirSync(logs, { recursive: true });
  const results = [];
  for (const [i, suite] of sample.suites.entries()) {
    const { url, name } = aloneUrl(dbUrl, i + 1);
    console.log(`\n── ${suite}, alone on ${name}`);
    const started = Date.now();
    try { await recreate(dbUrl, name); } catch (e) {
      results.push({ suite, state: 'NOT RUN', reason: `its database could not be made: ${sanitize(e.message).slice(0, 300)}`, seconds: 0 });
      continue;
    }
    const { code, out: text2 } = await runSuite(suite, url, logs);
    writeFileSync(join(logs, `${suite}.out.log`), text2);
    const s = suiteState(suite, code, text2);
    results.push({ suite, ...s, exitCode: code, seconds: Math.round((Date.now() - started) / 1000) });
    console.log(`   ${suite}: ${s.state} (${s.reason})`);
    if (!process.argv.includes('--keep')) await recreate(dbUrl, name, { drop: true }).catch((e) => console.error(`   (could not drop ${name}: ${sanitize(e.message).slice(0, 200)})`));
  }
  const j = judgeSample(results);
  const summary = `week ${sample.key}: ${j.summary}`;
  write({ ...base, state: j.state, summary, metrics: { week: sample.key, weekIndex: sample.index, group: sample.group, groups: sample.groups, pool: pool.length, poolDigest: poolDigest(pool), named: !!named, commit, reproduce, suites: results }, notes: results.filter((r) => r.state !== 'PASS').map((r) => `${r.suite}: ${r.state}: ${r.reason}`) });
  console.log(`\n${j.state}: ${summary}`);
  if (process.argv.includes('--exit-code') && j.state === 'FAIL') process.exit(1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((e) => { console.error(e); process.exit(1); });
}
