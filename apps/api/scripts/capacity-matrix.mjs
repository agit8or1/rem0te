#!/usr/bin/env node
/**
 * The capacity matrix (0.248, ops.capacity-matrix, §247;
 * docs/server-sizing.md "The capacity matrix").
 *
 * One command runs a named set of sizes (100, 500, 1,200 across 60 customers,
 * 5,000, 10,000, 25,000 simulated endpoints) through the two existing
 * benchmarks, and writes one JSON result and one markdown report:
 *
 *   bench-heartbeat.mjs  synthetic agents: heartbeat throughput and latency
 *                        percentiles, API and PostgreSQL CPU per heartbeat,
 *                        transactions, API memory, database growth after the
 *                        warm-up (inventory and automatic snapshots);
 *   bench-console.mjs    synthetic fixtures: the console's key list and page
 *                        reads at that size, the API's peak memory and CPU.
 *
 * It simulates nothing itself: both benchmarks start their own API from
 * dist/ against DATABASE_URL and remove their fixtures. Every figure is
 * **simulated** (lib/capacity.mjs BASIS) and the report says so on every table.
 *
 * Refusals (lib/capacity.mjs checkTarget, §247): a database whose name lacks
 * "scratch", the API on port 3001 or any other production or shared port,
 * https or a non-loopback API URL. Sizes above 1,200 need --dedicated-host,
 * enough memory, and no production service on the host (port 3001 answering
 * or /opt/reboot-remote present); otherwise they are NOT RUN, with the reason.
 *
 * On a shared host each size runs under `flock <lock> nice -n 19 ionice -c3`,
 * and /proc/meminfo is read every second: below MIN_AVAILABLE_MB (1.5 GB)
 * MemAvailable the size's process group is sent SIGTERM (each benchmark then
 * stops its API and removes its fixtures), the size is ABORTED and the rest
 * are NOT RUN.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/rem0te_capacity_scratch \
 *     node scripts/capacity-matrix.mjs --matrix local --lock /path/heavy.lock --out <dir>
 *
 * Options: --matrix local|full|large|ci|<id,id…>; --out <dir> (default
 * ./capacity-out); --lock <file> (default $CAPACITY_LOCK; without one, no
 * flock); --port <n> (the benchmarks' API, default 3347); --floor-mb <n>
 * (raise the memory floor; never below 1536); --dedicated-host; --no-console
 * or --no-heartbeat (one half only); --rounds <n> (heartbeat rounds, 3).
 */
import { PrismaClient } from '@prisma/client';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { clearInterval, setInterval } from 'node:timers';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BASIS, KEY_READS, MIN_AVAILABLE_MB, belowFloor, checkTarget, compareWithCalculator, hostEnvironment, parseMeminfo, planSize,
  renderMarkdown, resultJson, selectSizes, summarise,
} from './lib/capacity.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '..', '..', '..');

function args(argv) {
  const o = { matrix: null, out: 'capacity-out', lock: process.env.CAPACITY_LOCK || null, port: 3347, floorMb: MIN_AVAILABLE_MB, dedicated: false, console: true, heartbeat: true, rounds: 3 };
  for (let k = 0; k < argv.length; k++) {
    const a = argv[k], v = () => argv[++k];
    if (a === '--matrix') o.matrix = v();
    else if (a === '--out') o.out = v();
    else if (a === '--lock') o.lock = v();
    else if (a === '--port') o.port = Number(v());
    else if (a === '--floor-mb') o.floorMb = Math.max(MIN_AVAILABLE_MB, Number(v()) || MIN_AVAILABLE_MB);
    else if (a === '--rounds') o.rounds = Math.max(1, Math.min(20, Number(v()) || 3));
    else if (a === '--dedicated-host') o.dedicated = true;
    else if (a === '--no-console') o.console = false;
    else if (a === '--no-heartbeat') o.heartbeat = false;
    else { console.error(`unknown option ${String(a).slice(0, 40)}`); process.exit(2); }
  }
  return o;
}

const meminfo = () => parseMeminfo(readFileSync('/proc/meminfo', 'utf8'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function portAnswers(port) {
  return new Promise((resolve) => {
    const s = net.connect({ host: '127.0.0.1', port });
    const done = (v) => { s.destroy(); resolve(v); };
    s.once('connect', () => done(true)); s.once('error', () => done(false)); s.setTimeout(1000, () => done(false));
  });
}
/** Whether a fixed tool name is on PATH (never a value from outside). */
const has = (cmd) => { try { execFileSync('which', [cmd], { stdio: 'ignore' }); return true; } catch { return false; } };

let minAvailableMb = Infinity;
/**
 * Run one benchmark in its own process group, under flock/nice/ionice when
 * given, watching MemAvailable every second. Resolves { code, aborted }.
 */
function runBench(script, env, o) {
  const node = process.execPath;
  const cmd = [];
  if (o.lock) cmd.push('flock', o.lock);
  if (has('nice')) cmd.push('nice', '-n', '19');
  if (has('ionice')) cmd.push('ionice', '-c3');
  cmd.push(node, path.join(here, script));
  return new Promise((resolve) => {
    const child = spawn(cmd[0], cmd.slice(1), { env: { ...process.env, ...env }, stdio: ['ignore', 'inherit', 'inherit'], detached: true, cwd: path.join(here, '..') });
    let aborted = null;
    const watch = setInterval(() => {
      const m = meminfo();
      if (Number.isFinite(m.availableMb)) minAvailableMb = Math.min(minAvailableMb, m.availableMb);
      if (!aborted && belowFloor(m.availableMb, o.floorMb)) {
        aborted = `MemAvailable ${m.availableMb ?? 'unreadable'} MB fell below the ${o.floorMb} MB floor`;
        console.error(`\n!! ${aborted}: sending SIGTERM to the benchmark's process group`);
        try { process.kill(-child.pid, 'SIGTERM'); } catch { /* gone */ }
        // The benchmark removes its fixtures on SIGTERM; anything still there after a minute is killed.
        setTimeout(() => { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ } }, 60_000).unref();
      }
    }, 1000);
    child.on('exit', async (code) => {
      clearInterval(watch);
      // flock may exit before its child has finished cleaning up: wait for the whole group.
      for (let i = 0; i < 90; i++) { try { process.kill(-child.pid, 0); } catch { break; } await sleep(1000); }
      resolve({ code, aborted });
    });
  });
}

async function main() {
  const o = args(process.argv.slice(2));
  const sel = selectSizes(o.matrix);
  if (sel.error) { console.error(sel.error); process.exit(2); }
  const DB = process.env.DATABASE_URL ?? '';
  const refused = checkTarget({ databaseUrl: DB, apiPort: o.port, apiUrl: `http://127.0.0.1:${o.port}` });
  if (refused.length) { for (const r of refused) console.error(`Refusing: ${r}`); process.exit(2); }
  if (!existsSync(path.join(here, '..', 'dist', 'main.js'))) { console.error('build the API first: cd apps/api && npx nest build'); process.exit(2); }
  if (o.heartbeat && !has('sqlite3')) { console.error('bench-heartbeat needs sqlite3 installed'); process.exit(2); }
  if (await portAnswers(o.port)) { console.error(`port ${o.port} already answers; pick another with --port`); process.exit(2); }

  const productionOnHost = (await portAnswers(3001)) || existsSync('/opt/reboot-remote');
  const m0 = meminfo();
  const prisma = new PrismaClient();
  const [pg] = await prisma.$queryRaw`SELECT current_setting('server_version') AS v`;
  const dbStart = Number((await prisma.$queryRaw`SELECT pg_database_size(current_database())::bigint AS b`)[0].b);
  await prisma.$disconnect();
  const git = (a) => { try { return execFileSync('git', a, { cwd: ROOT }).toString().trim(); } catch { return null; } };
  const host = {
    cpuModel: os.cpus()[0]?.model ?? null, cpus: os.cpus().length, memTotalMb: m0.totalMb, memAvailableAtStartMb: m0.availableMb,
    os: `${os.type()} ${os.release()}`, node: process.version, postgres: pg?.v ?? null, loadAtStart: os.loadavg().map((x) => Number(x.toFixed(2))),
    productionOnHost, dedicated: o.dedicated,
    // 0.302 (ops.capacity-ci-run): where it ran, so a GitHub runner's figures are never read as a dedicated machine's.
    environment: hostEnvironment(process.env),
  };
  const version = JSON.parse(readFileSync(path.join(ROOT, 'version.json'), 'utf8')).version;
  const result = { date: new Date().toISOString(), commit: git(['rev-parse', 'HEAD']), dirty: !!git(['status', '--porcelain', '--untracked-files=no']), version, matrix: o.matrix, floorMb: o.floorMb, host, sizes: [], dbStartMb: Math.round(dbStart / 1048576) };
  const { loadSizing } = await import(path.join(ROOT, 'scripts', 'sizing.mjs'));
  const sizing = loadSizing();
  mkdirSync(o.out, { recursive: true });

  console.log(`capacity matrix "${o.matrix}": ${sel.sizes.map((s) => s.id).join(', ')}; every figure ${BASIS}`);
  let stopReason = null;
  for (const size of sel.sizes) {
    const entry = { id: size.id, endpoints: size.endpoints, customers: size.customers, status: 'NOT RUN', reason: null, summary: null, comparison: null };
    result.sizes.push(entry);
    if (stopReason) { entry.reason = stopReason; continue; }
    const plan = planSize(size, host);
    if (!plan.run) { entry.reason = plan.reason; console.log(`\n== ${size.id}: NOT RUN (${plan.reason})`); continue; }
    if (belowFloor(meminfo().availableMb, o.floorMb)) { entry.reason = `MemAvailable below the ${o.floorMb} MB floor before it started`; stopReason = 'an earlier size stopped on the memory floor'; continue; }
    console.log(`\n== ${size.id}: ${size.endpoints} endpoints across ${size.customers} customers`);
    const files = { hb: path.join(path.resolve(o.out), `heartbeat-${size.id}.json`), cb: path.join(path.resolve(o.out), `console-${size.id}.json`) };
    const common = { DATABASE_URL: DB, BENCH_API_PORT: String(o.port) };
    let hb = null, cb = null, failed = null;
    if (o.heartbeat) {
      const r = await runBench('bench-heartbeat.mjs', { ...common, BENCH_ENDPOINTS: String(size.endpoints), BENCH_CUSTOMERS: String(size.customers), BENCH_ROUNDS: String(o.rounds), BENCH_CONCURRENCY: '16', BENCH_OUT: files.hb }, o);
      if (r.aborted) { entry.status = 'ABORTED'; entry.reason = r.aborted; stopReason = 'an earlier size stopped on the memory floor'; continue; }
      if (r.code !== 0) failed = `bench-heartbeat exited ${r.code}`; else hb = JSON.parse(readFileSync(files.hb, 'utf8'));
    }
    if (o.console && !failed) {
      const r = await runBench('bench-console.mjs', { ...common, BENCH_DEVICES: String(size.endpoints), BENCH_CUSTOMERS: String(size.customers), BENCH_ROUNDS: '10', BENCH_ONLY: KEY_READS.join('|'), BENCH_EXACT: '1', BENCH_OUT: files.cb }, o);
      if (r.aborted) { entry.status = 'ABORTED'; entry.reason = r.aborted; stopReason = 'an earlier size stopped on the memory floor'; continue; }
      if (r.code !== 0) failed = `bench-console exited ${r.code}`; else cb = JSON.parse(readFileSync(files.cb, 'utf8'));
    }
    if (failed) { entry.status = 'FAILED'; entry.reason = failed; continue; }
    entry.status = 'MEASURED';
    entry.summary = summarise(size, hb, cb);
    entry.comparison = compareWithCalculator(entry.summary, sizing.calculate({ endpoints: size.endpoints, customers: size.customers }));
  }
  result.minAvailableMb = Number.isFinite(minAvailableMb) ? minAvailableMb : null;
  const stamp = result.date.slice(0, 10);
  const jsonFile = path.join(o.out, `capacity-${o.matrix.replace(/,/g, '+').replace(/[^a-z0-9x+-]/gi, '')}-${stamp}.json`);
  const mdFile = jsonFile.replace(/\.json$/, '.md');
  writeFileSync(jsonFile, JSON.stringify(resultJson(result), null, 2) + '\n');
  writeFileSync(mdFile, renderMarkdown(result));
  console.log(`\nwrote ${jsonFile} and ${mdFile}`);
  for (const s of result.sizes) console.log(`  ${s.id.padEnd(8)} ${s.status}${s.reason ? `: ${s.reason}` : ''}`);
  return result.sizes.some((s) => s.status === 'FAILED' || s.status === 'ABORTED') ? 1 : 0;
}

main().then((c) => process.exit(c), (e) => { console.error(e); process.exit(1); });
