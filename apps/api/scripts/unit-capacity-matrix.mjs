#!/usr/bin/env node
/**
 * The capacity matrix's guards and report (0.248, ops.capacity-matrix, §247).
 * Pure: imports lib/capacity.mjs only; no database, no API, no network.
 *
 *   - the matrix names 100, 500, 1,200 across 60, 5,000, 10,000 and 25,000,
 *     and only the first three may run on a shared host;
 *   - checkTarget refuses a database without "scratch", port 3001 and every
 *     other production or shared port, https, and a non-loopback API;
 *   - the memory floor cannot be lowered below 1.5 GB and fails closed when
 *     MemAvailable cannot be read;
 *   - the larger sizes are NOT RUN without a dedicated host, with production
 *     on the host, or with too little memory;
 *   - the report and the JSON label every figure simulated, show NOT RUN
 *     sizes as NOT RUN (never PASS) with their reason, carry host, commit and
 *     date, and escape table cells;
 *   - the comparison with the sizing calculator says where they disagree.
 */
import { URL } from 'node:url';
import {
  BASIS, KEY_READS, MATRIX, MIN_AVAILABLE_MB, NAMED, REFUSED_PORTS, belowFloor, cell, checkTarget, compareWithCalculator,
  hostEnvironment, parseMeminfo, planSize, renderMarkdown, resultJson, selectSizes, summarise,
} from './lib/capacity.mjs';

let pass = 0, fail = 0;
const ok = (cond, name) => { if (cond) { pass++; } else { fail++; console.error(`  ✗ ${name}`); } };
const section = (s) => console.log(`\n── ${s}`);

section('the matrix');
ok(JSON.stringify(MATRIX.map((m) => m.endpoints)) === JSON.stringify([100, 500, 1200, 5000, 10_000, 25_000]), 'sizes 100, 500, 1,200, 5,000, 10,000, 25,000');
ok(MATRIX.find((m) => m.id === '1200x60')?.customers === 60, '1,200 across 60 customers');
ok(JSON.stringify(MATRIX.filter((m) => m.local).map((m) => m.id)) === JSON.stringify(['100', '500', '1200x60']), 'only 100, 500 and 1200x60 may run on a shared host');
ok(JSON.stringify(NAMED.ci) === JSON.stringify(['100']), 'the CI matrix is the 100 size only');
ok(selectSizes('local').sizes.length === 3 && selectSizes('full').sizes.length === 6, 'local and full select 3 and 6 sizes');
ok(selectSizes('100,1200x60,100').sizes.map((s) => s.id).join() === '100,1200x60', 'a list selects each size once');
ok(/unknown size/.test(selectSizes('100,9999').error ?? ''), 'an unknown size is refused');
ok(/no matrix named/.test(selectSizes('').error ?? '') && /no matrix named/.test(selectSizes(undefined).error ?? ''), 'no matrix is refused');
ok(KEY_READS.length >= 10 && KEY_READS.every((r) => r === r.toLowerCase() && r.includes(': ')), 'key reads are exact "page: label" names');

section('refusal guards');
const good = { databaseUrl: 'postgresql://u:p@127.0.0.1:5432/rem0te_capacity_scratch', apiPort: 3347, apiUrl: 'http://127.0.0.1:3347' };
ok(checkTarget(good).length === 0, 'a scratch database, a free port and loopback http are accepted');
ok(checkTarget({ ...good, apiUrl: undefined }).length === 0, 'the API URL is optional');
ok(checkTarget({ ...good, databaseUrl: 'postgresql://u:p@127.0.0.1:5432/reboot_remote' }).some((r) => /must contain "scratch"/.test(r)), 'the production database name is refused');
ok(checkTarget({ ...good, databaseUrl: 'postgresql://u:p@127.0.0.1:5432/rem0te_bench_test' }).some((r) => /scratch/.test(r)), 'a "test" database is refused: the harness needs "scratch"');
ok(checkTarget({ ...good, databaseUrl: 'postgresql://u:p@127.0.0.1:5432/prod?x=scratch' }).some((r) => /scratch/.test(r)), '"scratch" in the query string does not count');
ok(checkTarget({ ...good, databaseUrl: '' }).some((r) => /missing/.test(r)), 'no DATABASE_URL is refused');
ok(checkTarget({ ...good, databaseUrl: 'mysql://h/x_scratch' }).some((r) => /postgres/.test(r)), 'a non-PostgreSQL URL is refused');
ok(checkTarget({ ...good, apiPort: 3001 }).some((r) => /3001 refused/.test(r)), 'port 3001 is refused');
for (const p of REFUSED_PORTS) ok(checkTarget({ ...good, apiPort: p }).length > 0, `port ${p} is refused`);
ok(REFUSED_PORTS.includes(3001) && REFUSED_PORTS.includes(3000) && REFUSED_PORTS.includes(443), 'the refused ports include 3000, 3001 and 443');
ok(checkTarget({ ...good, apiPort: 80.5 }).length > 0 && checkTarget({ ...good, apiPort: 'x' }).length > 0 && checkTarget({ ...good, apiPort: 99999 }).length > 0, 'a port that is not an integer 1024-65535 is refused');
ok(checkTarget({ ...good, apiUrl: 'https://127.0.0.1:3347' }).some((r) => /https refused/.test(r)), 'https is refused');
ok(checkTarget({ ...good, apiUrl: 'https://rmm.example.com' }).length >= 2, 'a deployed https server is refused twice over');
ok(checkTarget({ ...good, apiUrl: 'http://10.0.0.5:3347' }).some((r) => /loopback only/.test(r)), 'a non-loopback API is refused');
ok(checkTarget({ ...good, apiUrl: 'http://127.0.0.1:3001' }).some((r) => /3001/.test(r)), 'an API URL on port 3001 is refused');
ok(checkTarget({ ...good, apiUrl: 'http://localhost' }).some((r) => /port 80/.test(r)), 'an API URL on the default http port is refused');
ok(checkTarget({ ...good, apiUrl: 'ftp://127.0.0.1:3347' }).length > 0, 'another protocol is refused');
ok(checkTarget().length >= 2, 'nothing given is refused');

section('memory floor');
const mi = 'MemTotal:        8127520 kB\nMemFree:          200000 kB\nMemAvailable:    1400000 kB\n';
ok(parseMeminfo(mi).totalMb === 7937 && parseMeminfo(mi).availableMb === 1367, '/proc/meminfo is read in MB');
ok(parseMeminfo('').availableMb === null, 'missing fields read null');
ok(MIN_AVAILABLE_MB === 1536, 'the floor is 1.5 GB');
ok(belowFloor(1367) === true && belowFloor(1536) === false && belowFloor(4000) === false, 'below 1,536 MB aborts; at or above runs');
ok(belowFloor(1600, 500) === false && belowFloor(1400, 500) === true, 'a lower floor than 1.5 GB cannot be asked for');
ok(belowFloor(1800, 2048) === true, 'a higher floor can');
ok(belowFloor(null) === true && belowFloor(NaN) === true && belowFloor(undefined) === true, 'an unreadable figure fails closed');

section('which sizes run where');
const shared = { memTotalMb: 7937, productionOnHost: true, dedicated: false };
const big = { memTotalMb: 65536, productionOnHost: false, dedicated: true };
for (const id of ['100', '500', '1200x60']) ok(planSize(MATRIX.find((m) => m.id === id), shared).run, `${id} runs on the shared host`);
for (const id of ['5000', '10000', '25000']) {
  const s = MATRIX.find((m) => m.id === id);
  ok(!planSize(s, shared).run && /dedicated machine/.test(planSize(s, shared).reason), `${id} is NOT RUN on the shared host`);
  ok(!planSize(s, { ...big, productionOnHost: true }).run, `${id} is NOT RUN with production on the host, even with --dedicated-host`);
  ok(planSize(s, big).run, `${id} runs on a dedicated 64 GB host`);
}
ok(!planSize(MATRIX.find((m) => m.id === '25000'), { ...big, memTotalMb: 16384 }).run, '25,000 needs 32 GB');
ok(!planSize(MATRIX.find((m) => m.id === '1200x60'), { ...shared, memTotalMb: 2048 }).run, 'a host too small for 1,200 is refused');

section('summary and comparison');
const hb = {
  concurrency: 16, snapshots: true, idleRssMb: 300, peakRssMb: 540, warmupApiCpuMsPerDevice: 190, fixtureSeconds: 12,
  dbBytes: { before: 100 * 1048576, afterFixtures: 105 * 1048576, afterWarmup: 130 * 1048576, afterSteady: 131 * 1048576 },
  steady: [
    { perSecond: 100, p50Ms: 120, p95Ms: 200, p99Ms: 260, apiCpuMsPerHb: 40, pgCpuMsPerHb: 8, txPerHb: 25, rssMb: 500 },
    { perSecond: 110, p50Ms: 115, p95Ms: 190, p99Ms: 250, apiCpuMsPerHb: 38, pgCpuMsPerHb: 7, txPerHb: 24, rssMb: 520 },
  ],
};
const cb = { rounds: 10, customers: 60, openAlerts: 100, peakRssMb: 480, apiCpuMs: 12_345, readsSeconds: 40, dbBytes: { before: 130 * 1048576, afterFixtures: 160 * 1048576 },
  results: [{ page: 'Fleet list', label: 'First page', median: 80, p95: 95, worst: 120, samples: 10, bytes: 40_960 }, { page: 'Reports', label: 'Agent coverage', error: 'HTTP 500 | boom' }] };
const size = MATRIX.find((m) => m.id === '1200x60');
const sum = summarise(size, hb, cb);
ok(sum.basis === BASIS && sum.heartbeat.basis === BASIS && sum.console.basis === BASIS, 'every figure group says simulated');
ok(sum.heartbeat.perSecond.low === 100 && sum.heartbeat.perSecond.high === 110 && sum.heartbeat.neededPerSecond === 6.7, 'throughput range, and what 1,200 need at 180 s');
ok(sum.heartbeat.db.growthMb === 30 && sum.heartbeat.db.growthKbPerEndpoint === 25.6, 'database growth in MB and KB per endpoint');
ok(sum.console.reads[0].p50Ms === 80 && sum.console.reads[1].error && sum.console.apiCpuSecondsOverReads === 12.3, 'console reads and errors kept apart');
const half = summarise(size, null, cb);
ok(half.heartbeat === null && half.console, 'a missing half is null, never zero');
const calc = { heartbeatsPerSecond: { value: 6.67 }, apiCores: { value: 0.25, basis: 'interpolated' }, commitsPerSecond: { value: 173, basis: 'estimated' }, apiThroughputHeadroom: { value: 15.9, basis: 'interpolated' }, apiMemoryMb: { value: 513, basis: 'interpolated' } };
const cmp = compareWithCalculator(sum, calc);
ok(cmp.length === 4 && cmp.every((c) => ['agrees', 'disagrees', 'not compared'].includes(c.verdict)), 'four comparisons, each with a verdict');
ok(cmp.find((c) => /memory/.test(c.what)).verdict === 'agrees', 'memory within 25% agrees (the steady rounds, not the warm-up peak)');
ok(compareWithCalculator({ heartbeat: { ...sum.heartbeat, apiPeakRssMb: 5000 } }, calc).find((c) => /memory/.test(c.what)).verdict === 'agrees', 'the warm-up peak is not what is compared');
ok(cmp.find((c) => /heartbeats a second/.test(c.what)).verdict === 'agrees', 'throughput 100 against 106 agrees');
ok(compareWithCalculator({ heartbeat: { ...sum.heartbeat, apiRssMb: { low: 1100, high: 1200 } } }, calc).find((c) => /memory/.test(c.what)).verdict === 'disagrees', '1,200 MB against 513 disagrees');
ok(compareWithCalculator({ heartbeat: null }, calc).every((c) => c.verdict === 'not compared'), 'no measurement is not compared, never agrees');

section('the report');
const result = {
  date: '2026-12-21T01:00:00.000Z', commit: 'abc123', dirty: false, version: '0.248.0', matrix: 'full', floorMb: 1536, minAvailableMb: 2100,
  host: { cpuModel: 'Test CPU', cpus: 16, memTotalMb: 7937, os: 'Linux 6.8', node: 'v22', postgres: '16.4', loadAtStart: [1, 2, 3], productionOnHost: true },
  sizes: [
    { id: '1200x60', endpoints: 1200, customers: 60, status: 'MEASURED', reason: null, summary: sum, comparison: cmp },
    { id: '25000', endpoints: 25000, customers: 833, status: 'NOT RUN', reason: 'needs a dedicated machine (--dedicated-host); not run on the shared host', summary: null, comparison: null },
    { id: '500', endpoints: 500, customers: 17, status: 'ABORTED', reason: 'MemAvailable 1400 MB fell below the 1536 MB floor', summary: null },
  ],
};
const md = renderMarkdown(result);
ok(/^# Capacity matrix: full \(simulated\)/.test(md), 'the title says simulated');
ok(/\*\*Every figure on this page is simulated\.\*\*/.test(md) && /Not real endpoints/.test(md) && /not a production result/i.test(md), 'the page opens and closes with what simulated means');
ok(/\| Commit \| abc123 \|/.test(md) && /\| Date \| 2026-12-21T01:00:00\.000Z \|/.test(md) && /Test CPU, 16 logical CPUs, 7\.8 GB memory/.test(md), 'host, commit and date');
ok(/production service runs on this host/.test(md), 'a shared host is said');
// 0.302 (ops.capacity-ci-run): a GitHub-hosted runner is labelled as one, and the ci matrix is the 100 size only.
ok(hostEnvironment({ GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted' }) === 'github-runner' && hostEnvironment({ GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'self-hosted' }) === 'local' && hostEnvironment({}) === 'local', 'the environment: a GitHub-hosted runner only when GitHub says so');
const mdGh = renderMarkdown({ ...result, host: { ...result.host, productionOnHost: false, environment: 'github-runner' } });
ok(/\| Shared \| yes: a GitHub-hosted runner, a virtual machine on shared hardware/.test(mdGh) && /\*\*Every figure on this page is simulated\.\*\*/.test(mdGh), 'a GitHub runner\'s report says shared runner and simulated');
{
  const { readFileSync } = await import('node:fs');
  const wf = readFileSync(new URL('../../../.github/workflows/capacity.yml', import.meta.url), 'utf8');
  // An export with command substitution can hide an OpenSSL failure.
  const seed = wf.split('Migrate and seed the scratch database')[1]?.split('npx prisma migrate deploy')[0] ?? '';
  const lines = seed.split('\n').map((line) => line.trim());
  const keys = ['ENCRYPTION_KEY', 'SEED_ADMIN_PASSWORD', 'RUSTDESK_PUBLIC_KEY'];
  const exported = lines.indexOf('export ' + keys.join(' '));
  for (const [index, key] of keys.entries()) {
    const args = ['-hex 32', '-base64 18', '-base64 32'][index];
    const assigned = lines.indexOf(key + '="$(openssl rand ' + args + ')"');
    ok(assigned > lines.indexOf('set -e') && lines.includes('set -e') && assigned < exported,
      key + ' generation fails the step before export and migration');
  }
  const on = wf.slice(wf.indexOf('\non:'), wf.indexOf('\npermissions:'));
  ok(/workflow_dispatch:/.test(on) && /schedule:/.test(on) && !/\b(push|pull_request|pull_request_target|workflow_run)\b/.test(on), 'capacity.yml runs on dispatch and on a schedule only, never per push');
  ok(/node scripts\/capacity-matrix\.mjs --matrix ci /.test(wf) && !/--dedicated-host/.test(wf) && /rem0te_capacity_scratch/.test(wf), 'it runs the ci matrix (100) against a scratch database, never as a dedicated host');
  ok([...wf.matchAll(/uses: ([^\s]+)/g)].every((m) => /@[0-9a-f]{40}$/.test(m[1])), 'every action it uses is pinned by commit');
}
ok(JSON.stringify(selectSizes('ci').sizes?.map((x) => x.id) ?? selectSizes('ci').map?.((x) => x.id)) === '["100"]', 'the ci matrix is the 100 size alone');
const tables = md.split('\n').filter((l) => l.startsWith('|') && !l.startsWith('|---'));
const headers = tables.filter((l, i, a) => i === 0 || !a[i - 1]);
ok(md.split('\n## ').slice(1).filter((s) => /^(Heartbeats|Database growth|Console reads|Sizes)/.test(s)).every((s) => s.split('\n').filter((l) => /^\| [^-]/.test(l) && !/^\| (Size|Read) \|/.test(l)).every((l) => / simulated \|$/.test(l))), 'every figure row in the figure tables ends with Basis "simulated"');
ok(/\| Heartbeats \(simulated\)|## Heartbeats \(simulated\)/.test(md) && /## Database growth \(simulated\)/.test(md) && /## Console reads \(simulated\)/.test(md), 'every figure section is headed simulated');
ok(/\| 25000 \| 25,000 \| 833 \| NOT RUN: needs a dedicated machine/.test(md), 'a size not run says NOT RUN with its reason');
ok(/\| 500 \| 500 \| 17 \| ABORTED: MemAvailable 1400 MB/.test(md), 'an aborted size says so');
ok(!/\bPASS(ED)?\b/.test(md), 'the report never says PASS');
ok(/\| 1200x60 \| 6\.7 \| 100–110 \|/.test(md), 'the heartbeat row shows needed and carried');
ok(/not measured/.test(md) && !/HTTP 500 \| boom/.test(md), 'a read that failed is "not measured", and no raw error breaks the table');
ok(/## Against the sizing calculator/.test(md) && /\| agrees \|/.test(md), 'the calculator comparison is in the report');
ok(cell('a|b\nc') === 'a b c' && cell('x'.repeat(500)).length === 200, 'cells lose pipes and newlines and are bounded');
ok(tables.length > 10 && headers.length >= 1, 'the report has its tables');
const j = resultJson(result);
ok(j.basis === 'simulated' && j.realEndpoints === false && /Not real endpoints/.test(j.basisText), 'the JSON says simulated and not real endpoints');
ok(j.sizes.every((s) => s.basis === 'simulated') && j.sizes[1].status === 'NOT RUN' && j.sizes[1].summary === null, 'each JSON size is simulated, a NOT RUN size has no figures');
ok(j.commit === 'abc123' && j.date && j.host.cpus === 16 && j.kind === 'rem0te-capacity-matrix', 'the JSON carries commit, date and host');

if (process.env.SHOW_REPORT) console.log(md);
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
