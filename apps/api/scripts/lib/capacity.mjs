/**
 * The capacity matrix's pure parts (0.248, ops.capacity-matrix, §247): the
 * named sizes, the refusal guards, the memory floor, the summary of what the
 * two benchmarks wrote, and the report. No I/O, no clock: the harness
 * (apps/api/scripts/capacity-matrix.mjs) does the running, and
 * unit-capacity-matrix.mjs (CI) checks everything here.
 *
 * **Every figure the harness produces is simulated**: synthetic agents posting
 * heartbeats from one process on the same host as the API and the database.
 * Neither a real endpoint nor a real network is involved, and nothing here
 * may be presented as a real-endpoint or production result. The report and
 * the JSON say so on every figure (`basis: 'simulated'`).
 */

import { URL } from 'node:url';

/** What every figure is. One word, used verbatim in the JSON and in every report table. */
export const BASIS = 'simulated';
export const BASIS_TEXT =
  'Simulated means synthetic agents (apps/api/scripts/bench-heartbeat.mjs) and synthetic fixtures (bench-console.mjs) on one host, ' +
  'with the API and PostgreSQL on the same machine. Not real endpoints, not a real network, not a production result.';

/** Ports a scratch API may never take: production (3000 web, 3001 API), the docs stack and TLS. */
export const REFUSED_PORTS = Object.freeze([80, 443, 3000, 3001, 3201, 3202, 4000, 4001]);
/** The memory floor: below this much MemAvailable the run is aborted (the host is shared with production). */
export const MIN_AVAILABLE_MB = 1536;

/**
 * The named sizes. `local` sizes may run on a shared host (under the floor
 * above, `flock`, `nice` and `ionice`); the rest need a dedicated machine
 * with at least `minMemGb` and no production service on it, and are refused
 * otherwise (NOT RUN, with the reason).
 * Customers: one per 30 endpoints, as bench-console always used, except the
 * 1,200 shape, which is the owner's 60.
 */
export const MATRIX = Object.freeze([
  { id: '100', endpoints: 100, customers: 4, local: true, minMemGb: 4 },
  { id: '500', endpoints: 500, customers: 17, local: true, minMemGb: 4 },
  { id: '1200x60', endpoints: 1200, customers: 60, local: true, minMemGb: 6 },
  { id: '5000', endpoints: 5000, customers: 167, local: false, minMemGb: 16 },
  { id: '10000', endpoints: 10_000, customers: 333, local: false, minMemGb: 16 },
  { id: '25000', endpoints: 25_000, customers: 833, local: false, minMemGb: 32 },
]);
export const NAMED = Object.freeze({
  local: ['100', '500', '1200x60'],
  full: MATRIX.map((s) => s.id),
  large: ['5000', '10000', '25000'],
  ci: ['100'],
});

/** The console reads timed at every size (bench-console.mjs labels, exact match). */
export const KEY_READS = Object.freeze([
  'every page (the shell): signed-in user',
  'dashboard (with the work queue): overview',
  'fleet list: first page, default sort (50 rows)',
  'fleet list: 200 rows',
  'fleet list: search by name',
  'fleet list: filter: offline',
  'alerts: active alerts (100)',
  'search: palette: device name prefix',
  'reports: device health',
  'reports: patch compliance',
  'reports: agent coverage',
  'security reports: center summary',
  'elsewhere: customers',
]);

/** "local", "full", "large", "ci" or a comma list of size ids; anything unknown is refused. */
export function selectSizes(spec) {
  const s = String(spec ?? '').trim();
  if (!s) return { error: 'no matrix named: use --matrix local|full|large|ci or a list such as 100,500,1200x60' };
  const ids = Object.hasOwn(NAMED, s) ? NAMED[s] : s.split(',').map((x) => x.trim()).filter(Boolean);
  const out = [];
  for (const id of ids) {
    const size = MATRIX.find((m) => m.id === id);
    if (!size) return { error: `unknown size "${id.slice(0, 40)}": the matrix is ${MATRIX.map((m) => m.id).join(', ')}` };
    if (!out.includes(size)) out.push(size);
  }
  return { sizes: out };
}

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

/**
 * Every reason to refuse the target; empty means it may run.
 *   databaseUrl  must be postgres(ql)://, and its database name must contain "scratch".
 *   apiPort      the port the benchmarks' own API takes: an integer 1024–65535, never a refused port.
 *   apiUrl       optional, the API the harness would talk to: http on loopback only (https is refused:
 *                a TLS endpoint is a deployed server), never a refused port.
 */
export function checkTarget({ databaseUrl, apiPort, apiUrl } = {}) {
  const why = [];
  let u = null;
  try { u = new URL(String(databaseUrl ?? '')); } catch { /* below */ }
  if (!u) why.push('DATABASE_URL is missing or is not a URL');
  else {
    if (!/^postgres(ql)?:$/.test(u.protocol)) why.push(`DATABASE_URL must be postgres:// or postgresql://, not ${u.protocol}`);
    const name = decodeURIComponent(u.pathname.replace(/^\//, ''));
    if (!/scratch/i.test(name)) why.push(`database "${name.slice(0, 60)}" refused: its name must contain "scratch"`);
  }
  const port = Number(apiPort);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) why.push(`API port ${String(apiPort).slice(0, 12)} refused: an integer 1024-65535`);
  else if (REFUSED_PORTS.includes(port)) why.push(`API port ${port} refused: production or a shared stack uses it`);
  if (apiUrl !== undefined && apiUrl !== null && apiUrl !== '') {
    let a = null;
    try { a = new URL(String(apiUrl)); } catch { /* below */ }
    if (!a) why.push('API URL is not a URL');
    else {
      if (a.protocol === 'https:') why.push('https refused: the harness runs only against a local scratch API over http');
      else if (a.protocol !== 'http:') why.push(`API URL protocol ${a.protocol} refused`);
      if (!LOOPBACK.has(a.hostname)) why.push(`API host ${a.hostname.slice(0, 60)} refused: loopback only`);
      const ap = Number(a.port || (a.protocol === 'https:' ? 443 : 80));
      if (REFUSED_PORTS.includes(ap)) why.push(`API URL port ${ap} refused: production or a shared stack uses it`);
    }
  }
  return why;
}

/** MemAvailable and MemTotal from /proc/meminfo's text, MB (null when absent). */
export function parseMeminfo(text) {
  // Fixed expressions, not one built from a name (Semgrep regex-dos).
  const mb = (m) => (m ? Math.floor(Number(m[1]) / 1024) : null);
  const t = String(text ?? '');
  return { availableMb: mb(/^MemAvailable:\s+(\d+) kB/m.exec(t)), totalMb: mb(/^MemTotal:\s+(\d+) kB/m.exec(t)) };
}

/** true when the run must stop: below the floor, or the figure cannot be read (fail closed). */
export function belowFloor(availableMb, floorMb = MIN_AVAILABLE_MB) {
  return !(Number.isFinite(availableMb) && availableMb >= Math.max(MIN_AVAILABLE_MB, floorMb));
}

/**
 * Whether a size may run on this host, and if not why (the report's NOT RUN reason).
 * host: { memTotalMb, productionOnHost, dedicated }.
 */
export function planSize(size, host) {
  if (!size.local) {
    if (!host.dedicated) return { run: false, reason: 'needs a dedicated machine (--dedicated-host); not run on the shared host' };
    if (host.productionOnHost) return { run: false, reason: 'a production service is on this host (port 3001 answers or /opt/reboot-remote exists)' };
  }
  if (!(host.memTotalMb >= size.minMemGb * 1024 * 0.95)) return { run: false, reason: `needs at least ${size.minMemGb} GB of memory; this host has ${Math.round((host.memTotalMb ?? 0) / 1024)} GB` };
  return { run: true, reason: null };
}

const median = (xs) => { const s = xs.filter(Number.isFinite).sort((a, b) => a - b); return s.length ? s[Math.floor((s.length - 1) / 2)] : null; };
const range = (xs) => { const s = xs.filter(Number.isFinite); return s.length ? { low: Math.min(...s), high: Math.max(...s) } : null; };
const r1 = (x) => (Number.isFinite(x) ? Math.round(x * 10) / 10 : null);

/**
 * One size's figures from what bench-heartbeat.mjs and bench-console.mjs
 * wrote (either may be missing: that half is then null, never zero).
 */
export function summarise(size, hb, cb) {
  const out = { size: size.id, endpoints: size.endpoints, customers: size.customers, basis: BASIS, heartbeat: null, console: null };
  if (hb) {
    const st = hb.steady ?? [];
    const db = hb.dbBytes ?? {};
    out.heartbeat = {
      basis: BASIS,
      rounds: st.length, concurrency: hb.concurrency, snapshots: hb.snapshots,
      perSecond: range(st.map((r) => r.perSecond)),
      neededPerSecond: r1(size.endpoints / 180),
      p50Ms: range(st.map((r) => r.p50Ms)), p95Ms: range(st.map((r) => r.p95Ms)), p99Ms: range(st.map((r) => r.p99Ms)),
      apiCpuMsPerHb: range(st.map((r) => r.apiCpuMsPerHb)), pgCpuMsPerHb: range(st.map((r) => r.pgCpuMsPerHb)),
      txPerHb: range(st.map((r) => r.txPerHb)),
      apiIdleRssMb: r1(hb.idleRssMb), apiPeakRssMb: r1(hb.peakRssMb), apiRssMb: range(st.map((r) => r.rssMb)),
      warmupApiCpuMsPerDevice: r1(hb.warmupApiCpuMsPerDevice),
      db: {
        beforeMb: r1(db.before / 1048576), afterFixturesMb: r1(db.afterFixtures / 1048576), afterWarmupMb: r1(db.afterWarmup / 1048576),
        growthMb: r1((db.afterWarmup - db.before) / 1048576),
        growthKbPerEndpoint: r1((db.afterWarmup - db.before) / 1024 / size.endpoints),
      },
      fixtureSeconds: r1(hb.fixtureSeconds),
    };
  }
  if (cb) {
    const db = cb.dbBytes ?? {};
    out.console = {
      basis: BASIS,
      rounds: cb.rounds, customers: cb.customers, openAlerts: cb.openAlerts,
      apiPeakRssMb: cb.peakRssMb ?? null,
      apiCpuSecondsOverReads: r1(cb.apiCpuMs / 1000), readsSeconds: r1(cb.readsSeconds),
      db: { beforeMb: r1(db.before / 1048576), afterFixturesMb: r1(db.afterFixtures / 1048576), growthMb: r1((db.afterFixtures - db.before) / 1048576) },
      reads: (cb.results ?? []).map((x) => (x.error
        ? { read: `${x.page}: ${x.label}`, error: String(x.error).slice(0, 200) }
        : { read: `${x.page}: ${x.label}`, p50Ms: r1(x.median), p95Ms: r1(x.p95), worstMs: r1(x.worst), samples: x.samples, kb: r1(x.bytes / 1024) })),
    };
  }
  return out;
}

/**
 * What the sizing calculator (apps/web/lib/sizing.ts) assumes at a size,
 * beside what the run measured: where they disagree by more than `tolerance`
 * (a fraction), it says so. `calc` is calculate()'s answer; `m` a summary.
 */
export function compareWithCalculator(m, calc, tolerance = 0.25) {
  const rows = [];
  const add = (what, measured, assumed, unit, basis) => {
    if (measured == null || assumed == null) { rows.push({ what, measured, assumed, unit, calcBasis: basis ?? null, verdict: 'not compared' }); return; }
    const off = assumed === 0 ? null : (measured - assumed) / assumed;
    rows.push({ what, measured, assumed, unit, calcBasis: basis ?? null, offPercent: off == null ? null : Math.round(off * 100), verdict: off != null && Math.abs(off) > tolerance ? 'disagrees' : 'agrees' });
  };
  const hb = m.heartbeat;
  const midpoint = (r) => (r ? (r.low + r.high) / 2 : null);
  add('API CPU per heartbeat', r1(midpoint(hb?.apiCpuMsPerHb)), calc?.apiCores ? r1((calc.apiCores.value * 1000) / calc.heartbeatsPerSecond.value) : null, 'ms', calc?.apiCores?.basis);
  add('Transactions per heartbeat', r1(midpoint(hb?.txPerHb)), calc?.commitsPerSecond ? r1(calc.commitsPerSecond.value / calc.heartbeatsPerSecond.value) : null, 'per heartbeat', calc?.commitsPerSecond?.basis);
  add('One API process, heartbeats a second (lowest round)', r1(hb?.perSecond?.low), calc?.apiThroughputHeadroom ? r1(calc.apiThroughputHeadroom.value * calc.heartbeatsPerSecond.value) : null, 'per second', calc?.apiThroughputHeadroom?.basis);
  // The steady rounds' highest RSS, as server-sizing.md's 510 / 575 MB were read "under this load";
  // the peak (the warm-up's inventories and snapshots) is in the heartbeat table beside it.
  add('API resident memory (steady rounds, highest)', r1(hb?.apiRssMb?.high), calc?.apiMemoryMb?.value ?? null, 'MB', calc?.apiMemoryMb?.basis);
  return rows;
}

const fmtR = (r, d = 0) => (r ? (r.low.toFixed(d) === r.high.toFixed(d) ? r.low.toFixed(d) : `${r.low.toFixed(d)}–${r.high.toFixed(d)}`) : 'n/a');
const fmt = (x, d = 0) => (Number.isFinite(x) ? x.toFixed(d) : 'n/a');
/** Text for a markdown table cell: no pipes, no newlines, bounded. */
export const cell = (s) => String(s ?? '').replace(/[|\r\n]+/g, ' ').slice(0, 200);

/**
 * The markdown report. Every table carries a Basis column that reads
 * "simulated", and the page opens with what that means.
 * result: { date, commit, dirty, host, matrix, floorMb, sizes: [{ id, endpoints, customers, status, reason, summary, comparison }] }
 */
/** 0.302 (ops.capacity-ci-run): 'github-runner' on a GitHub-hosted runner (GITHUB_ACTIONS and RUNNER_ENVIRONMENT=github-hosted), else 'local'. */
export function hostEnvironment(env) {
  return env?.GITHUB_ACTIONS === 'true' && env?.RUNNER_ENVIRONMENT === 'github-hosted' ? 'github-runner' : 'local';
}

export function renderMarkdown(result) {
  const h = result.host ?? {};
  const L = [];
  L.push(`# Capacity matrix: ${cell(result.matrix)} (simulated)`, '');
  L.push(`> **Every figure on this page is simulated.** ${BASIS_TEXT} Real fleets have not been measured at these sizes.`, '');
  L.push('| Run | |', '|---|---|');
  L.push(`| Date | ${cell(result.date)} |`);
  L.push(`| Commit | ${cell(result.commit)}${result.dirty ? ' (with uncommitted changes)' : ''} |`);
  L.push(`| Version | ${cell(result.version)} |`);
  L.push(`| Host | ${cell(h.cpuModel)}, ${fmt(h.cpus)} logical CPUs, ${fmt((h.memTotalMb ?? NaN) / 1024, 1)} GB memory, ${cell(h.os)} |`);
  L.push(`| Shared | ${h.environment === 'github-runner' ? 'yes: a GitHub-hosted runner, a virtual machine on shared hardware; its figures move from run to run and are not a dedicated machine\'s' : h.productionOnHost ? 'yes: a production service runs on this host; the run was niced and its figures include contention' : 'no production service detected'} |`);
  L.push(`| Node / PostgreSQL | ${cell(h.node)} / ${cell(h.postgres)} |`);
  L.push(`| Load average at start | ${cell((h.loadAtStart ?? []).join(', '))} |`);
  L.push(`| Memory floor | the run aborts when MemAvailable falls below ${fmt(result.floorMb)} MB; lowest seen ${fmt(result.minAvailableMb)} MB |`);
  L.push('');
  L.push('## Sizes', '', '| Size | Endpoints | Customers | Status | Basis |', '|---|---|---|---|---|');
  for (const s of result.sizes) L.push(`| ${cell(s.id)} | ${s.endpoints.toLocaleString('en-US')} | ${s.customers} | ${cell(s.status)}${s.reason ? `: ${cell(s.reason)}` : ''} | ${BASIS} |`);
  L.push('');
  L.push('MEASURED means the run finished; NOT RUN, ABORTED and FAILED sizes have no figures and are never read as a pass.', '');
  const ran = result.sizes.filter((s) => s.summary);
  if (ran.some((s) => s.summary.heartbeat)) {
    L.push('## Heartbeats (simulated)', '');
    L.push('| Size | Needed /s | Carried /s | p50 ms | p95 ms | p99 ms | API CPU ms/hb | PG CPU ms/hb | Tx/hb | API RSS idle / steady / peak MB | Basis |');
    L.push('|---|---|---|---|---|---|---|---|---|---|---|');
    for (const s of ran) {
      const x = s.summary.heartbeat; if (!x) continue;
      L.push(`| ${cell(s.id)} | ${fmt(x.neededPerSecond, 1)} | ${fmtR(x.perSecond)} | ${fmtR(x.p50Ms)} | ${fmtR(x.p95Ms)} | ${fmtR(x.p99Ms)} | ${fmtR(x.apiCpuMsPerHb, 1)} | ${fmtR(x.pgCpuMsPerHb, 1)} | ${fmtR(x.txPerHb, 1)} | ${fmt(x.apiIdleRssMb)} / ${fmtR(x.apiRssMb)} / ${fmt(x.apiPeakRssMb)} | ${BASIS} |`);
    }
    L.push('', '## Database growth (simulated)', '', 'After one inventory (150 applications) and the three automatic snapshots per endpoint, as bench-heartbeat warms up.', '');
    L.push('| Size | Before MB | After fixtures MB | After warm-up MB | Growth MB | KB per endpoint | Basis |', '|---|---|---|---|---|---|---|');
    for (const s of ran) {
      const d = s.summary.heartbeat?.db; if (!d) continue;
      L.push(`| ${cell(s.id)} | ${fmt(d.beforeMb, 1)} | ${fmt(d.afterFixturesMb, 1)} | ${fmt(d.afterWarmupMb, 1)} | ${fmt(d.growthMb, 1)} | ${fmt(d.growthKbPerEndpoint, 1)} | ${BASIS} |`);
    }
    L.push('');
  }
  if (ran.some((s) => s.summary.console)) {
    L.push('## Console reads (simulated)', '', 'Median and p95 at the client, as a Platform Admin (who sees every device), over bench-console\'s synthetic fixtures.', '');
    const reads = [...new Set(ran.flatMap((s) => (s.summary.console?.reads ?? []).map((r) => r.read)))];
    L.push(`| Read | ${ran.map((s) => `${cell(s.id)} p50 / p95 ms`).join(' | ')} | Basis |`);
    L.push(`|---|${ran.map(() => '---|').join('')}---|`);
    for (const rd of reads) {
      L.push(`| ${cell(rd)} | ${ran.map((s) => { const r = s.summary.console?.reads.find((q) => q.read === rd); return !r ? 'n/a' : r.error ? 'not measured' : `${fmt(r.p50Ms)} / ${fmt(r.p95Ms)}`; }).join(' | ')} | ${BASIS} |`);
    }
    L.push('', 'Reads took s is wall time over every timed read, including any wait the API\'s rate limit asked for.', '', '| Size | API peak RSS MB | API CPU s over the reads | Reads took s | Fixtures added MB | Basis |', '|---|---|---|---|---|---|');
    for (const s of ran) {
      const c = s.summary.console; if (!c) continue;
      L.push(`| ${cell(s.id)} | ${fmt(c.apiPeakRssMb)} | ${fmt(c.apiCpuSecondsOverReads, 1)} | ${fmt(c.readsSeconds, 1)} | ${fmt(c.db?.growthMb, 1)} | ${BASIS} |`);
    }
    L.push('');
  }
  const cmp = ran.filter((s) => s.comparison?.length);
  if (cmp.length) {
    L.push('## Against the sizing calculator', '', 'What apps/web/lib/sizing.ts assumes at the same size, beside the simulated figure. "Disagrees" is more than 25% apart.', '');
    L.push('| Size | Figure | Simulated | Calculator | Calculator basis | Apart | Verdict |', '|---|---|---|---|---|---|---|');
    for (const s of cmp) for (const c of s.comparison) L.push(`| ${cell(s.id)} | ${cell(c.what)} (${cell(c.unit)}) | ${fmt(c.measured, 1)} | ${fmt(c.assumed, 1)} | ${cell(c.calcBasis)} | ${c.offPercent == null ? 'n/a' : `${c.offPercent > 0 ? '+' : ''}${c.offPercent}%`} | ${cell(c.verdict)} |`);
    L.push('');
  }
  L.push('## What this is not', '');
  L.push('- Not real endpoints: the agents are one Node process posting the heartbeat a current agent sends, from loopback, with a distinct client address each.');
  L.push('- Not a real network: no TLS, no proxy, no latency between agent and server.');
  L.push('- Not a production result, and not lab-proven: on a shared host the figures move with the host\'s other work.');
  L.push('');
  return L.join('\n');
}

/** The machine-readable result: the same content, with the basis on every figure group. */
export function resultJson(result) {
  return {
    schema: 1, kind: 'rem0te-capacity-matrix', basis: BASIS, basisText: BASIS_TEXT, realEndpoints: false,
    date: result.date, commit: result.commit, dirty: !!result.dirty, version: result.version, matrix: result.matrix,
    floorMb: result.floorMb, minAvailableMb: result.minAvailableMb, host: result.host,
    sizes: result.sizes.map((s) => ({ id: s.id, endpoints: s.endpoints, customers: s.customers, status: s.status, reason: s.reason ?? null, basis: BASIS, summary: s.summary ?? null, comparison: s.comparison ?? null })),
  };
}
