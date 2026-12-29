#!/usr/bin/env node
// Tests for 0.239 (§235, ops.sizing-calculator): the server sizing calculator,
// apps/web/lib/sizing.ts, and its command line, scripts/sizing.mjs.
//
//   node apps/web/scripts/unit-sizing.mjs
//
// The module is pure (no imports), so it is transpiled with the workspace's
// TypeScript and run as it is (scripts/sizing.mjs loads it the same way).
// Fixtures are the figures docs/server-sizing.md and docs/metric-history.md
// record: the calculator must reproduce the measured heartbeat load at 1,000
// and 5,000 devices, the measured memory at 1,000, 5,000, 10,000 and 25,000,
// the measured metric-history storage at 1,000, the documented recommendation
// at 50, 250, 1,000 and 5,000, and the per-device growth the page estimates.
// 1,200 has no kept measurement (the 0.108 console run's 1,200 figures were
// not kept and heartbeats were not run there): it is interpolated and says
// so. Above 5,000 every heartbeat figure says extrapolated. Every figure
// names its basis and source; relay bandwidth is RustDesk's documented range.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, '..', '..', '..');
const { loadSizing } = await import(join(ROOT, 'scripts', 'sizing.mjs'));
const S = loadSizing();

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const within = (v, lo, hi) => v >= lo && v <= hi;
const doc = readFileSync(join(ROOT, 'docs', 'server-sizing.md'), 'utf8');
const mh = readFileSync(join(ROOT, 'docs', 'metric-history.md'), 'utf8');

// ── The coefficients are the documented measurements ───────────────────────
{
  check('doc: 35–39 ms at 1,000 and 46–51 ms at 5,000 per heartbeat are what the page records', /≈ 35–39 ms/.test(doc) && /46–51 ms\s+of API CPU each/.test(doc));
  check('coefficient: API ms per heartbeat', j(S.API_MS_PER_HEARTBEAT) === j([{ devices: 1000, low: 35, high: 39 }, { devices: 5000, low: 46, high: 51 }]));
  check('doc + coefficient: throughput 109–136 at 1,000, 49–72 at 5,000', /109–136 \/s at 16 in flight/.test(doc) && /49–72 heartbeats a second/.test(doc) && j(S.API_THROUGHPUT) === j([{ devices: 1000, low: 109, high: 136 }, { devices: 5000, low: 49, high: 72 }]));
  check('doc + coefficient: PostgreSQL 7–9 ms', /≈ 7–9 ms/.test(doc) && j(S.PG_MS_PER_HEARTBEAT) === j({ low: 7, high: 9 }));
  check('doc + coefficient: memory 300 idle, 510 at 1,000, 575 at 5,000, 935 at 10,000, 1,302 at 25,000',
    /≈ 300 MB idle, 415–510 MB/.test(doc) && /RSS ≈ 575 MB/.test(doc) && /1,302 MB, against 935 MB at 10,000/.test(doc)
    && j(S.API_RSS_MB.map((p) => [p.devices, p.mb])) === j([[0, 300], [1000, 510], [5000, 575], [10000, 935], [25000, 1302]]));
  for (const [k, v] of Object.entries({ endpoint: 531, rustdeskNode: 634, enrollment: 274, inventory: 4266, command: 472, change: 196, alert: 466, alertEvent: 174, session: 369, sessionEvent: 209, diagnostic: 4491 })) {
    check(`row size ${k}: ${v} bytes, as measured`, S.ROW_BYTES[k] === v && doc.includes(`| ${v.toLocaleString('en-US')}`));
  }
  check('row sizes: metric tables 196 / 223 / 200 bytes, as measured', S.ROW_BYTES.metricRaw === 196 && S.ROW_BYTES.metricHourly === 223 && S.ROW_BYTES.diskSample === 200 && /\| 196 B \|/.test(mh) && /\| 223 B \|/.test(mh) && /\| 200 B \|/.test(mh));
  check('tiers: the documented short answer, exactly', j(S.TIERS.map((t) => [t.devices, t.vcpu, t.ramGb, t.diskGb])) === j([[50, 2, 2, 20], [250, 2, 4, 40], [1000, 4, 8, 80], [5000, 8, 16, 200]])
    && /\| 5,000 \| 8 \| 16 GB \| 200 GB \|/.test(doc) && /\| 1,000 \| 4 \| 8 GB \| 80 GB \|/.test(doc));
  check('relay: RustDesk\'s documented 30 K/s–3 M/s, ~100 K/s office, and it says Rem0te did not measure it', j(S.RELAY_PER_SESSION_KBPS) === j({ low: 30, typical: 100, high: 3000 }) && /RustDesk documentation/.test(S.RELAY_SOURCE) && /Not measured by Rem0te/.test(S.RELAY_SOURCE));
  const lim = readFileSync(join(ROOT, 'apps', 'api', 'src', 'remote-ops', 'limits.ts'), 'utf8');
  check('transcript cap: 1 MB + 8 MB, the terminal\'s own limits', /TERMINAL_SESSION_INPUT_MAX = 1024 \* 1024;/.test(lim) && /TERMINAL_SESSION_OUTPUT_MAX = 8 \* 1024 \* 1024;/.test(lim) && S.TRANSCRIPT_MAX_BYTES === 9 * 1024 * 1024);
}

// ── Reproducing the measured points ─────────────────────────────────────────
{
  const r = S.calculate({ endpoints: 1000 });
  check('1,000: 5.6 heartbeats a second (the page\'s 1,000 ÷ 180)', r.heartbeatsPerSecond.value === 5.56, j(r.heartbeatsPerSecond));
  check('1,000: about 0.2 of a core of API CPU, measured coefficient', within(r.apiCores.value, 0.19, 0.22) && r.apiCores.low === 0.19 && r.apiCores.high === 0.22 && r.apiCores.basis === 'measured', j(r.apiCores));
  check('1,000: 510 MB of API memory, measured', r.apiMemoryMb.value === 510 && r.apiMemoryMb.basis === 'measured');
  check('1,000: the documented 4 vCPU / 8 GB / 80 GB / 2 GB shared_buffers', r.recommended.vcpu.value === 4 && r.recommended.ramGb.value === 8 && r.recommended.diskGb.value === 80 && r.recommended.sharedBuffers === '2 GB' && r.recommended.vcpu.basis === 'documented');
  const parts = Object.fromEntries(r.database.parts.map((p) => [p.name.split(' (')[0], p.mb]));
  check('1,000: metric history ≈ 770 MB as measured (180 + 450 + 137 MB)', within(parts['Metric samples, raw'], 170, 190) && within(parts['Metric hourly roll-ups'], 430, 470) && within(parts['Volume samples'], 130, 145), j(parts));
  check('1,000: commands ≈ 0.25 MB and changes ≈ 0.16 MB per device, as the page estimates', within(parts['Agent commands'], 230, 260) && within(parts['Inventory changes'], 145, 160), j(parts));
  check('1,000: sessions ≈ 0.11 MB per device a year, kept for ever', within((r.database.growthMbPerMonth.value * 12) / 1000, 0.1, 0.12), j(r.database.growthMbPerMonth));
  check('1,000: not extrapolated; one process has ≈ 20× headroom', !r.extrapolated && within(r.apiThroughputHeadroom.value, 19, 20) && r.warnings.length === 0, j(r.warnings));
}
{
  const r = S.calculate({ endpoints: 5000 });
  check('5,000: 27.8 heartbeats a second', within(r.heartbeatsPerSecond.value, 27.77, 27.79), j(r.heartbeatsPerSecond));
  check('5,000: about 1.4 cores of API CPU (46–51 ms each), measured coefficient', within(r.apiCores.value, 1.3, 1.42) && r.apiCores.low === 1.28 && r.apiCores.high === 1.42 && r.apiCores.basis === 'measured', j(r.apiCores));
  check('5,000: one process carried 49+ a second, 1.8× what is needed', r.apiThroughputHeadroom.value === 1.8 && r.apiThroughputHeadroom.basis === 'measured', j(r.apiThroughputHeadroom));
  check('5,000: ≈ 670 commits a second (24 per heartbeat)', within(r.commitsPerSecond.value, 650, 730), j(r.commitsPerSecond));
  check('5,000: 575 MB of API memory, measured', r.apiMemoryMb.value === 575 && r.apiMemoryMb.basis === 'measured');
  check('5,000: the documented 8 vCPU / 16 GB / 200 GB', r.recommended.vcpu.value === 8 && r.recommended.ramGb.value === 16 && r.recommended.diskGb.value === 200 && r.recommended.vcpu.basis === 'documented');
  check('5,000: still not extrapolated', !r.extrapolated && !r.warnings.some((w) => /extrapolated/.test(w)));
  check('5,000: ≈ 0.35 Mbit/s of heartbeat traffic, as the page estimates', within(r.apiTrafficMbit.value, 0.3, 0.36), j(r.apiTrafficMbit));
}
{
  for (const [n, v, ram, disk] of [[50, 2, 2, 20], [250, 2, 4, 40]]) {
    const r = S.calculate({ endpoints: n });
    check(`${n}: the documented ${v} vCPU / ${ram} GB / ${disk} GB`, r.recommended.vcpu.value === v && r.recommended.ramGb.value === ram && r.recommended.diskGb.value === disk);
  }
  const r = S.calculate({ endpoints: 10 });
  check('below 50: the 50-device size, and the per-heartbeat cost marked estimated (not measured that small)', r.recommended.vcpu.value === 2 && r.apiCores.basis === 'estimated');
}
{
  const r = S.calculate({ endpoints: 1200, customers: 60 });
  check('1,200: nothing measured there, so interpolated and said so', r.apiCores.basis === 'interpolated' && r.recommended.vcpu.basis === 'interpolated' && r.apiMemoryMb.basis === 'interpolated');
  check('1,200: between the 1,000 and 5,000 figures', within(r.apiCores.value, 0.2, 0.3) && r.recommended.vcpu.value >= 4 && r.recommended.vcpu.value <= 8 && r.recommended.ramGb.value >= 8 && r.recommended.ramGb.value <= 16);
  check('1,200 / 60 customers: customers have no measured effect, and the note says the 60-customer shape was not run', r.notes.some((x) => /60-customer shape at 1,200 devices has not been run/.test(x)));
}
{
  for (const n of [5001, 10000, 25000]) {
    const r = S.calculate({ endpoints: n });
    check(`${n}: extrapolated, with a warning naming ops.capacity-matrix`, r.extrapolated && r.apiCores.basis === 'extrapolated' && r.recommended.vcpu.basis === 'extrapolated' && r.warnings.some((w) => /ops\.capacity-matrix/.test(w)), j(r.warnings));
  }
  const r10 = S.calculate({ endpoints: 10000 });
  check('10,000: memory is the console benchmark\'s measured 935 MB', r10.apiMemoryMb.value === 935 && r10.apiMemoryMb.basis === 'measured' && /bench-console/.test(r10.apiMemoryMb.source));
  check('10,000: 55.6 heartbeats a second is past one process\'s measured 49: warned, never a second process', r10.warnings.some((w) => /two API processes is not supported/.test(w)), j(r10.warnings));
  check('25,000: throughput is held at the 5,000 measurement, not run down to zero', S.calculate({ endpoints: 25000 }).apiThroughputHeadroom.value > 0.3);
  const slow = S.calculate({ endpoints: 10000, heartbeatSeconds: 600 });
  check('a longer heartbeat is a what-if, sized as the equivalent load (10,000 at 600 s = 3,000 at 180 s), and noted', slow.loadDevices === 3000 && !slow.extrapolated && slow.notes.some((x) => /what-if/.test(x)));
}
{
  // Retention moves the database, the way the windows say.
  const a = S.calculate({ endpoints: 1000 }), b = S.calculate({ endpoints: 1000, metricHourlyDays: 400 });
  const hourly = (r) => r.database.parts.find((p) => p.name.startsWith('Metric hourly')).mb;
  check('METRIC_HOURLY_DAYS 400: ≈ 3.2 GB of metric history per 1,000 (metric-history.md), from 90 days\' ≈ 0.46 GB hourly', within(hourly(b) / hourly(a), 4.4, 4.5) && within(b.database.retainedGb.value - a.database.retainedGb.value, 1.9, 2.1), `${hourly(a)} → ${hourly(b)}`);
  const c = S.calculate({ endpoints: 1000, commandDays: 7 });
  check('RETENTION_COMMAND_DAYS 7 shrinks commands to 7/90', within(c.database.parts.find((p) => p.name.startsWith('Agent commands')).mb, 18, 20));
  const t = S.calculate({ endpoints: 1000, transcriptSessionsMonth: 100, transcriptDays: 30 });
  check('transcripts: an upper bound from the caps (100 × 9 MB ≈ 0.88 GB), never a typical size', t.transcriptsMaxGb.value === 0.88 && /upper bound/.test(t.transcriptsMaxGb.source));
}
{
  const r = S.calculate({ endpoints: 1000, concurrentSessions: 10, relayedPercent: 50 });
  check('relay: 5 relayed sessions → 1.2–120 Mbit/s, ≈ 4 for office work, documented', r.relayMbit.low === 1.2 && r.relayMbit.value === 4 && r.relayMbit.high === 120 && r.relayMbit.basis === 'documented', j(r.relayMbit));
  check('relay: no sessions, no bandwidth', S.calculate({ concurrentSessions: 0 }).relayMbit.high === 0);
}
{
  // Inputs, honesty of every figure.
  const r = S.calculate({ endpoints: -5, heartbeatSeconds: 'x', metricHourlyDays: 9999, relayedPercent: 150 });
  check('inputs: clamped to the server\'s own bounds; junk takes the default', r.input.endpoints === 1 && r.input.heartbeatSeconds === 180 && r.input.metricHourlyDays === 400 && r.input.relayedPercent === 100);
  const figs = (x) => [x.heartbeatsPerSecond, x.apiCores, x.postgresCores, x.commitsPerSecond, x.apiThroughputHeadroom, x.apiMemoryMb, x.recommended.vcpu, x.recommended.ramGb, x.recommended.diskGb, x.database.retainedGb, x.database.growthMbPerMonth, x.transcriptsMaxGb, x.relayMbit, x.apiTrafficMbit];
  const all = [50, 1000, 1200, 5000, 25000].flatMap((n) => figs(S.calculate({ endpoints: n })));
  check('every figure has a basis and a source that names where it came from', all.every((f) => ['measured', 'interpolated', 'extrapolated', 'estimated', 'documented'].includes(f.basis) && /server-sizing|metric-history|RustDesk|limits\.ts/.test(f.source) && Number.isFinite(f.value)));
  check('every database part has a source', S.calculate({}).database.parts.every((p) => p.source.length > 20 && Number.isFinite(p.mb)));
}
{
  // The command line runs the same module.
  const out = execFileSync(process.execPath, [join(ROOT, 'scripts', 'sizing.mjs'), '--endpoints', '5000', '--json'], { encoding: 'utf8' });
  const r = JSON.parse(out);
  check('CLI: --json is calculate()\'s answer', r.recommended.vcpu.value === 8 && r.heartbeatsPerSecond.value === S.calculate({ endpoints: 5000 }).heartbeatsPerSecond.value);
  const txt = execFileSync(process.execPath, [join(ROOT, 'scripts', 'sizing.mjs'), '--endpoints=25000'], { encoding: 'utf8' });
  check('CLI: the text names the basis and warns when extrapolated', /EXTRAPOLATED beyond the measured 5,000/.test(txt) && /\[extrapolated\]/.test(txt) && /WARNING:/.test(txt));
  let refused = false;
  try { execFileSync(process.execPath, [join(ROOT, 'scripts', 'sizing.mjs'), '--nonsense', '1'], { stdio: 'pipe' }); } catch (e) { refused = e.status === 2; }
  check('CLI: an unknown option is refused (exit 2)', refused);
}

if (failures.length) {
  console.error(`unit-sizing: ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`unit-sizing: ${passed} passed`);
