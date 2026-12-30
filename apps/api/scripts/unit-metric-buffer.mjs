#!/usr/bin/env node
// Tests for the offline metric buffer's server side (0.288,
// agent.offline-metric-buffer, §295; ClientSt0r feature 18):
// metrics/metric-buffer.ts placeBuffered, apartFrom and completeHoursOf.
//
//   - the device clock is corrected by the heartbeat's own sentAt;
//   - never in the future (clamped to now), never older than MAX_AGE_MS
//     (dropped, counted, still acknowledged);
//   - the minimum interval keeps the first of two close samples, and keeps
//     buffered samples apart from the computer's own;
//   - the body is strict (an unknown member, a time with a zone or
//     fraction, a value out of range, more than MAX_BATCH): refused whole,
//     nothing acknowledged;
//   - the acknowledgement is the newest device time sent, whatever became of it;
//   - complete hours only are re-rolled; the current hour is the sweep's.
//   - The heartbeat DTO takes it as an optional object (older agents send none)
//     and the agent's Go constants agree with the server's.
//
// Runs against dist:
//   cd apps/api && npx nest build && node scripts/unit-metric-buffer.mjs

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const ROOT = join(API, '..', '..');
const require = createRequire(import.meta.url);
const B = require(join(API, 'dist', 'metrics', 'metric-buffer.js'));

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
const MIN = 60_000, HOUR = 3_600_000;
const NOW = Date.UTC(2026, 11, 24, 12, 30, 0);
const s = (ms, cpu = 10) => ({ at: iso(ms), cpuLoadPercent: cpu, memoryTotalMb: 16384, memoryFreeMb: 4096 });

section('Clock correction and clamping');
{
  // A device whose clock runs 10 minutes fast: sentAt is NOW+10m by its clock.
  const skew = 10 * MIN;
  const p = B.placeBuffered({ sentAt: iso(NOW + skew), samples: [s(NOW - 2 * HOUR + skew), s(NOW - HOUR + skew, 20)] }, NOW, MIN);
  check(p && p.offsetMs === -skew && p.rows.length === 2 && p.rows[0].at.getTime() === NOW - 2 * HOUR && p.rows[1].at.getTime() === NOW - HOUR,
    'a fast device clock is corrected by its own sentAt: samples land where they were taken', JSON.stringify(p));
  check(p.rows[0].cpu === 10 && p.rows[0].memory === 75 && p.rows[0].disk === null, 'values go through the heartbeat\'s own sampleFromLive (percent used; disk absent)', JSON.stringify(p.rows[0]));
  check(p.ack === iso(NOW - HOUR + skew), 'the acknowledgement is the newest device time sent, on the device\'s clock');
  const slow = B.placeBuffered({ sentAt: iso(NOW - 3 * HOUR), samples: [s(NOW - 4 * HOUR)] }, NOW, MIN);
  check(slow.rows[0].at.getTime() === NOW - HOUR, 'a slow device clock likewise');
  const fut = B.placeBuffered({ sentAt: iso(NOW), samples: [s(NOW + 5 * MIN), s(NOW + 50 * MIN)] }, NOW, MIN);
  check(fut.clampedFuture === 2 && fut.rows.length === 1 && fut.rows[0].at.getTime() === NOW, 'never in the future: clamped to now, and only one kept there', JSON.stringify(fut));
  const old = B.placeBuffered({ sentAt: iso(NOW), samples: [s(NOW - B.MAX_AGE_MS - MIN), s(NOW - B.MAX_AGE_MS + MIN), s(NOW - 30 * HOUR)] }, NOW, MIN);
  check(old.tooOld === 2 && old.rows.length === 1 && old.rows[0].at.getTime() === NOW - B.MAX_AGE_MS + MIN, 'never older than 24 hours: dropped and counted', JSON.stringify(old));
  check(old.ack === iso(NOW - B.MAX_AGE_MS + MIN), 'and still acknowledged, so the agent stops sending them');
  check(B.MAX_AGE_MS === 24 * HOUR && B.MAX_BATCH === 120, 'the bounds: 24 hours, 120 a heartbeat');
}

section('Order and the minimum interval');
{
  const p = B.placeBuffered({ sentAt: iso(NOW), samples: [s(NOW - 10 * MIN, 3), s(NOW - 30 * MIN, 1), s(NOW - 29.5 * MIN, 9), s(NOW - 20 * MIN, 2)] }, NOW, MIN);
  check(JSON.stringify(p.rows.map((r) => r.cpu)) === '[1,2,3]', 'rows come back oldest first, the second of two inside a minute dropped', JSON.stringify(p.rows.map((r) => [iso(r.at.getTime()), r.cpu])));
  const apart = B.apartFrom(p.rows, [NOW - 20 * MIN + 20_000], MIN);
  check(JSON.stringify(apart.map((r) => r.cpu)) === '[1,3]', 'a buffered sample inside a minute of one the computer already has is not written');
  check(B.placeBuffered({ sentAt: iso(NOW), samples: [{ at: iso(NOW - MIN) }] }, NOW, MIN).empty === 1, 'a sample with no value is not a row');
  const e = B.placeBuffered({ sentAt: iso(NOW), samples: [] }, NOW, MIN);
  check(e.rows.length === 0 && e.ack === null, 'an empty batch acknowledges nothing');
}

section('Strict body: refused whole, nothing acknowledged');
{
  const good = { sentAt: iso(NOW), samples: [s(NOW - MIN)] };
  const bad = [
    ['an unknown member', { ...good, extra: 1 }],
    ['an unknown sample member', { sentAt: iso(NOW), samples: [{ ...s(NOW - MIN), agentSecret: 'x' }] }],
    ['a time with a zone', { sentAt: '2026-12-24T12:30:00+01:00', samples: [] }],
    ['a time with a fraction', { sentAt: iso(NOW), samples: [{ ...s(NOW), at: '2026-12-24T12:29:00.5Z' }] }],
    ['cpu over 100', { sentAt: iso(NOW), samples: [{ ...s(NOW), cpuLoadPercent: 101 }] }],
    ['a negative value', { sentAt: iso(NOW), samples: [{ ...s(NOW), memoryFreeMb: -1 }] }],
    ['a fraction', { sentAt: iso(NOW), samples: [{ ...s(NOW), cpuLoadPercent: 1.5 }] }],
    [`more than ${120}`, { sentAt: iso(NOW), samples: Array.from({ length: 121 }, (_, i) => s(NOW - (i + 1) * MIN)) }],
    ['not an object', 'samples'],
    ['no sentAt', { samples: [] }],
  ];
  for (const [n, b] of bad) check(B.placeBuffered(b, NOW, MIN) === null, `${n}: refused`);
  check(B.placeBuffered(good, NOW, MIN) !== null, 'the well-formed body is taken');
}

section('Re-rolling: complete hours only');
{
  const p = B.placeBuffered({ sentAt: iso(NOW), samples: [s(NOW - 3 * HOUR), s(NOW - 2.5 * HOUR), s(NOW - 5 * MIN)] }, NOW, MIN);
  const hs = B.completeHoursOf(p.rows, NOW).map((h) => iso(h));
  check(JSON.stringify(hs) === JSON.stringify([iso(Date.UTC(2026, 11, 24, 9)), iso(Date.UTC(2026, 11, 24, 10))]), 'the hours of 09:30 and 10:00 are re-rolled; 12:25 is the current hour, the sweep\'s', JSON.stringify(hs));
}

section('Wiring: the heartbeat takes it optionally; the agent agrees');
{
  const dto = readFileSync(join(API, 'src', 'enrollment', 'dto', 'enrollment.dto.ts'), 'utf8');
  check(/@IsOptional\(\) @IsObject\(\) @Type\(\(\) => Object\) bufferedMetrics\?: Record<string, unknown>;/.test(dto), 'HeartbeatDto.bufferedMetrics is optional: an older agent sends none and nothing changes');
  const go = readFileSync(join(ROOT, 'tools', 'windows-installer', 'internal', 'metricbuf', 'metricbuf.go'), 'utf8');
  check(/MaxBatch\s+= 120\b/.test(go) && /TimeFormat = "2006-01-02T15:04:05Z"/.test(go) && /MaxSamples\s+= 480\b/.test(go),
    'the agent sends at most 120 a heartbeat, in the device-time format the server parses, and holds at most 480 (24 h at the 3-minute heartbeat)');
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
