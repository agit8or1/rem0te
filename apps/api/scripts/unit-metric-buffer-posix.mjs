#!/usr/bin/env node
// Tests for the Linux and macOS agents' offline metric buffer (0.298,
// agent.offline-metric-buffer-posix): the shell functions in posix-agent.ts
// POSIX_HEARTBEAT (mb_load, mb_save, mb_push, mb_pending, mb_ack), cut out of
// the built module and run under /bin/sh and bash --posix with a fake clock,
// in a temporary directory. No server, no database.
//
//   - a failed heartbeat's reading is kept with the device clock; at most one
//     every 55 s; at most 480, the oldest dropped and counted;
//   - the next heartbeat carries the oldest 120 with sentAt, in a body the
//     server's strict schema (metrics/metric-buffer.ts placeBuffered) parses;
//   - taken (200, authenticated): exactly the readings sent are removed, the
//     dropped count with them; none left, no file;
//   - a damaged, oversized, foreign or linked buffer is set aside (.bad)
//     without following it; a directory another account could read is not used;
//     a value out of range is kept as not read, never as a number.
//
//   cd apps/api && npx nest build && node scripts/unit-metric-buffer-posix.mjs

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const PA = dist('public', 'posix-agent.js');
const MB = dist('metrics', 'metric-buffer.js');

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  ✓ ${n}`); } else { fail++; console.log(`  ✗ ${n}\n      ${String(d).slice(0, 600)}`); } };

const hb = PA.POSIX_HEARTBEAT;
const start = hb.indexOf('# ---- Offline metric buffer');
const end = hb.indexOf('\nmb_pending\n');
check(start >= 0 && end > start, 'POSIX_HEARTBEAT holds the buffer functions, then calls mb_pending before the body');
const frag = hb.slice(start, end + 1);
check(!frag.includes('$resp') && !frag.includes('TMPD/resp') && !/\bcurl\b|\beval\b|\bsource\b/.test(frag), 'the buffer reads nothing from the server, sends nothing itself and evaluates nothing');
check(/\*\) log "heartbeat failed \(HTTP \$CODE\)[^\n]*"; mb_push; exit 0;;/.test(hb) && /\n# Taken, authenticated: the readings sent with it are the server's now\.\nmb_ack\n/.test(hb)
  && hb.indexOf('mb_ack\n') > hb.indexOf(`*'"authenticated":true'*) ;;`), 'a failed send keeps the reading; only a taken (200, authenticated) heartbeat clears what it sent');
check(/\[ -s "\$TMPD\/mb\.json" \] && body="\$body\$\(cat "\$TMPD\/mb\.json"\)"\nbody="\$body\}"/.test(hb), 'the readings go in the heartbeat body, last, before it is closed');

const prelude = String.raw`
set -u
log() { :; }
isnum() { case "$1" in ''|*[!0-9]*) return 1;; esac; return 0; }
file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null; }
file_owner() { stat -c %u "$1" 2>/dev/null || stat -f %u "$1" 2>/dev/null; }
rot_dir_ok() { [ -d "$ROT_DIR" ] && [ ! -L "$ROT_DIR" ] && [ "$(file_owner "$ROT_DIR")" = "$(id -u)" ] && [ "$(file_mode "$ROT_DIR")" = 700 ]; }
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
umask 077
NOW=1798189759
date() { case "$*" in "-u +%s") echo "$NOW";; *) command date -u -d "@$NOW" +%Y-%m-%dT%H:%M:%SZ;; esac; }
cpu=12; mem_total=8000; mem_free=3000; disk_total=100000; disk_free=50000
`;
const shells = [['sh', []], ['bash', ['--posix']]].filter(([s]) => { try { execFileSync('sh', ['-c', `command -v ${s}`]); return true; } catch { return false; } });
for (const [shell, pre] of shells) {
  const name = [shell, ...pre].join(' ');
  console.log(`\n${name}`);
  const dir = fs.mkdtempSync(join(os.tmpdir(), 'mb-posix-'));
  const state = join(dir, 'state');
  const buf = join(state, 'metric-buffer');
  // Never follow a pre-existing link or truncate a file created by another writer.
  const seedBuffer = (data) => fs.writeFileSync(buf, data, { flag: 'wx', mode: 0o600 });
  const run = (body) => execFileSync(shell, [...pre, '-c', `ROT_DIR='${state}'\n${prelude}\n${frag}\n${body}`], { encoding: 'utf8', cwd: dir });
  const lines = () => (fs.existsSync(buf) ? fs.readFileSync(buf, 'utf8').split('\n').filter(Boolean) : []);
  try {
    run('mb_push');
    check(lines().length === 2 && lines()[0] === 'v1 0' && lines()[1] === '1798189759 2026-12-25T09:09:19Z 12 8000 3000 100000 50000'
      && (fs.statSync(state).mode & 0o777) === 0o700 && (fs.statSync(buf).mode & 0o777) === 0o600, `${name}: a failed beat's reading, device-stamped; directory 700, file 600`, lines().join(' | '));
    run('NOW=$((NOW + 30)); mb_push');
    check(lines().length === 2, `${name}: one at most every 55 s`);
    run('NOW=$((NOW - 3600)); mb_push');
    check(lines().length === 3, `${name}: a clock that went back is not "too soon": the reading is kept`);
    fs.rmSync(buf);
    run('for i in $(seq 1 500); do NOW=$((NOW + 180)); cpu=$((i % 101)); mb_push; done');
    check(lines().length === 481 && lines()[0] === 'v1 20' && lines()[1].split(' ')[0] === String(1798189759 + 21 * 180), `${name}: at most 480, the oldest 20 dropped and counted`, lines().slice(0, 2).join(' | '));
    const out = run('NOW=$((NOW + 999999)); mb_pending; cat "$TMPD/mb.json"; echo; cat "$TMPD/mb.sent"');
    const [json, sent] = out.trim().split('\n');
    const body = JSON.parse(`{"x":1${json}}`).bufferedMetrics;
    const placed = MB.placeBuffered(body, Date.parse(body.sentAt) + 5000, 60_000);
    check(sent === '120' && body.samples.length === 120 && body.dropped === 20 && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(body.sentAt) && body.samples[0].at === new Date((1798189759 + 21 * 180) * 1000).toISOString().replace('.000Z', 'Z'),
      `${name}: the oldest 120 with sentAt and the dropped count`, out.slice(0, 300));
    check(placed !== null && placed.rows.length === 0 && placed.tooOld === 120 && placed.ack === body.samples[119].at, `${name}: the server's strict schema parses the body (these are a day too old there, and acknowledged)`, JSON.stringify(placed && { rows: placed.rows.length, tooOld: placed.tooOld, ack: placed.ack }));
    // Sent as soon as the newest was taken, an hour before the server's clock: all within the day.
    const fresh = MB.placeBuffered({ ...body, sentAt: body.samples[119].at }, Date.parse(body.samples[119].at) + 3600_000, 60_000);
    check(fresh && fresh.rows.length === 120 && fresh.rows[0].cpu === 21, `${name}: within the day, all 120 are placed`, JSON.stringify(fresh && fresh.rows.length));
    run('NOW=$((NOW + 999999)); mb_pending; mb_ack');
    check(lines().length === 361 && lines()[0] === 'v1 0' && lines()[1].split(' ')[0] === String(1798189759 + 141 * 180), `${name}: taken: exactly the 120 sent are removed, and the dropped count with them`, lines().slice(0, 2).join(' | '));
    run('mb_pending; mb_ack; mb_pending; mb_ack; mb_pending; mb_ack');
    check(!fs.existsSync(buf), `${name}: none left: no file`);
    const noFile = run('mb_pending; [ -e "$TMPD/mb.json" ] && echo json; [ -e "$TMPD/mb.sent" ] && echo sent; mb_ack; echo done');
    check(noFile.trim() === 'done', `${name}: nothing kept: nothing added to the body, nothing to clear`, noFile);
    // Hostile or damaged files.
    seedBuffer('garbage\n');
    run('mb_push');
    check(fs.existsSync(`${buf}.bad`) && lines().length === 2, `${name}: a buffer not in this format is set aside and starts again`);
    fs.rmSync(`${buf}.bad`);
    fs.rmSync(buf);
    seedBuffer(`v1 3\n1 2026-12-25T09:00:00Z 101 1 1 1 1\nx\n5 2026-12-25T09:00:00Z - - - - -\n7 2026-12-25T09:00:00Z 5 - - - 9\n8 2026-12-25T09:00:00Z 5 99999999999 - - 9\n9 2026-12-25T09:00:00+01:00 5 1 1 1 1\n`);
    const p2 = run('mb_pending; cat "$TMPD/mb.json"');
    check(JSON.parse(`{${p2.slice(1)}}`).bufferedMetrics.samples.length === 1 && /"cpuLoadPercent":5,"systemDiskFreeMb":9\}/.test(p2), `${name}: only well-formed readings in range are sent (a value out of range, an empty reading, a zone in the time: left out)`, p2);
    fs.rmSync(buf);
    const victim = join(dir, 'victim');
    fs.writeFileSync(victim, 'keep\n');
    fs.symlinkSync(victim, buf);
    let refused = false;
    try { seedBuffer('must not be written'); } catch (err) { refused = err.code === 'EEXIST'; }
    check(refused && fs.readFileSync(victim, 'utf8') === 'keep\n', name + ': fixture creation refuses an existing link');
    run('mb_push');
    check(fs.readFileSync(victim, 'utf8') === 'keep\n' && fs.lstatSync(`${buf}.bad`).isSymbolicLink() && !fs.lstatSync(buf).isSymbolicLink(), `${name}: a linked buffer is set aside unfollowed`);
    fs.rmSync(`${buf}.bad`); fs.rmSync(buf);
    seedBuffer(`v1 0\n${'1 2026-12-25T09:00:00Z 1 1 1 1 1\n'.repeat(2000)}`);
    run('mb_push');
    check(fs.existsSync(`${buf}.bad`) && lines().length === 2, `${name}: a buffer over 64 KiB is set aside`);
    fs.rmSync(`${buf}.bad`); fs.rmSync(buf);
    fs.chmodSync(state, 0o755);
    run('mb_push');
    check(!fs.existsSync(buf), `${name}: a directory another account could read is not used`);
    fs.chmodSync(state, 0o700);
    run('cpu=abc; mem_free=99999999999; mb_push');
    check(lines()[1].endsWith(' - 8000 - 100000 50000'), `${name}: a value that is not a number in range is kept as not read`, lines()[1]);
    fs.rmSync(buf);
    run('cpu=; mem_total=; mem_free=; disk_total=; disk_free=; mb_push');
    check(!fs.existsSync(buf), `${name}: a beat that read nothing keeps nothing`);
    run(`ROT_DIR='${join(dir, 'no', 'such')}'; MB_FILE="$ROT_DIR/metric-buffer"; mb_push; mb_pending; mb_ack`);
    check(!fs.existsSync(join(dir, 'no')), `${name}: a directory that cannot be made: nothing kept, nothing created, no error`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
check(shells.length === 2, 'ran under both /bin/sh and bash --posix', shells.map(([s]) => s).join(', '));

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
