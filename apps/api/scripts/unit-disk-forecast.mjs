#!/usr/bin/env node
// Tests for 0.239 (§235, mon.disk-forecast): the disk capacity forecast and
// the DISK_FORECAST monitor kind. metrics/disk-forecast.ts and
// monitoring/forecast-alerts.ts (both pure) and engine.ts, run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-disk-forecast.mjs
//
// The forecast across the cases the roadmap item names: linear growth, noise,
// a clean-up step, flat, decreasing, too few points, a large disk and a
// nearly full one; and its other refusals (too short a span, a device that
// stopped reporting, growth indistinguishable from noise), outliers, and a
// bounded cost. The alert verdict: raise within the days, never on a
// low-confidence forecast or on missing evidence, clear past the margin or
// after a clean-up, hold between. The kind: opt-in (not in RECOMMENDED), its
// own set, its parameters, one alert per drive letter, and 0184's CHECK. No
// database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const F = dist('metrics', 'disk-forecast.js');
const A = dist('monitoring', 'forecast-alerts.js');
const E = dist('monitoring', 'engine.js');
const M = dist('metrics', 'metrics-math.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const HOUR = 3_600_000, DAY = 86_400_000;
const NOW = Date.parse('2026-12-20T00:00:00.000Z');
// One reading per inventory pass (six-hourly) over `days`, newest at NOW, rounded to 0.1 as the server stores it (metrics-math pct()).
const series = (fn, days = 14, stepH = 6, end = NOW) => {
  const out = [];
  for (let t = end - days * DAY; t <= end; t += stepH * HOUR) out.push({ t, used: Math.round(Math.min(100, Math.max(0, fn((t - NOW) / DAY))) * 10) / 10 });
  return out;
};
let seed = 7;
const rnd = () => { seed = (seed * 16807) % 2147483647; return seed / 2147483647; };
const fc = (ps, w = 14, now = NOW) => F.forecastDisk(ps, now, w);
const near = (a, b, tol) => Math.abs(a - b) <= tol;

// ── The forecast ────────────────────────────────────────────────────────────
{
  // Linear growth: 60% now, one point a day → 40 days to full.
  const f = fc(series((x) => 60 + x));
  check('linear: a forecast', f.status === 'forecast', j(f));
  check('linear: 40 days to full, rate 1 point a day', near(f.daysToFull, 40, 0.5) && near(f.ratePerDay, 1, 0.02), j(f));
  check('linear: high confidence, a narrow range around the estimate', f.confidence === 'high' && f.daysSoonest <= f.daysToFull && f.daysToFull <= f.daysLatest && f.daysLatest - f.daysSoonest < 2, j(f));
  check('linear: fullAt is now plus the days', near(f.fullAt, NOW + f.daysToFull * DAY, DAY / 10));
  check('linear: the basis is named — "At the last 14 days\' rate … full in about 40 days"', /^At the last 14 days' rate \(1 points a day\), full in about 40 days/.test(F.describeForecast(f)), F.describeForecast(f));
  check('linear: 7-day window says the same', near(fc(series((x) => 60 + x), 7).daysToFull, 40, 0.5));
}
{
  // Noise: ±1 point of jitter on the same line.
  const f = fc(series((x) => 60 + x + (rnd() - 0.5) * 2));
  check('noise: still a forecast near 40 days', f.status === 'forecast' && near(f.daysToFull, 40, 3), j(f));
  check('noise: the range contains the true 40 days', f.daysSoonest <= 40.5 && f.daysLatest >= 39.5, j(f));
}
{
  // Outliers: three wild readings (a temporary file, a glitch) do not move Theil–Sen.
  const ps = series((x) => 60 + x);
  ps[10] = { ...ps[10], used: 99 }; ps[30] = { ...ps[30], used: 98 }; ps[45] = { ...ps[45], used: 99.5 };
  const f = fc(ps);
  check('outliers: three high spikes leave the forecast at about 40 days', f.status === 'forecast' && near(f.daysToFull, 40, 2), j(f));
  const ls = series((x) => 60 + x);
  ls[40] = { ...ls[40], used: 20 };
  const g = fc(ls);
  check('outliers: one low reading between normal ones is not a clean-up', g.status === 'forecast' && g.cleanupAt === null && near(g.daysToFull, 40, 2), j(g));
}
{
  // A clean-up step: 30 points freed one day ago; only four readings since.
  const ps = series((x) => (x < -1 ? 90 + 0.8 * (x + 1) : 60 + 0.8 * (x + 1)));
  const f = fc(ps);
  check('cleanup: no forecast, reason cleanup, never a line across the drop', f.status === 'insufficient' && f.reason === 'cleanup' && f.cleanupAt !== null, j(f));
  check('cleanup: the window restarts at the drop', f.points <= 5 && f.cleanupAt >= NOW - 1 * DAY - 6 * HOUR, j(f));
  // Ten days later the history since the clean-up is enough again.
  const later = fc(series((x) => (x < -10 ? 90 : 60 + 0.8 * (x + 10))));
  check('cleanup: with enough history after it, a forecast from the readings after the drop only', later.status === 'forecast' && later.cleanupAt !== null && near(later.ratePerDay, 0.8, 0.05) && near(later.daysToFull, 40, 1.5), j(later));
  check('cleanup: the basis says so', /since space was freed/.test(F.describeForecast(later)), F.describeForecast(later));
  check('cleanupStart: a lasting drop of 5 points counts, 4.9 does not', F.cleanupStart([{ t: 1, used: 50 }, { t: 2, used: 50 }, { t: 3, used: 45 }, { t: 4, used: 45 }]) === 2
    && F.cleanupStart([{ t: 1, used: 50 }, { t: 2, used: 50 }, { t: 3, used: 45.1 }, { t: 4, used: 45.1 }]) === 0);
}
{
  const flat = fc(series(() => 60 + (rnd() - 0.5) * 0.4));
  check('flat: no forecast, reason flat', flat.status === 'insufficient' && flat.reason === 'flat', j(flat));
  const exact = fc(series(() => 60));
  check('flat: an unchanging disk is flat, never a date', exact.status === 'insufficient' && exact.reason === 'flat', j(exact));
  const dec = fc(series((x) => 60 - 0.5 * x));
  check('decreasing: no forecast, reason decreasing, the rate given', dec.status === 'insufficient' && dec.reason === 'decreasing' && dec.ratePerDay < 0, j(dec));
}
{
  const few = fc(series((x) => 60 + 5 * x, 1));
  check('too few points: 5 readings give no forecast, however steep', few.status === 'insufficient' && few.reason === 'too_few_points' && few.points === 5, j(few));
  const short = fc(series((x) => 60 + 5 * x, 2, 1));
  check('span too short: 49 hourly readings over two days give no forecast', short.status === 'insufficient' && short.reason === 'span_too_short' && short.points >= 8, j(short));
  check('no readings at all: too_few_points, no date', (() => { const n = fc([]); return n.status === 'insufficient' && n.reason === 'too_few_points' && n.lastAt === null; })());
  const stale = fc(series((x) => 60 + x, 14, 6, NOW - 3 * DAY));
  check('stale: a device silent for three days gets no forecast', stale.status === 'insufficient' && stale.reason === 'stale', j(stale));
  const tiny = fc(series((x) => 60 + 0.004 * x + (rnd() - 0.5) * 0.6));
  check('uncertain: growth far below the noise is not a forecast', tiny.status === 'insufficient' && ['uncertain', 'flat'].includes(tiny.reason), j(tiny));
  check('the reasons are the documented seven', j([...F.FORECAST_REASONS]) === j(['too_few_points', 'span_too_short', 'stale', 'cleanup', 'flat', 'decreasing', 'uncertain']));
  check('describeForecast says there is not enough history', /^No forecast: not enough history yet \(5 samples over 1 day/.test(F.describeForecast(few)), F.describeForecast(few));
}
{
  // A large disk: 4 TB, used percent from bytes as the inventory pass stores it (metrics-math diskSamples, 0.1 resolution).
  const TB = 4e12;
  const big = (gbPerDay, startPct) => {
    const out = [];
    for (let t = NOW - 14 * DAY; t <= NOW; t += 6 * HOUR) {
      const used = TB * startPct / 100 + gbPerDay * 1e9 * ((t - NOW) / DAY);
      const [s] = M.diskSamples([{ drive: 'D:', totalBytes: TB, freeBytes: TB - used }]);
      out.push({ t, used: s.used });
    }
    return out;
  };
  const f = fc(big(20, 60)); // 20 GB a day = 0.5 points a day → 80 days
  check('large disk: 20 GB a day on 4 TB at 60% is about 80 days', f.status === 'forecast' && near(f.daysToFull, 80, 3), j(f));
  const slow = fc(big(1, 50)); // 1 GB a day = 0.025 points a day, under the 0.1 resolution between most readings
  check('large disk: 1 GB a day on 4 TB is years away or no forecast, never soon', slow.status === 'insufficient' || slow.daysToFull > 365, j(slow));
  const far = [];
  for (let t = NOW - 14 * DAY; t <= NOW; t += 6 * HOUR) far.push({ t, used: 10 + 0.01 * ((t - NOW) / DAY) });
  const g = fc(far); // 0.01 points a day from 10%: 9,000 days
  check('large disk: a forecast past ten years is capped there, with no date', g.status === 'forecast' && g.daysToFull === F.FORECAST.maxDays && g.fullAt === null && /not full within ten years/.test(F.describeForecast(g)), j(g));
}
{
  const f = fc(series((x) => 97 + 0.5 * x));
  check('nearly full: 97% growing half a point a day is about 6 days', f.status === 'forecast' && near(f.daysToFull, 6, 0.5), j(f));
  const full = fc(series((x) => Math.min(100, 101 + x)));
  check('full: a volume already at 100% is 0 days, not a negative number', full.status !== 'forecast' || full.daysToFull === 0, j(full));
}
{
  // Input hygiene and cost.
  const ps = series((x) => 60 + x);
  const messy = [...ps].reverse().concat([{ t: NOW + DAY, used: 99 }, { t: NOW - 40 * DAY, used: 1 }, { t: NOW - DAY, used: NaN }, { t: NOW - 2 * DAY, used: 150 }, null]);
  const f = fc(messy);
  check('input: any order; future, out-of-window, non-finite and out-of-range readings ignored', f.status === 'forecast' && near(f.daysToFull, 40, 0.5), j(f));
  const dense = series((x) => 60 + x, 30, 0.25); // a reading every 15 minutes for 30 days: 2,881
  const t0 = Date.now(); const g = fc(dense, 30); const ms = Date.now() - t0;
  check('cost: 2,881 readings are thinned to at most maxPoints before the n² pairs', g.status === 'forecast' && g.points <= F.FORECAST.maxPoints && ms < 1000, `${g.points} points, ${ms} ms`);
  check('cost: thinning keeps the answer', near(g.daysToFull, 40, 1), j(g));
}

// ── The alert verdict ───────────────────────────────────────────────────────
{
  const v = (forecast, days = 14) => A.forecastAlertVerdict({ name: 'PC-1', drive: 'D:', days, forecast, freeMb: 1000, totalMb: 100000 });
  const soon = fc(series((x) => 97 + 0.5 * x));
  const b = v(soon);
  check('verdict: 6 days against a 14-day line is a breach', b.verdict === 'breach', j(b));
  check('verdict: the title names the drive and the days', b.title === 'PC-1: drive D: forecast full in about 6 days', b.title);
  check('verdict: the detail carries the basis, method, range and the free space', b.detail.method === 'theil-sen' && /At the last 14 days' rate/.test(b.detail.basis) && b.detail.daysSoonest <= b.detail.daysToFull && b.detail.freeMb === 1000 && b.detail.thresholdDays === 14, j(b.detail));
  check('verdict: 40 days against 14 clears an open alert (past the margin)', v(fc(series((x) => 60 + x))).verdict === 'ok');
  check('verdict: the margin: 16 days against 14 holds, 18 clears', A.forecastClearAfter(14) === 17.5 && A.forecastClearAfter(4) === 6
    && v({ ...soon, daysToFull: 16 }).verdict === 'hold' && v({ ...soon, daysToFull: 18 }).verdict === 'ok');
  check('verdict: a low-confidence forecast inside the line holds, never raises', v({ ...soon, confidence: 'low' }).verdict === 'hold');
  const cleaned = v(fc(series((x) => (x < -1 ? 90 + 0.8 * (x + 1) : 60 + 0.8 * (x + 1)))));
  check('verdict: a clean-up clears, and says so', cleaned.verdict === 'ok' && /space was freed/.test(cleaned.note), j(cleaned));
  check('verdict: flat and decreasing clear', v(fc(series(() => 60))).verdict === 'ok' && v(fc(series((x) => 60 - 0.5 * x))).verdict === 'ok');
  for (const reason of ['too_few_points', 'span_too_short', 'stale', 'uncertain']) {
    check(`verdict: no forecast for want of evidence (${reason}) holds: it neither raises nor clears`, v({ status: 'insufficient', reason, ratePerDay: null, windowDays: 14, points: 0, spanDays: 0, cleanupAt: null, lastAt: null, lastUsed: null }).verdict === 'hold');
  }
  check('verdict: FORECAST_ALERT_DAYS is 1–180, default 14', j(A.FORECAST_ALERT_DAYS) === j({ min: 1, max: 180, def: 14 }));
}

// ── The kind ────────────────────────────────────────────────────────────────
{
  // 0.326: WINDOWS_SUPPORT (§352) follows it; DISK_FORECAST stays at index 19, right after CREDENTIAL_ROTATION.
  check('kind: DISK_FORECAST comes right after CREDENTIAL_ROTATION, and only 0.326\'s WINDOWS_SUPPORT after it', E.MONITOR_KINDS[19] === 'DISK_FORECAST' && E.MONITOR_KINDS[18] === 'CREDENTIAL_ROTATION' && E.MONITOR_KINDS.length === 21 && E.MONITOR_KINDS[20] === 'WINDOWS_SUPPORT');
  check('kind: opt-in — no RECOMMENDED monitor has it', !E.RECOMMENDED.some((r) => r.kind === 'DISK_FORECAST'));
  check('kind: its own set, exactly it; the rotation set unchanged', j([...E.FORECAST_KINDS]) === j(['DISK_FORECAST']) && j([...E.ROTATION_KINDS]) === j(['CREDENTIAL_ROTATION']));
  const def = E.parseParams('DISK_FORECAST', {});
  check('params: defaults 14 days over a 14-day window, every drive and (0.246) every mount', def.ok && j(def.params) === j({ days: 14, windowDays: 14, drives: [], exceptDrives: [], mounts: [], exceptMounts: [] }), j(def));
  check('params: days 1–180, integers', E.parseParams('DISK_FORECAST', { days: 1 }).ok && E.parseParams('DISK_FORECAST', { days: 180 }).ok
    && !E.parseParams('DISK_FORECAST', { days: 0 }).ok && !E.parseParams('DISK_FORECAST', { days: 181 }).ok && !E.parseParams('DISK_FORECAST', { days: 7.5 }).ok);
  check('params: windowDays is 7, 14 or 30 only', [7, 14, 30].every((w) => E.parseParams('DISK_FORECAST', { windowDays: w }).ok) && [1, 10, 31, 90].every((w) => !E.parseParams('DISK_FORECAST', { windowDays: w }).ok));
  check('params: drives are letters; nothing else is accepted', j(E.parseParams('DISK_FORECAST', { drives: ['d', 'E:'] }).params?.drives) === j(['D:', 'E:']) && !E.parseParams('DISK_FORECAST', { drives: ['/home'] }).ok && !E.parseParams('DISK_FORECAST', { notify: 'x@example.com' }).ok);
  check('params: RuleInput accepts the kind', E.RuleInput.safeParse({ scope: 'global', key: 'disk-forecast', kind: 'DISK_FORECAST', name: 'Disk forecast', params: { days: 14 } }).success);
  const rule = (params) => ({ id: 'r', scopeKey: 'global', key: 'disk-forecast', kind: 'DISK_FORECAST', enabled: true, severity: 'WARNING', params, name: 'Disk forecast' });
  const ep = { id: 'ep1', name: 'PC-1' };
  const vols = [
    { drive: 'C:', points: series((x) => 97 + 0.5 * x) },
    { drive: 'd:', points: series((x) => 60 + x) },
    { drive: '/home', points: series((x) => 97 + 0.5 * x) },
    { drive: 'E:', points: [] },
  ];
  const r = E.evaluateForecast(rule({}), ep, vols, new Date(NOW));
  // 0.246 (§243): the Linux mount is a volume now; the letters are unchanged.
  check('evaluate: one verdict per drive letter and per mount point (0.246)', r.verdict === 'drives' && j(r.drives.map((d) => d.drive)) === j(['C:', 'D:', '/home', 'E:']), j(r));
  check('evaluate: one alert key per drive (driveKeyOf)', r.drives[0].dedupKey === 'disk-forecast:ep1:C' && r.drives[1].dedupKey === 'disk-forecast:ep1:D');
  check('evaluate: C: breaches, D: is clear, E: (no history) holds', r.drives[0]?.v.verdict === 'breach' && r.drives[1]?.v.verdict === 'ok' && r.drives[3]?.v.verdict === 'hold', j(r.drives.map((d) => d.v.verdict)));
  const ex = E.evaluateForecast(rule({ exceptDrives: ['C'] }), ep, vols, new Date(NOW));
  check('evaluate: exceptDrives leaves a drive out', ex.drives.every((d) => d.drive !== 'C:'));
  const only = E.evaluateForecast(rule({ drives: ['D'], days: 60 }), ep, vols, new Date(NOW));
  check('evaluate: drives narrows; days is the line (40 days against 60 breaches)', only.drives.length === 1 && only.drives[0].v.verdict === 'breach', j(only));
  check('evaluate: invalid params skip, never raise', E.evaluateForecast(rule({ days: 0 }), ep, vols, new Date(NOW)).verdict === 'skip');
  check('evaluate: another kind skips', E.evaluateForecast({ ...rule({}), kind: 'DRIVE_FREE' }, ep, vols, new Date(NOW)).verdict === 'skip');
}

// ── 0.246 (§243): Linux and macOS mount points ──────────────────────────────
// Each check here fails against the code before 0.246: there a mount never reached a
// verdict and `mounts` was an unknown parameter.
{
  const V = dist('monitoring', 'volume-keys.js');
  const ep = { id: 'ep1', name: 'SRV-1' };
  const rule = (params) => ({ id: 'r', scopeKey: 'global', key: 'disk-forecast', kind: 'DISK_FORECAST', enabled: true, severity: 'WARNING', params, name: 'Disk forecast' });
  const P = E.drivePrefixOf('disk-forecast', 'ep1');

  // Windows: every letter keeps exactly the 0.239 key.
  const letters = Array.from({ length: 26 }, (_, i) => `${String.fromCharCode(65 + i)}:`);
  check('keys: every drive letter\'s key is driveKeyOf\'s, unchanged (prefix + the letter)', letters.every((d) => E.volumeKeyOf('disk-forecast', 'ep1', d) === E.driveKeyOf('disk-forecast', 'ep1', d) && E.volumeKeyOf('disk-forecast', 'ep1', d) === `${P}${d[0]}`));
  check('keys: the literal 0.239 keys', E.volumeKeyOf('disk-forecast', 'ep1', 'C:') === 'disk-forecast:ep1:C' && E.volumeKeyOf('drive-free', 'ep9', 'D:') === 'drive-free:ep9:D');

  // Mounts: plain ones as they are, anything else hashed; stable, bounded, sanitised, never a letter.
  check('keys: a plain mount is its own suffix: /, /home, /srv/data', E.volumeKeyOf('disk-forecast', 'ep1', '/') === 'disk-forecast:ep1:/' && E.volumeKeyOf('disk-forecast', 'ep1', '/home') === 'disk-forecast:ep1:/home' && E.volumeKeyOf('disk-forecast', 'ep1', '/srv/data') === 'disk-forecast:ep1:/srv/data');
  const spaced = E.volumeKeyOf('disk-forecast', 'ep1', '/Volumes/My Disk');
  check('keys: a mount with a space is hashed: ~ and 16 hex characters of its SHA-256', spaced === 'disk-forecast:ep1:~c999976577519423', spaced);
  check('keys: stable (the same mount, the same key, every time)', spaced === E.volumeKeyOf('disk-forecast', 'ep1', '/Volumes/My Disk') && V.mountSuffix('/Volumes/My Disk') === V.mountSuffix('/Volumes/My Disk'));
  const nasty = ['/a:b', '/x\u0000y', '/%2e%2e', '/ünï', '/' + 'a'.repeat(80), "/it's", '/C', '/c:'];
  const suffixes = nasty.map((m) => V.mountSuffix(m));
  check('keys: sanitised and bounded: only / . _ - and alphanumerics, or ~hex; never a \':\'; at most 48 characters', suffixes.every((x) => /^(\/[A-Za-z0-9._/-]{0,47}|~[0-9a-f]{16})$/.test(x) && !x.includes(':') && x.length <= 48), j(suffixes));
  check('keys: a mount suffix is never a lone drive letter (always starts with / or ~)', suffixes.concat(['/', '/home']).every((x) => x[0] === '/' || x[0] === '~'));
  check('keys: two mounts, two keys; a mount and a letter, two keys', new Set(['/', '/home', '/Home', '/srv', 'C:', '/C'].map((m) => E.volumeKeyOf('k', 'e', m))).size === 6);
  check('keys: under the computer\'s prefix, so the sweep\'s "no longer covered" pass sees it', E.volumeKeyOf('disk-forecast', 'ep1', '/home').startsWith(P) && V.mountSuffix('/Volumes/My Disk').length === 17);

  // What a volume is.
  check('volumes: a letter in any case is a drive; an absolute path a mount; anything else nothing', j(V.volumeOf('c:', E.DRIVE_LETTER)) === j({ kind: 'drive', id: 'C:' }) && j(V.volumeOf('/home', E.DRIVE_LETTER)) === j({ kind: 'mount', id: '/home' })
    && V.volumeOf('home', E.DRIVE_LETTER) === null && V.volumeOf('', E.DRIVE_LETTER) === null && V.volumeOf('G:\\evil', E.DRIVE_LETTER) === null && V.volumeOf(null, E.DRIVE_LETTER) === null && V.volumeOf('/x\u0007', E.DRIVE_LETTER) === null);
  // 0.300 (mon.posix-mount-point-length): the inventory keeps 64, not 16.
  check('volumes: trailing slashes dropped; kept whole up to the 64 characters the inventory keeps (0.300), then trailing slashes dropped', V.mountOf('/home/').id === '/home' && V.mountOf('/').id === '/' && V.mountOf('//').id === '/' && V.mountOf('/mnt/backup-disk-1').id === '/mnt/backup-disk-1' && V.mountOf('/mnt/backup-dis/x').id === '/mnt/backup-dis/x');
  check('volumes: case is kept for mounts (/Data and /data are two volumes)', V.mountOf('/Data').id === '/Data');

  // Pseudo and system volumes, from what the agents send (fsType from df -T or mount; the mount point).
  const pseudo = [['/run', 'tmpfs'], ['/run', ''], ['/dev/shm', 'tmpfs'], ['/dev', 'devtmpfs'], ['/snap/core22/1380', 'squashfs'], ['/var/lib/docker/overlay2/x', 'overlay'], ['/media/cdrom', 'iso9660'],
    ['/run/user/1000', ''], ['/proc', ''], ['/sys/fs/cgroup', 'cgroup2'], ['/home/u/.cache/doc', 'fuse.portal'], ['/dev', 'devfs'], ['/System/Volumes/', 'apfs'], ['/System/Volumes/VM', 'apfs'], ['/Library/Develop', 'apfs'], ['/net', 'autofs'], ['/private/var/vm', 'apfs']];
  check('filter: tmpfs, devtmpfs, squashfs, overlay, optical, cgroup, fuse.*, devfs, autofs and the system trees (/proc, /sys, /dev, /run, /System/Volumes…) are never volumes', pseudo.every(([m, t]) => V.isPseudoVolume(m, t)), j(pseudo.filter(([m, t]) => !V.isPseudoVolume(m, t))));
  const real = [['/', 'ext4'], ['/', ''], ['/home', 'xfs'], ['/boot', 'ext4'], ['/boot/efi', 'vfat'], ['/srv/data', 'zfs'], ['/run/media/u/USB', 'exfat'], ['/Volumes/Backup', 'apfs'], ['/mnt/nas', 'nfs4'], ['/runner', 'ext4'], ['/devdata', 'xfs']];
  check('filter: /, /home, /boot, the EFI partition, data, removable and network mounts are volumes (a prefix is a path, not a string: /runner, /devdata)', real.every(([m, t]) => !V.isPseudoVolume(m, t)), j(real.filter(([m, t]) => V.isPseudoVolume(m, t))));

  // Parameters.
  const pf = E.parseParams('DISK_FORECAST', { mounts: ['/home/', '/srv/data'], exceptMounts: ['/'] });
  check('params: mounts and exceptMounts take mount points, normalised as the inventory keeps them', pf.ok && j(pf.params.mounts) === j(['/home', '/srv/data']) && j(pf.params.exceptMounts) === j(['/']), j(pf));
  check('params: a relative path, a quote, a backslash, a control character or over 32 are refused', ['home', '/a"b', '/a\\b', '/a\u0001'].every((m) => !E.parseParams('DISK_FORECAST', { mounts: [m] }).ok) && !E.parseParams('DISK_FORECAST', { mounts: Array.from({ length: 33 }, (_, i) => `/m${i}`) }).ok);
  check('params: DISK_FORECAST covers every mount by default; DRIVE_FREE leaves / to the system-disk monitor', j(E.parseParams('DISK_FORECAST', {}).params.exceptMounts) === '[]' && j(E.parseParams('DRIVE_FREE', {}).params.exceptMounts) === j(['/']) && j(E.parseParams('DRIVE_FREE', {}).params.mounts) === '[]');
  check('params: a 0.239 rule\'s stored parameters still parse, unchanged but for the two new defaults', (() => { const x = E.parseParams('DISK_FORECAST', { days: 14, windowDays: 14, drives: [], exceptDrives: [] }); return x.ok && j(Object.keys(x.params).sort()) === j(['days', 'drives', 'exceptDrives', 'exceptMounts', 'mounts', 'windowDays']); })());

  // The monitor: a Linux server, a macOS laptop, a Windows PC.
  const sizes = { fsType: 'ext4', freeMb: 1024, totalMb: 100 * 1024 };
  const linux = [
    { drive: '/', points: series((x) => 95 + 0.5 * x), ...sizes },
    { drive: '/home', points: series((x) => 60 + 0.1 * x), fsType: 'xfs' },
    { drive: '/run/user/1000', points: series((x) => 99 + x), fsType: 'tmpfs' },
    { drive: '/snap/core22/13', points: series(() => 100), fsType: 'squashfs' },
    { drive: '/srv/data', points: series((x) => 90 + x), fsType: 'zfs' },
  ];
  const lr = E.evaluateForecast(rule({}), ep, linux, new Date(NOW));
  check('linux: / , /home and /srv/data are forecast; tmpfs and squashfs never', lr.verdict === 'drives' && j(lr.drives.map((d) => d.drive)) === j(['/', '/home', '/srv/data']), j(lr));
  const root = lr.drives?.find((d) => d.drive === '/');
  check('linux: / filling raises one alert keyed by the mount', root?.v.verdict === 'breach' && root.dedupKey === 'disk-forecast:ep1:/', j(root));
  check('linux: titled and detailed as a volume, with the inventory\'s free space', root?.v.title === 'SRV-1: volume / forecast full in about 10 days' && root.v.detail.drive === '/' && root.v.detail.freeMb === 1024, root?.v.title);
  check('linux: /srv/data breaches under its own key; /home (≈ 400 days) is clear', lr.drives?.find((d) => d.drive === '/srv/data')?.dedupKey === 'disk-forecast:ep1:/srv/data' && lr.drives.find((d) => d.drive === '/srv/data').v.verdict === 'breach' && lr.drives.find((d) => d.drive === '/home').v.verdict === 'ok');
  check('linux: a clean-up note names the volume', A.forecastAlertVerdict({ name: 'SRV-1', drive: '/', days: 14, forecast: fc([...series((x) => 95 + 0.5 * x), { t: NOW + HOUR, used: 50 }], 14, NOW + HOUR) }).note === 'Cleared: space was freed on volume /; the forecast restarts from there.');
  const named = E.evaluateForecast(rule({ mounts: ['/srv/data'] }), ep, linux, new Date(NOW));
  check('linux: mounts narrows to the named mounts', j(named.drives.map((d) => d.drive)) === j(['/srv/data']));
  const exc = E.evaluateForecast(rule({ exceptMounts: ['/'] }), ep, linux, new Date(NOW));
  check('linux: exceptMounts leaves / out', j(exc.drives.map((d) => d.drive)) === j(['/home', '/srv/data']));
  check('linux: a pseudo-filesystem stays out even when named', E.evaluateForecast(rule({ mounts: ['/run/user/1000'] }), ep, linux, new Date(NOW)).drives.length === 0);
  check('linux: a rule narrowed to drive letters (before 0.246) covers no mount', E.evaluateForecast(rule({ drives: ['C'] }), ep, linux, new Date(NOW)).drives.length === 0);
  check('linux: a mount without a reported filesystem type (df without -T) is judged by its path alone', E.evaluateForecast(rule({}), ep, [{ drive: '/', points: series((x) => 95 + 0.5 * x) }, { drive: '/run', points: series((x) => 95 + x) }], new Date(NOW)).drives.map((d) => d.drive).join() === '/');
  const mac = [{ drive: '/', points: series((x) => 95 + 0.5 * x), fsType: 'apfs' }, { drive: '/System/Volumes/', points: series((x) => 95 + x), fsType: 'apfs' }, { drive: '/Volumes/Backup', points: series((x) => 30 + 0.1 * x), fsType: 'hfs' }];
  const mr = E.evaluateForecast(rule({}), ep, mac, new Date(NOW));
  check('macos: / and /Volumes/Backup; the system volumes never', j(mr.drives.map((d) => d.drive)) === j(['/', '/Volumes/Backup']) && mr.drives[0].v.verdict === 'breach', j(mr));
  const many = Array.from({ length: 40 }, (_, i) => ({ drive: `/m${i}`, points: [] }));
  check('bounded: at most 32 volumes per computer (the inventory keeps 32)', E.evaluateForecast(rule({}), ep, many, new Date(NOW)).drives.length === 32);
  check('bounded: a duplicate mount is judged once', E.evaluateForecast(rule({}), ep, [linux[0], { ...linux[0], drive: '/' }, { ...linux[0], drive: '//' }], new Date(NOW)).drives.length === 1);

  // Windows: the same volumes as 0.239, the same keys, the same titles and notes.
  const win = [{ drive: 'C:', points: series((x) => 97 + 0.5 * x) }, { drive: 'd:', points: series((x) => 60 + x) }, { drive: 'E:', points: [] }];
  const wr = E.evaluateForecast(rule({}), ep, win, new Date(NOW));
  check('windows: unchanged — C:, D:, E: under disk-forecast:ep1:C / D / E', j(wr.drives.map((d) => [d.drive, d.dedupKey])) === j([['C:', 'disk-forecast:ep1:C'], ['D:', 'disk-forecast:ep1:D'], ['E:', 'disk-forecast:ep1:E']]));
  check('windows: unchanged — the title still says "drive C:"', wr.drives[0].v.title === 'SRV-1: drive C: forecast full in about 6 days', wr.drives[0].v.title);
  check('windows: unchanged — a mounts parameter does not narrow the letters away when drives also names them', j(E.evaluateForecast(rule({ drives: ['C'], mounts: ['/'] }), ep, [...win, ...linux], new Date(NOW)).drives.map((d) => d.drive)) === j(['C:', '/']));
}

// ── 0.300: full mount points and the read-only flag ─────────────────────────
// mon.posix-mount-point-length and mon.posix-volume-readonly-flag. Each check
// fails against 0.299: there both mounts below were `/mnt/backup-disk`, and a
// read-only volume was judged like any other.
{
  const V = dist('monitoring', 'volume-keys.js');
  const ep = { id: 'ep1', name: 'SRV-1' };
  const rule = (params, kind = 'DISK_FORECAST') => ({ id: 'r', scopeKey: 'global', key: kind === 'DISK_FORECAST' ? 'disk-forecast' : 'drive-free', kind, enabled: true, severity: 'WARNING', params, name: 'x' });
  const two = [{ drive: '/mnt/backup-disk1', points: series((x) => 95 + 0.5 * x), fsType: 'ext4' }, { drive: '/mnt/backup-disk2', points: series((x) => 30 + 0.1 * x), fsType: 'ext4' }];
  const r = E.evaluateForecast(rule({}), ep, two, new Date(NOW));
  check('0.300 length: two mounts sharing their first 16 characters are two volumes, with two keys', r.verdict === 'drives' && r.drives.length === 2 && r.drives[0].dedupKey !== r.drives[1].dedupKey
    && r.drives[0].dedupKey === 'disk-forecast:ep1:/mnt/backup-disk1' && r.drives[0].v.verdict === 'breach' && r.drives[1].v.verdict === 'ok', j(r));
  check('0.300 length: a mount of 16 characters or fewer keeps exactly its pre-0.300 id and key', ['/', '/home', '/srv/data', '/mnt/backup-disk'].every((m) => V.mountOf(m).id === m && E.volumeKeyOf('disk-forecast', 'ep1', m) === `disk-forecast:ep1:${m}`));
  check('0.300 length: a 64-character mount is kept whole; longer is cut to 64', V.mountOf('/' + 'a'.repeat(63)).id.length === 64 && V.mountOf('/' + 'a'.repeat(63) + 'b') === null);
  check('0.300 length: legacyCutOf is the pre-0.300 cut, or null for a short mount', V.legacyCutOf('/mnt/backup-disk1') === '/mnt/backup-disk' && V.legacyCutOf('/mnt/backup-dis/x') === '/mnt/backup-dis' && V.legacyCutOf('/home') === null && V.legacyCutOf('/mnt/backup-disk') === null);
  const legacy = E.evaluateForecast(rule({ mounts: ['/mnt/backup-disk'] }), ep, two, new Date(NOW));
  check('0.300 length: a rule saved before 0.300 naming the cut still covers the mounts it covered then', j(legacy.drives.map((d) => d.drive)) === j(['/mnt/backup-disk1', '/mnt/backup-disk2']), j(legacy));
  const full = E.evaluateForecast(rule({ mounts: ['/mnt/backup-disk2'] }), ep, two, new Date(NOW));
  check('0.300 length: a rule naming the full mount covers that one only', j(full.drives.map((d) => d.drive)) === j(['/mnt/backup-disk2']), j(full));
  check('0.300 length: a parameter is no longer cut to 16', j(E.parseParams('DISK_FORECAST', { mounts: ['/mnt/backup-disk2/'] }).params.mounts) === j(['/mnt/backup-disk2']));
  const exc = E.evaluateForecast(rule({ exceptMounts: ['/mnt/backup-disk'] }), ep, two, new Date(NOW));
  check('0.300 length: a pre-0.300 exceptMounts cut still leaves those mounts out', exc.drives.length === 0, j(exc));
  check('0.300 length: the old cut series is superseded only when the full mount is reported and the cut is not',
    j([...V.supersededCuts(['/', '/mnt/backup-disk1', '/mnt/backup-disk2'])]) === j(['/mnt/backup-disk']) && V.supersededCuts(['/mnt/backup-disk', '/mnt/backup-disk1']).size === 0 && V.supersededCuts(['/', '/home']).size === 0);

  // Read-only volumes.
  const ro = [{ drive: '/', points: series((x) => 95 + 0.5 * x), fsType: 'apfs', readOnly: true }, { drive: '/Volumes/Installer', points: series(() => 100), fsType: 'hfs', readOnly: true }, { drive: '/Volumes/Backup', points: series((x) => 95 + 0.5 * x), fsType: 'apfs', readOnly: false }];
  const rr = E.evaluateForecast(rule({}), ep, ro, new Date(NOW));
  check('0.300 read-only: a read-only volume is never forecast; the root (macOS reports its sealed volume read-only) still is', j(rr.drives.map((d) => d.drive)) === j(['/', '/Volumes/Backup']), j(rr));
  check('0.300 read-only: even when named', E.evaluateForecast(rule({ mounts: ['/Volumes/Installer'] }), ep, ro, new Date(NOW)).drives.length === 0);
  check('0.300 read-only: no flag (Windows, an older agent) is judged as before', E.evaluateForecast(rule({}), ep, [{ drive: '/Volumes/Installer', points: series(() => 100), fsType: 'hfs' }, { drive: 'C:', points: series(() => 50), readOnly: true }], new Date(NOW)).drives.length === 2);
  const inv = { collectedAt: new Date(NOW - 60_000), disks: [
    { drive: '/Volumes/Installer', fsType: 'hfs', totalBytes: 1e9, freeBytes: 0, readOnly: true },
    { drive: '/Volumes/Archive Disk', fsType: 'hfs', totalBytes: 1e9, freeBytes: 1e6, readOnly: false },
    { drive: '/mnt/backup-disk1', fsType: 'ext4', totalBytes: 1e9, freeBytes: 1e6 },
    { drive: '/mnt/backup-disk2', fsType: 'ext4', totalBytes: 1e9, freeBytes: 9e8 },
  ] };
  const dr = E.evaluateDrives(rule({ minFreePercent: 10 }, 'DRIVE_FREE'), ep, inv, new Date(NOW));
  check('0.300 DRIVE_FREE: the read-only image is skipped, the writable volume and both full-length mounts judged apart',
    dr.verdict === 'drives' && j(dr.drives.map((d) => [d.drive, d.verdict])) === j([['/Volumes/Archive Disk', 'breach'], ['/mnt/backup-disk1', 'breach'], ['/mnt/backup-disk2', 'ok']]), j(dr));
  const svc = readFileSync(join(here, '..', 'src', 'monitoring', 'monitoring.service.ts'), 'utf8');
  check('0.300 service: the sweep passes the read-only flag through and drops superseded cut series', /readOnly: typeof x\.readOnly === 'boolean' \? x\.readOnly : null/.test(svc) && /const stale = supersededCuts\(size\?\.keys\(\) \?\? \[\]\);/.test(svc));
  const invSvc = readFileSync(join(here, '..', 'src', 'endpoint-inventory', 'endpoint-inventory.service.ts'), 'utf8');
  check('0.300 inventory: sanitizeDisks keeps 64 characters of a mount and a boolean readOnly only', /const drive = str\(o\.drive, 64\);/.test(invSvc) && /typeof o\.readOnly === 'boolean' \? \{ readOnly: o\.readOnly \} : \{\}/.test(invSvc));
  for (const [f, re] of [['linux-agent.ts', /substr\(m, 1, 64\)/], ['macos-agent.ts', /substr\(m, 1, 64\)/]]) {
    const src = readFileSync(join(here, '..', 'src', 'public', f), 'utf8');
    check(`0.300 agents: ${f} sends 64 characters of a mount (not 16) and the read-only flag`, re.test(src) && !/substr\(m, 1, 16\)/.test(src) && /\\"readOnly\\":/.test(src));
  }
}

// ── Where it is wired ───────────────────────────────────────────────────────
{
  const svc = readFileSync(join(here, '..', 'src', 'monitoring', 'monitoring.service.ts'), 'utf8');
  const body = svc.slice(svc.indexOf('private async evaluateForecastRules'), svc.indexOf('0.55: drive space, uptime'));
  check('service: forecast work is gathered per computer and evaluated on its own cadence', /FORECAST_KINDS\.has\(r\.kind\)/.test(svc) && /now\.getTime\(\) - this\.forecastAt >= forecastEveryMs\(\)/.test(svc));
  check('service: the free space and filesystem type are looked up as the engine reads the volume (volumeOf), not upper-cased', /const v = volumeOf\(x\.drive, DRIVE_LETTER\);/.test(body) && /fsType: typeof x\.fsType === 'string' \? x\.fsType : null/.test(body) && !/toUpperCase\(\)/.test(body));
  check('service: a forecast monitor\'s per-drive alerts stay valid while it applies', /FORECAST_KINDS\.has\(r\.kind\)\) validPrefixes\.add\(drivePrefixOf\(r\.key, ep\.id\)\)/.test(svc));
  check('service: it reads the volume history and writes nothing but alerts', /endpointDiskSample\.findMany/.test(body) && !/endpointDiskSample\.(create|update|upsert|delete)/.test(body) && !/endpointInventory\.(create|update|upsert|delete)/.test(body));
  check('service: a breach goes through raise (policies, maintenance, quality rules, tickets), a clear through resolveOpen', /this\.raise\(ep, r, d\.v\.title, d\.v\.detail, now, false, d\.dedupKey\)/.test(body) && /this\.resolveOpen\(d\.dedupKey, null, d\.v\.note, now\)/.test(body));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0184_disk_forecast', 'migration.sql'), 'utf8');
  check('0184: adds the enum value, creates no monitor and no column', /ALTER TYPE "MonitorKind" ADD VALUE IF NOT EXISTS 'DISK_FORECAST';/.test(sql) && !/INSERT INTO|ADD COLUMN|CREATE TABLE/i.test(sql.replace(/^--.*$/gm, '')));
  const kinds = /"MonitorTicketPolicy_kinds" CHECK \(\s*"kinds" IS NULL OR "kinds" <@ ARRAY\[([^\]]*)\]/.exec(sql)?.[1];
  // 0.326: 0184's CHECK is MONITOR_KINDS as it stood then (the first 20), in order; 0420 re-makes it with WINDOWS_SUPPORT (unit-os-support-fleet.mjs).
  check('0184: the automatic-ticket kinds CHECK is MONITOR_KINDS up to DISK_FORECAST, in order', kinds && j(kinds.split(',').map((x) => x.trim().replace(/'/g, ''))) === j(E.MONITOR_KINDS.slice(0, 20)), kinds);
}

if (failures.length) {
  console.error(`unit-disk-forecast: ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`unit-disk-forecast: ${passed} passed`);
