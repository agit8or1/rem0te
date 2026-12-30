#!/usr/bin/env node
// Tests for Security log redaction on the event monitor and the Event logs
// tab's fetch (0.321, §337, mon.event-log-redaction-monitor-fetch; the
// owner's decision of 2026-12-29), against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-event-log-redaction-paths.mjs
//
// 0.316 redacted collected Security log events (event-log-collection/redact.ts)
// on the device and the server. The owner decided the same redaction applies
// to the event monitor's samples and to a technician's fetched pages. This
// proves both paths on both sides:
//   - the server: sanitizeReport (monitoring/engine.ts) redacts the samples of
//     a monitor on the Security log, and only those; sanitizeEventLogPage
//     (endpoint-inventory) redacts a page fetched from the Security log, and
//     only that log, whatever an older device sent;
//   - the device: the heartbeat defines Protect-Rem0teEventText (redact.ts's
//     table, the collection block's own text) before the fetch and the
//     monitor use it; with pwsh (PATH or PWSH=) Get-Rem0teEventLog and the
//     monitor block run against a stub Get-WinEvent, and what they would send
//     is compared, byte for byte, with redactSecurityEvent.
//
// SIMULATED: stubs stand in for Windows. Nothing here has run on a real
// Windows computer.
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { mkdtempSync, writeFileSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const R = require(join(dist, 'event-log-collection', 'redact.js'));
const E = require(join(dist, 'monitoring', 'engine.js'));
const I = require(join(dist, 'endpoint-inventory', 'endpoint-inventory.service.js'));
const w = require(join(dist, 'public', 'windows-script.js'));

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x);
const AT = '2026-12-29T12:00:00.000Z';

// Real-shaped Security log text (synthetic names and addresses).
const LOGON = [
  'An account failed to log on.', '', 'Subject:', '\tSecurity ID:\t\tS-1-5-18', '\tAccount Name:\t\tWS01$', '\tAccount Domain:\t\tCONTOSO', '',
  'Logon Type:\t\t\t3', '', 'Account For Which Logon Failed:', '\tSecurity ID:\t\tS-1-0-0', '\tAccount Name:\t\talice.smith', '\tAccount Domain:\t\tCONTOSO', '',
  'Failure Information:', '\tFailure Reason:\t\tUnknown user name or bad password.', '\tStatus:\t\t\t0xC000006D', '',
  'Network Information:', '\tWorkstation Name:\tLAPTOP-77', '\tSource Network Address:\t192.0.2.45', '\tSource Port:\t\t51234',
].join('\r\n');
const SECRETS = /alice|CONTOSO|LAPTOP-77|192\.0\.2\.45|WS01\$/;
// What the server keeps of a string: control characters to spaces, trimmed, clamped (engine.ts cleanStr, endpoint-inventory str).
// eslint-disable-next-line no-control-regex -- the server's own clamp, reproduced
const clamp = (s, n) => s.replace(/[\x00-\x1f\x7f]/g, ' ').trim().slice(0, n);

section('The event monitor, on the server (monitoring/engine.ts sanitizeReport)');
{
  const asked = { services: [], eventKeys: ['sec', 'sys'], securityKeys: ['sec'] };
  const s = (message, eventId) => ({ eventId, level: 0, provider: 'Microsoft-Windows-Security-Auditing', message, at: AT });
  const rep = E.sanitizeReport({ events: [
    { key: 'sec', checkedAt: AT, count: 2, newestAt: AT, sample: s(LOGON, 4625), samples: [s(LOGON, 4625), s(`token=abc ${LOGON}`, 4625)] },
    { key: 'sys', checkedAt: AT, count: 1, newestAt: AT, sample: s(`disk on alice.smith at 192.0.2.45`, 7), samples: [s(`disk on alice.smith at 192.0.2.45`, 7)] },
  ] }, asked);
  const sec = rep.events.find((e) => e.key === 'sec'), sys = rep.events.find((e) => e.key === 'sys');
  check(!!sec && !SECRETS.test(J(sec)) && sec.sample.message === clamp(R.redactSecurityEvent(LOGON), E.LIMITS?.sampleChars ?? 300),
    'a Security monitor\'s newest sample is redacted with the collection table, then clamped', sec?.sample?.message);
  check(!!sec && sec.samples.length === 2 && sec.samples.every((x) => !SECRETS.test(x.message ?? '') && /\[redacted\]/.test(x.message ?? '') && /Logon Type:/.test(x.message ?? '')),
    'every one of its samples is redacted, and the event\'s shape (logon type) is kept', J(sec?.samples));
  check(!!sys && /alice\.smith/.test(sys.sample.message) && /192\.0\.2\.45/.test(sys.samples[0].message), 'a monitor on another log is kept as the device sent it, only clamped', J(sys));
  const old = E.sanitizeReport({ events: [{ key: 'sec', checkedAt: AT, count: 1, newestAt: AT, sample: s(LOGON.slice(0, 300), 4625) }] }, asked);
  check(!SECRETS.test(J(old)), 'an older device\'s sample, cut at 300 characters mid-field, is redacted too', old.events[0]?.sample?.message);
  const none = E.sanitizeReport({ events: [{ key: 'sec', checkedAt: AT, count: 1, newestAt: AT, sample: s(LOGON, 4625) }] }, { services: [], eventKeys: ['sec'] });
  check(/alice/.test(none.events[0]?.sample?.message ?? ''), 'only the keys the caller names as Security monitors are redacted (none named, none redacted)');
  const forged = E.sanitizeReport({ events: [{ key: 'evil', checkedAt: AT, count: 1, sample: s(LOGON, 1) }] }, asked);
  check(forged.events.length === 0, 'a key nobody asked for is still dropped');
  const mon = readFileSync(join(here, '..', 'src', 'monitoring', 'monitoring.service.ts'), 'utf8');
  check(/securityKeys: \(cfg\?\.events \?\? \[\]\)\.filter\(\(e\) => e\.log === 'Security'\)\.map\(\(e\) => e\.key\)/.test(mon), 'ingestReport names the monitors on the Security log from its own rules, never the device\'s word');
}

section('The Event logs tab\'s fetch, on the server (endpoint-inventory sanitizeEventLogPage)');
{
  const ev = (message) => ({ timeCreated: AT, eventId: 4625, level: 0, provider: 'Microsoft-Windows-Security-Auditing', message });
  const sec = I.sanitizeEventLogPage([ev(LOGON), ev(`password=Hunter2 ${'B'.repeat(50)}`)], 'Security');
  check(sec.length === 2 && sec[0].message === clamp(R.redactSecurityEvent(LOGON), 2000) && !SECRETS.test(J(sec)) && /Logon Type:/.test(sec[0].message),
    'a Security page is redacted with the collection table before it is clamped', sec[0]?.message);
  check(!/Hunter2|BBBBBBBBBB/.test(sec[1].message), 'credentials and long tokens in a Security message are redacted', sec[1]?.message);
  const sys = I.sanitizeEventLogPage([ev(LOGON)], 'System');
  check(/alice\.smith/.test(sys[0].message) && sys[0].message === clamp(LOGON, 2000), 'a page from another log is kept as the device sent it, only clamped');
  check(/alice/.test(I.sanitizeEventLogPage([ev(LOGON)], 'security')[0].message) && /alice/.test(I.sanitizeEventLogPage([ev(LOGON)], undefined)[0].message),
    'the log is the command\'s validated parameter, exactly "Security" (the request refuses anything else)');
  check(I.sanitizeEventLogPage([ev(LOGON.repeat(4))], 'Security')[0].message.length <= 2000, 'a long Security message is still at most 2,000 characters');
  const svc = readFileSync(join(here, '..', 'src', 'endpoint-inventory', 'endpoint-inventory.service.ts'), 'utf8');
  check(/result = \{ events: this\.sanitizeEvents\(payload\.events, \(cmd\.params as \{ logName\?: unknown \} \| null\)\?\.logName\) \};/.test(svc),
    'completeCommand decides from the command\'s own logName');
}

section('The device: the heartbeat redacts before the fetch and the monitor send');
const script = w.buildSignedWindowsScript('0.321.0');
const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(script)[1];
{
  check(w.EVENT_REDACT_FUNCTION === R.psRedactFunction(), 'the heartbeat\'s Protect-Rem0teEventText is redact.ts\'s table, the collection block\'s own text');
  const def = hb.indexOf('function Protect-Rem0teEventText(');
  check(def > 0 && def < hb.indexOf('function Get-Rem0teEventLog(') && def < hb.indexOf('# ---- Monitoring (0.29)') && hb.indexOf(w.EVENT_REDACT_FUNCTION) === def,
    'it is defined before the fetch and the monitor block use it');
  const fn = hb.slice(hb.indexOf('function Get-Rem0teEventLog('), hb.indexOf('\n}\n', hb.indexOf('function Get-Rem0teEventLog(')));
  check(fn.includes("if ($logName -eq 'Security') { $m = Protect-Rem0teEventText $m }\n        elseif ($m.Length -gt 2000) { $m = $m.Substring(0, 2000) }"), 'the fetch redacts a Security page, and clamps any other');
  const mb = hb.slice(hb.indexOf('# ---- Monitoring (0.29)'), hb.indexOf('# Apply a staged RustDesk upgrade.'));
  check(mb.includes("if ($ln -eq 'Security') { $m = Protect-Rem0teEventText $m }\n                if ($m.Length -gt 300)") && mb.includes("if ($ln -eq 'Security') { $m5 = Protect-Rem0teEventText $m5 }\n                    if ($m5.Length -gt 300)"),
    'the monitor block redacts a Security monitor\'s newest sample and its five, before cutting each to 300');
  for (const legacy of [typeof w.buildLegacyWindowsScript === 'function' ? w.buildLegacyWindowsScript('0.321.0') : null].filter(Boolean)) {
    check(legacy.includes('function Protect-Rem0teEventText(') && legacy.indexOf('function Protect-Rem0teEventText(') < legacy.indexOf('function Get-Rem0teEventLog('), 'the legacy installer\'s heartbeat defines it first too');
  }
}

const pwsh = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
if (!pwsh || (process.env.PWSH && !existsSync(process.env.PWSH))) console.log('  (pwsh not found: the PowerShell is not run)');
else {
  section('pwsh: the fetch and the monitor block against a stub Get-WinEvent');
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-evredact-'));
  const fnOf = (name) => { const a = hb.indexOf(`function ${name}(`); return hb.slice(a, hb.indexOf('\n}\n', a) + 3); };
  const prot = fnOf('Protect-Rem0teEventText');
  const fetchFn = fnOf('Get-Rem0teEventLog');
  const mb = hb.slice(hb.indexOf('# ---- Monitoring (0.29)'), hb.indexOf('# Apply a staged RustDesk upgrade.'));
  writeFileSync(join(dir, 'msg.txt'), LOGON);
  const cfg = { data: { monitor: { v: 1, services: [], events: [
    { key: 'sec', log: 'Security', ids: [4625], levels: [], provider: null, since: null },
    { key: 'sys', log: 'System', ids: [7], levels: [], provider: null, since: null },
  ] } } };
  writeFileSync(join(dir, 'cfg.json'), J(cfg));
  writeFileSync(join(dir, 'run.ps1'), `
$ErrorActionPreference = 'Continue'
$id = '123456789'; $state = [pscustomobject]@{ agentSecret = 'secretsecretsecret'; host = 'portal.test' }
$msg = [IO.File]::ReadAllText('${join(dir, 'msg.txt')}')
function Get-WinEvent { param($FilterHashtable, $MaxEvents, $ErrorAction)
  $ln = [string]$FilterHashtable.LogName
  return @([pscustomobject]@{ Id = 4625; Level = 0; ProviderName = 'Microsoft-Windows-Security-Auditing'; TimeCreated = (Get-Date); Message = $msg })
}
function Invoke-RestMethod { param($Uri, $Method, $Body, $ContentType, [switch]$UseBasicParsing, $TimeoutSec, $ErrorAction) [IO.File]::WriteAllText('${join(dir, 'mon.json')}', [string]$Body) }
${prot}
${fetchFn}
$out = @{ security = @(Get-Rem0teEventLog ([pscustomobject]@{ logName = 'Security'; sinceHours = 24; maxEvents = 5 })); system = @(Get-Rem0teEventLog ([pscustomobject]@{ logName = 'System'; sinceHours = 24; maxEvents = 5 })) }
[IO.File]::WriteAllText('${join(dir, 'fetch.json')}', ($out | ConvertTo-Json -Depth 6 -Compress))
$resp = Get-Content -Raw '${join(dir, 'cfg.json')}' | ConvertFrom-Json
${mb}
`);
  const r = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', join(dir, 'run.ps1')], { encoding: 'utf8', timeout: 120_000 });
  let fetched = null, mon = null;
  try { fetched = JSON.parse(readFileSync(join(dir, 'fetch.json'), 'utf8').replace(/^\uFEFF/, '')); mon = JSON.parse(readFileSync(join(dir, 'mon.json'), 'utf8').replace(/^\uFEFF/, '')); } catch { /* checked below */ }
  check(r.status === 0 && !!fetched && !!mon, 'the fetch and the monitor block run', `${r.status} ${r.stderr.slice(0, 600)}`);
  if (fetched) {
    check(fetched.security[0]?.message === R.redactSecurityEvent(LOGON), 'the fetch: a Security message is exactly what redactSecurityEvent makes of it', J(fetched.security[0]?.message));
    check(fetched.system[0]?.message === LOGON, 'the fetch: a System message is sent as read (the server clamps it)');
  }
  if (mon) {
    const sec = mon.events.find((e) => e.key === 'sec'), sys = mon.events.find((e) => e.key === 'sys');
    const want = R.redactSecurityEvent(LOGON).slice(0, 300);
    check(sec?.sample?.message === want && (sec.samples ?? []).length === 1 && sec.samples[0].message === want && !SECRETS.test(J(sec)),
      'the monitor: a Security monitor\'s sample and its five are redacted, then cut to 300', J(sec?.sample?.message));
    check(sys?.sample?.message === LOGON.slice(0, 300), 'the monitor: another log\'s sample is only cut to 300', J(sys?.sample?.message));
    const back = E.sanitizeReport(mon, { services: [], eventKeys: ['sec', 'sys'], securityKeys: ['sec'] });
    check(!SECRETS.test(J(back.events.find((e) => e.key === 'sec'))), 'and the server, redacting again, keeps it redacted');
  }
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
