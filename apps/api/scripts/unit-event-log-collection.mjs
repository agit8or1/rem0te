#!/usr/bin/env node
// Tests for event log collection's pure parts and its agent block (0.316,
// §327, mon.event-log-collection; the owner's decision of 2026-12-28),
// against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-event-log-collection.mjs
//
// Proves: the Security log redaction (redact.ts) on real-shaped 4624/4625/4720
// text; the policy parser is strict (an unknown field, log or level is a 400)
// and the Security log is never in a default; which audit action a change is;
// the heartbeat instruction (cursors, ordering, the cap clamped); a device's
// batch is kept only within the policy (logs, levels, the Security log only
// when named and then redacted here whatever the device did, the retention
// window, the byte cap), and the cursor never moves past what did not fit;
// the size cap's environment bounds. Then the heartbeat block: in both
// installers, in one place, reads only, posts once with the device secret,
// keeps every continuation keyword inline (RustdeskService.joinPs's rule).
// With pwsh (PATH or PWSH=) it parses the installers and heartbeat, runs
// Protect-Rem0teEventText against redactSecurityEvent on the same inputs
// (byte for byte), and runs the block against a stub Get-WinEvent and
// Invoke-RestMethod: cursor and first-run XPath, a hostile log name skipped,
// the byte cap and the event cap honoured, Security text redacted before
// it is posted.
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
const C = require(join(dist, 'event-log-collection', 'collect.js'));
const A = require(join(dist, 'event-log-collection', 'agent-block.js'));
const w = require(join(dist, 'public', 'windows-script.js'));

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? `${v}n` : v));
const NOW = Date.parse('2026-12-28T12:00:00Z');
const DAY = 86_400_000;

// Real-shaped Security log text (synthetic names and addresses).
const LOGON_4624 = [
  'An account was successfully logged on.', '', 'Subject:', '\tSecurity ID:\t\tS-1-5-18', '\tAccount Name:\t\tWS01$', '\tAccount Domain:\t\tCONTOSO', '\tLogon ID:\t\t0x3E7',
  '', 'Logon Information:', '\tLogon Type:\t\t3', '\tRestricted Admin Mode:\t-', '', 'New Logon:', '\tSecurity ID:\t\tS-1-5-21-1004336348-1177238915-682003330-1105',
  '\tAccount Name:\t\talice.smith', '\tAccount Domain:\t\tCONTOSO', '\tLogon ID:\t\t0x1A2B3C', '\tLinked Logon ID:\t\t0x0', '\tNetwork Account Name:\t-', '\tNetwork Account Domain:\t-',
  '\tLogon GUID:\t\t{6f8c2a1e-0000-4000-8000-000000000001}', '', 'Network Information:', '\tWorkstation Name:\tLAPTOP-77', '\tSource Network Address:\t192.0.2.45', '\tSource Port:\t\t51234',
  '', 'Detailed Authentication Information:', '\tLogon Process:\t\tNtLmSsp', '\tAuthentication Package:\tNTLM', '\tPackage Name (NTLM only):\tNTLM V2', '\tKey Length:\t\t128',
].join('\r\n');
const MIXED = 'User alice@contoso.example failed from 198.51.100.7 using C:\\Users\\alice\\AppData\\run.exe with password=Hunter2 and token: "abc def" key ' + 'A'.repeat(44) + ' sid S-1-5-21-1-2-3-500\u2028next\u0007bell';

section('Security log redaction (redact.ts), the same table on the device and the server');
{
  const r = R.redactSecurityEvent(LOGON_4624);
  check(!/alice|CONTOSO|LAPTOP-77|192\.0\.2\.45|0x1A2B3C|S-1-5-21|WS01\$|6f8c2a1e/.test(r), 'account, domain, workstation, address, logon id, SID and GUID values are gone', r);
  check(/Account Name:\t\t\[redacted\]/.test(r) && /Source Network Address:\t\[redacted\]/.test(r) && /Security ID:\t\t\[redacted\]/.test(r), 'each such field keeps its label and says [redacted]');
  check(/Network Account Name:\t-(\n|$)/.test(r) && /Restricted Admin Mode:\t-/.test(r), 'a field whose value is "-" (none) is left as it is');
  check(/Logon Type:\t\t3/.test(r) && /Authentication Package:\tNTLM/.test(r) && /Source Port:\t\t51234/.test(r) && /An account was successfully logged on\./.test(r), 'what the event was stays: logon type, package, port, the first line');
  check(!/\r/.test(r) && r.split('\n').length === LOGON_4624.split('\r\n').length, 'CRLF becomes LF, no line lost');
  const m = R.redactSecurityEvent(MIXED);
  check(!/alice@|198\.51\.100\.7|Hunter2|abc def|AAAAAAAAAA|S-1-5-21-1-2-3-500/.test(m) && /\[redacted-email\]/.test(m) && /\[redacted-ip\]/.test(m) && /%USERPROFILE%\\AppData/.test(m)
    && /password=\[redacted\]/.test(m) && /token: \[redacted\]/.test(m) && /\[redacted-sid\]/.test(m), 'e-mail, IPv4, profile path, key=value credentials, long tokens and domain SIDs anywhere in the text', m);
  check(!m.includes('\u2028') && !m.includes(String.fromCharCode(7)), 'line separators and control characters become spaces', J(m));
  check(R.redactSecurityEvent('from 10.0.0.1 build 10.0.19041.1') === 'from [redacted-ip] build 10.0.19041.1', 'a dotted quad is an address wherever it is; a Windows build number is not', R.redactSecurityEvent('from 10.0.0.1 build 10.0.19041.1'));
  check(R.redactSecurityEvent('ab '.repeat(2000)).length === 2000 && R.redactSecurityEvent(null) === '' && R.redactSecurityEvent('') === '', 'at most 2,000 characters; nothing is empty');
  check(R.SECURITY_REDACTIONS.every((x) => !/\\[bsdwBSDW]/.test(x.source.replace(/\\\\/g, ''))), 'no rule uses \\b, \\s, \\d or \\w (their meaning differs between JavaScript and .NET)');
  const fn = R.psRedactFunction();
  check(fn.startsWith('function Protect-Rem0teEventText([string]$s) {') && (fn.match(/-creplace /g) ?? []).length === R.SECURITY_REDACTIONS.length, 'the PowerShell function is the same table, one -creplace a rule');
}

section('The policy: strict, off by default, the Security log never by default');
const refuses = (b, re, n) => {
  try { C.parsePolicy(b); check(false, n, 'accepted'); } catch (e) {
    const r = e.getResponse?.() ?? {};
    check(e.getStatus?.() === 400 && r.code === 'BAD_POLICY' && re.test(r.message), n, `${e.getStatus?.()} ${J(r)}`);
  }
};
const ok = { customerId: 'cust_12345678', enabled: true, logs: ['System', 'Application'], levels: [3, 1, 2], maxBatchKb: 64 };
check(J(C.parsePolicy(ok)) === J({ customerId: 'cust_12345678', enabled: true, logs: ['Application', 'System'], levels: [1, 2, 3], maxBatchKb: 64 }), 'a good policy, logs and levels in a fixed order');
refuses({ ...ok, extra: 1 }, /Unknown field/, 'an unknown field');
refuses({ ...ok, logs: ['Sysmon'] }, /logs must be from/, 'an unknown log');
refuses({ ...ok, logs: [] }, /logs names 1 to 5/, 'no log');
refuses({ ...ok, levels: [6] }, /0 to 5/, 'level 6');
refuses({ ...ok, levels: ['1'] }, /0 to 5/, 'a level as text');
refuses({ ...ok, enabled: 'true' }, /true or false/, 'enabled as text');
refuses({ ...ok, maxBatchKb: 4 }, /16 to 512/, 'a batch cap under 16 KB');
refuses({ ...ok, maxBatchKb: 1024 }, /16 to 512/, 'a batch cap over 512 KB');
refuses({ ...ok, customerId: 'x' }, /customerId/, 'no customer');
refuses([], /object/, 'an array');
const def = C.policyView(null);
check(def.enabled === false && !def.logs.includes('Security') && def.security === false && J(def.levels) === J([1, 2, 3]) && def.maxBatchKb === 128, 'no policy is off; the proposal is Application and System, Critical to Warning, 128 KB, never Security', J(def));
check(C.policyView({ enabled: true, logs: ['Security'], levels: [0], maxBatchKb: 16 }).security === true, 'a policy naming Security says so');
check(C.auditActionFor(null, { enabled: true }) === 'EVENT_COLLECTION_ENABLED' && C.auditActionFor({ enabled: true }, { enabled: false }) === 'EVENT_COLLECTION_DISABLED'
  && C.auditActionFor({ enabled: true }, { enabled: true }) === 'EVENT_COLLECTION_POLICY_CHANGED' && C.auditActionFor(null, { enabled: false }) === 'EVENT_COLLECTION_POLICY_CHANGED', 'on, off, or a change: three audit actions');

section('What the heartbeat hands the agent');
{
  const t0 = new Date(NOW - 60_000), t1 = new Date(NOW);
  const h = C.heartbeatInstruction({ logs: ['Application', 'System', 'Security'], levels: [3, 1], maxBatchKb: 999 }, [{ log: 'Application', recordId: 9007199254740993n, lastBatchAt: t1 }, { log: 'System', recordId: 5n, lastBatchAt: t0 }]);
  check(J(h.logs) === J([{ log: 'Security', after: null }, { log: 'System', after: '5' }, { log: 'Application', after: '9007199254740993' }]), 'the least recently advanced log first (one busy log cannot starve the rest); cursors as exact decimal strings', J(h.logs));
  check(J(h.levels) === J([1, 3]) && h.maxEvents === 500 && h.maxBytes === 512 * 1024, 'levels, 500 events, the byte cap clamped to 512 KB', J(h));
  check(C.heartbeatInstruction({ logs: ['System'], levels: [2], maxBatchKb: 1 }, []).maxBytes === 16 * 1024, 'and to at least 16 KB');
}

section('A device\'s batch is kept only within the policy');
{
  const P = { logs: ['System', 'Security'], levels: [0, 2], maxBatchKb: 16 };
  const at = new Date(NOW - 3_600_000).toISOString();
  const ev = (o) => ({ log: 'System', recordId: '10', eventId: 7, level: 2, provider: 'disk', at, message: 'bad block', ...o });
  const b = C.sanitizeBatch(P, [
    ev({ recordId: '10' }),
    ev({ recordId: '11', level: 4 }),                       // a level the policy does not name
    ev({ log: 'Application', recordId: '3' }),               // a log it does not name
    ev({ log: 'Sysmon', recordId: '4' }),                    // a log nobody may name
    ev({ recordId: '12', at: new Date(NOW + DAY).toISOString() }),        // the future
    ev({ recordId: '13', at: new Date(NOW - 31 * DAY).toISOString() }),   // older than the retention window
    ev({ recordId: 'x' }),                                   // a record id that is not one
    ev({ recordId: '10' }),                                  // the same record twice
    ev({ log: 'Security', recordId: '900', level: 0, eventId: 4624, provider: 'Microsoft-Windows-Security-Auditing', message: LOGON_4624 }),
    ev({ recordId: '14', message: 'ctl\u0000char', provider: 'p'.repeat(300) }),
  ], NOW);
  check(J(b.rows.map((r) => `${r.log}:${r.recordId}`)) === J(['System:10', 'Security:900', 'System:14']), 'kept: the System error, the Security event, the control-character one', J(b.rows.map((r) => `${r.log}:${r.recordId}`)));
  check(b.refused === 7, 'refused and counted: other level, other log, unknown log, future, too old, bad id, duplicate', String(b.refused));
  const sec = b.rows.find((r) => r.log === 'Security');
  check(sec.redacted === true && !/alice|192\.0\.2\.45/.test(sec.message) && /\[redacted\]/.test(sec.message), 'a Security event is redacted on the server whatever the device sent');
  const ctl = b.rows.find((r) => r.recordId === 14n);
  check(ctl.message === 'ctl char' && ctl.provider.length === 128 && ctl.redacted === false, 'control characters become spaces; the provider is cut to 128');
  check(J(b.cursors.sort((x, y) => x.log.localeCompare(y.log))) === J([{ log: 'Security', recordId: 900n }, { log: 'System', recordId: 14n }].map((c) => c)), 'the cursor moves to the newest record taken or refused by the policy', J(b.cursors.map((c) => [c.log, String(c.recordId)])));
  const only = C.sanitizeBatch({ logs: ['System'], levels: [0, 2], maxBatchKb: 16 }, [ev({ log: 'Security', recordId: '1', level: 0 })], NOW);
  check(only.rows.length === 0 && only.refused === 1 && only.cursors.length === 0, 'the Security log is refused unless the policy names it');
  const big = [];
  for (let i = 1; i <= 20; i++) big.push(ev({ recordId: String(i), message: 'y'.repeat(1990) }));
  const capped = C.sanitizeBatch({ logs: ['System'], levels: [2], maxBatchKb: 16 }, big, NOW);
  check(capped.rows.length === 7 && capped.bytes <= 16 * 1024 && capped.deferred === 13 && capped.refused === 0, 'the byte cap (16 KB): seven kept, the rest deferred, not refused', J({ n: capped.rows.length, bytes: capped.bytes, d: capped.deferred }));
  check(capped.cursors[0].recordId === 7n, 'and the cursor stops at the last one kept, so the device sends the rest next time', String(capped.cursors[0]?.recordId));
  const many = [];
  for (let i = 1; i <= 600; i++) many.push(ev({ recordId: String(i), message: 'z' }));
  const lots = C.sanitizeBatch({ logs: ['System'], levels: [2], maxBatchKb: 512 }, many, NOW);
  check(lots.rows.length === 500 && lots.deferred === 100, 'at most 500 events from one request', J({ n: lots.rows.length, d: lots.deferred }));
  check(C.sanitizeBatch(P, 'not a list', NOW).rows.length === 0 && C.sanitizeBatch(P, [null, 3, 'x'], NOW).refused === 3, 'anything else is nothing kept');
}

section('The size cap per customer');
check(C.customerMaxBytes({}) === 512 * 1024 * 1024, '512 MiB by default');
check(C.customerMaxBytes({ EVENT_COLLECT_CUSTOMER_MAX_MB: '2048' }) === 2048 * 1024 * 1024 && C.customerMaxBytes({ EVENT_COLLECT_CUSTOMER_MAX_MB: '1' }) === 64 * 1024 * 1024
  && C.customerMaxBytes({ EVENT_COLLECT_CUSTOMER_MAX_MB: '999999' }) === 102_400 * 1024 * 1024 && C.customerMaxBytes({ EVENT_COLLECT_CUSTOMER_MAX_MB: 'lots' }) === 512 * 1024 * 1024, 'EVENT_COLLECT_CUSTOMER_MAX_MB, bounded to 64 MiB - 100 GiB');
check(C.customerMaxBytes({ EVENT_COLLECT_TEST_CAP_BYTES: '5000' }) === 512 * 1024 * 1024 && C.customerMaxBytes({ NODE_ENV: 'test', EVENT_COLLECT_TEST_CAP_BYTES: '5000' }) === 5000, 'a test cap only under NODE_ENV=test');
check(C.RETENTION_DAYS === 30, '30 days, the owner\'s decision');

section('The heartbeat block');
const signed = w.buildSignedWindowsScript('0.316.0');
const legacy = w.buildLegacyWindowsScript({ version: '1.4.1', host: 'portal.example.com', key: 'A'.repeat(43) + '=', agentVersion: '0.316.0', fallbackVersion: '1.4.1' });
const hbOf = (s) => /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(s)[1];
const blockOf = (hb) => hb.slice(hb.indexOf(A.EVENT_COLLECT_BLOCK_START), hb.indexOf(A.EVENT_COLLECT_BLOCK_END) + A.EVENT_COLLECT_BLOCK_END.length);
const blk = blockOf(hbOf(signed));
{
  const hb = hbOf(signed);
  check(w.EVENT_COLLECT_BLOCK === A.EVENT_COLLECT_BLOCK, 'windows-script.ts holds exactly the block agent-block.ts builds from the redaction table (it imports nothing, so it keeps a copy)');
  check(blk === A.EVENT_COLLECT_BLOCK && blockOf(hbOf(legacy)) === blk, 'both installers carry the block, as built');
  check((hb.match(new RegExp(A.EVENT_COLLECT_BLOCK_START.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g')) ?? []).length === 1 && hb.indexOf(A.EVENT_COLLECT_BLOCK_START) > hb.indexOf('# Apply a staged RustDesk upgrade.') && hb.indexOf(A.EVENT_COLLECT_BLOCK_END) < hb.indexOf('# ---- The tray (0.36)'),
    'once, after the update block and before the tray: outside the monitor block and the 0.34 update-check block');
  const code = blk.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  check(!/\bcatch\s*\{\s*\}/i.test(code), 'collection never uses an empty catch in either installer');
  check(code.includes('catch { $ecMaxBytes = 16384 }') && code.includes('catch { $ecMaxEvents = 1 }') && code.includes("catch { $ecMsg = '' }"),
    'bad limits fall back to the minimum and an unreadable message cannot reuse the last event text');
  check(code.includes('catch { $ecBody = $null; $ecOut = @() }'), 'discard the failed request and batch without logging credentials or event text');
  const cmds = [...new Set([...code.matchAll(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g)].map((m) => m[0]))].filter((c) => c !== 'Protect-Rem0teEventText').sort();
  check(J(cmds) === J(['Get-WinEvent', 'Invoke-RestMethod', 'Out-Null', 'Select-Object']) && J([...new Set(code.match(/ConvertTo-Json/g))]) === J(['ConvertTo-Json']), 'it calls only Get-WinEvent, Select-Object, ConvertTo-Json and one Invoke-RestMethod', J(cmds));
  check(!/Invoke-Expression|\biex\b|Start-Process|wevtutil|Clear-EventLog|Remove-|Set-Content|Out-File|Add-Content|\[scriptblock\]|\$env:|&\s*[$'"(]/i.test(code), 'no expression, process, log clearing, file write, script block or environment read');
  check((code.match(/Invoke-RestMethod/g) ?? []).length === 1 && /\/api\/v1\/enrollment\/event-collect'\)/.test(code) && /rustdeskId = \$id; agentSecret = \$state\.agentSecret/.test(code) && /-TimeoutSec 20/.test(code),
    'one post, to /enrollment/event-collect, with the device secret, 20 seconds at most');
  check(/^if \(\$state\.agentSecret -and \$resp -and \$resp\.data -and \$resp\.data\.eventCollect\) \{$/m.test(blk), 'only when the server asked (its customer collects) and only with the device secret');
  check(/\$ecAllowed = @\('Application','System','Security','Setup','Windows PowerShell'\)/.test(blk) && /if \(-not \(\$ecAllowed -contains \$ecLn\)\) \{ continue \}/.test(blk), 'every log name is checked against the fixed list before it is read');
  check(/\$ecClock\.Elapsed\.TotalSeconds -ge 20/.test(blk) && /if \(\$ecMaxBytes -gt 524288\)/.test(blk) && /if \(\$ecMaxEvents -gt 500\)/.test(blk) && /-MaxEvents \$ecLeft/.test(blk), 'bounded: 20 seconds, 512 KB, 500 events, whatever the server says');
  check(/if \(\$ecLn -eq 'Security'\) \{ \$ecMsg = Protect-Rem0teEventText \$ecMsg \}/.test(blk), 'Security log text is redacted before it leaves');
  check(blk.split('\n').every((l) => !/^(else|elseif|catch|finally|until)\b/.test(l.trim())), 'no line starts with a continuation keyword (RustdeskService.joinPs\'s rule)');
}

section('PowerShell (pwsh): parse, redaction parity, and the block against stubs');
const pwsh = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
if (!pwsh || (process.env.PWSH && !existsSync(process.env.PWSH))) console.log('  (pwsh not found: the PowerShell is not parsed or executed)');
else {
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-evcollect-'));
  try {
    writeFileSync(join(dir, 'signed.ps1'), signed);
    writeFileSync(join(dir, 'legacy.ps1'), legacy);
    writeFileSync(join(dir, 'hb.ps1'), hbOf(signed));
    writeFileSync(join(dir, 'parse.ps1'), `
$bad = 0
foreach ($f in $args) { $t = $null; $e = $null; [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e) | Out-Null; if ($e.Count) { $bad++; Write-Output ("$f : " + $e[0].Message + ' @ line ' + $e[0].Extent.StartLineNumber) } }
exit $bad`);
    const pr = spawnSync(pwsh, ['-NoProfile', '-File', join(dir, 'parse.ps1'), join(dir, 'signed.ps1'), join(dir, 'legacy.ps1'), join(dir, 'hb.ps1')], { encoding: 'utf8' });
    check(pr.status === 0, 'pwsh: the signed and legacy installers and the heartbeat parse with no errors', pr.stdout + pr.stderr);

    // Parity: the same inputs through Protect-Rem0teEventText and redactSecurityEvent.
    const inputs = [LOGON_4624, MIXED, '', 'plain text', 'Account Name:\t-', 'ACCOUNT NAME:   bob', 'pwd = \'quoted secret\' and Authorization: Bearer abc.def', 'x'.repeat(2500),
      'IPs 10.0.0.1, 256.1.1.1, 1.2.3.4.5 and 1.2.3', 'Ünïcödé Account Name: élise\r\nnext', 'C:\\Documents and Settings\\bob\\x', 'tab\there\u0085nel'];
    writeFileSync(join(dir, 'in.json'), JSON.stringify(inputs));
    writeFileSync(join(dir, 'parity.ps1'), `${R.psRedactFunction()}
$in = Get-Content -LiteralPath '${join(dir, 'in.json')}' -Raw -Encoding UTF8 | ConvertFrom-Json
$out = @(); foreach ($s in $in) { $out += ,(Protect-Rem0teEventText ([string]$s)) }
[IO.File]::WriteAllText('${join(dir, 'out.json')}', (ConvertTo-Json -InputObject $out -Compress), [Text.UTF8Encoding]::new($false))`);
    const pp = spawnSync(pwsh, ['-NoProfile', '-File', join(dir, 'parity.ps1')], { encoding: 'utf8' });
    const got = existsSync(join(dir, 'out.json')) ? JSON.parse(readFileSync(join(dir, 'out.json'), 'utf8')) : [];
    const want = inputs.map((s) => R.redactSecurityEvent(s));
    const diff = want.map((x, i) => (x === got[i] ? null : `#${i}: ts=${J(x).slice(0, 160)} ps=${J(got[i]).slice(0, 160)}`)).filter(Boolean);
    check(pp.status === 0 && got.length === inputs.length && diff.length === 0, `pwsh: the device's redaction equals the server's on ${inputs.length} inputs, byte for byte`, pp.stderr + diff.join(' | '));

    // The block against stubs.
    const posts = join(dir, 'posts.txt'), calls = join(dir, 'calls.txt');
    const stub = (resp, events) => `
$ErrorActionPreference = 'Continue'
$id = '123456789'
$state = [pscustomobject]@{ agentSecret = 'S3cretS3cretS3cret'; host = 'portal.example.com' }
$resp = ConvertFrom-Json '${JSON.stringify(resp).replace(/'/g, "''")}'
$global:evs = ConvertFrom-Json '${JSON.stringify(events).replace(/'/g, "''")}'
function Get-WinEvent { param($LogName, $FilterXPath, [switch]$Oldest, $MaxEvents, $ErrorAction)
  Add-Content -LiteralPath '${calls}' -Value ($LogName + ' | ' + $FilterXPath + ' | ' + $Oldest + ' | ' + $MaxEvents)
  $m = @($global:evs | Where-Object { $_.log -eq $LogName } | Select-Object -First $MaxEvents)
  if ($m.Count -eq 0) { throw ([System.Management.Automation.ErrorRecord]::new([Exception]::new('none'), 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $null)) }
  foreach ($x in $m) { [pscustomobject]@{ RecordId = [long]$x.rid; Id = [int]$x.id; Level = [byte]$x.level; ProviderName = $x.provider; TimeCreated = [DateTime]::Parse($x.at).ToUniversalTime(); Message = $x.message } } }
function Invoke-RestMethod { param($Uri, $Method, $Body, $ContentType, [switch]$UseBasicParsing, $TimeoutSec, $ErrorAction)
  Add-Content -LiteralPath '${posts}' -Value ($Uri + ' ' + [Text.Encoding]::UTF8.GetString($Body)) }
${blk}
`;
    const run = (resp, events) => {
      rmSync(posts, { force: true }); rmSync(calls, { force: true });
      writeFileSync(join(dir, 'run.ps1'), stub(resp, events));
      const rr = spawnSync(pwsh, ['-NoProfile', '-File', join(dir, 'run.ps1')], { encoding: 'utf8', timeout: 120_000 });
      const ps = existsSync(posts) ? readFileSync(posts, 'utf8').trim().split('\n').filter(Boolean).map((l) => { const i = l.indexOf(' '); return { uri: l.slice(0, i), body: JSON.parse(l.slice(i + 1)) }; }) : [];
      const cs = existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n').filter(Boolean) : [];
      return { rr, posts: ps, calls: cs };
    };
    const at = new Date().toISOString();
    const evs = [
      { log: 'System', rid: 101, id: 7, level: 2, provider: 'disk', at, message: 'The device has a bad block' },
      { log: 'System', rid: 102, id: 51, level: 3, provider: 'disk', at, message: 'warning' },
      { log: 'Security', rid: 9001, id: 4624, level: 0, provider: 'Microsoft-Windows-Security-Auditing', at, message: LOGON_4624 },
      { log: 'Application', rid: 5, id: 1000, level: 2, provider: 'Application Error', at, message: 'Faulting application' },
    ];
    let r = run({ data: { eventCollect: { logs: [{ log: 'System', after: '100' }, { log: 'Security', after: null }, { log: 'C:\\Windows\\evil', after: null }], levels: [0, 2, 3], maxEvents: 500, maxBytes: 131072 } } }, evs);
    check(r.rr.status === 0 && r.posts.length === 1 && r.posts[0].uri === 'https://portal.example.com/api/v1/enrollment/event-collect' && r.posts[0].body.rustdeskId === '123456789' && r.posts[0].body.agentSecret === 'S3cretS3cretS3cret',
      'pwsh: one post to /enrollment/event-collect with the device secret', r.rr.stderr + J(r.posts).slice(0, 300));
    const b = r.posts[0]?.body ?? { events: [] };
    check(J(b.events.map((e) => `${e.log}:${e.recordId}`)) === J(['System:101', 'System:102', 'Security:9001']) && !b.events.some((e) => e.log === 'Application'), 'pwsh: the named logs only, oldest first', J(b.events.map((e) => `${e.log}:${e.recordId}`)));
    check(r.calls.length === 2 && r.calls[0] === 'System | *[System[EventRecordID > 100 and (Level=0 or Level=2 or Level=3)]] | True | 500' && /^Security \| \*\[System\[TimeCreated\[timediff\(@SystemTime\) <= 86400000\] and \(Level=0/.test(r.calls[1]),
      'pwsh: after the server\'s cursor, or the last 24 hours the first time; the levels in the XPath; oldest first; the hostile log name never read', J(r.calls));
    const s = b.events.find((e) => e.log === 'Security');
    check(!!s && s.message === R.redactSecurityEvent(LOGON_4624) && !/alice|192\.0\.2\.45/.test(J(b)), 'pwsh: the Security text was redacted on the device, exactly as the server would', s?.message?.slice(0, 200));
    check(b.events[0].eventId === 7 && b.events[0].level === 2 && b.events[0].provider === 'disk' && /^\d{4}-\d{2}-\d{2}T/.test(b.events[0].at) && typeof b.events[0].recordId === 'string', 'pwsh: each event: record id as text, event id, level, provider, UTC time, message');
    check(C.sanitizeBatch({ logs: ['System', 'Security'], levels: [0, 2, 3], maxBatchKb: 128 }, b.events, Date.now()).rows.length === 3, 'pwsh → server: the batch the agent posted is accepted whole by sanitizeBatch');
    const bulk = [];
    for (let i = 1; i <= 40; i++) bulk.push({ log: 'System', rid: i, id: 1, level: 2, provider: 'p', at, message: 'm'.repeat(1900) });
    r = run({ data: { eventCollect: { logs: [{ log: 'System', after: null }], levels: [2], maxEvents: 500, maxBytes: 1 } } }, bulk);
    const n = r.posts[0]?.body?.events?.length ?? 0;
    check(n === 8, 'pwsh: a cap under 16 KB is raised to 16 KB; at 16 KB eight 1,900-character events fit and the rest wait', String(n));
    r = run({ data: { eventCollect: { logs: [{ log: 'System', after: null }], levels: [2], maxEvents: 3, maxBytes: 524288 } } }, bulk);
    check((r.posts[0]?.body?.events?.length ?? 0) === 3 && /\| 3$/.test(r.calls[0] ?? ''), 'pwsh: the event cap is asked of Get-WinEvent and honoured', J(r.calls));
    r = run({ data: { eventCollect: { logs: [{ log: 'System', after: null }], levels: [2], maxEvents: 'invalid', maxBytes: 'invalid' } } }, bulk);
    check(r.rr.status === 0 && r.posts.length === 1 && r.posts[0].body.events.length === 1 && /\| 1$/.test(r.calls[0] ?? ''),
      'pwsh: invalid caps still allow just the first small event', J(r.calls));
    r = run({ data: { monitor: null } }, bulk);
    check(r.rr.status === 0 && r.posts.length === 0 && r.calls.length === 0, 'pwsh: no instruction, nothing read and nothing posted');
    r = run({ data: { eventCollect: { logs: [{ log: 'System', after: '1; Remove-Item C:\\' }], levels: ['2 or 1=1'], maxEvents: 5, maxBytes: 65536 } } }, bulk);
    check(/^System \| \*\[System\[TimeCreated\[timediff\(@SystemTime\) <= 86400000\]\]\] \|/.test(r.calls[0] ?? ''), 'pwsh: a cursor or level that is not a number is not put into the XPath', J(r.calls));
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
if (failures.length) { for (const x of failures) console.log(`  - ${x}`); process.exit(1); }
