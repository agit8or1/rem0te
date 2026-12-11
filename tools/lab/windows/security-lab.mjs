#!/usr/bin/env node
// Windows lab (0.155, §147): the Windows revision (UBR) the inventory reports,
// the Security Update Guide build match against a recorded month, and the MDM
// enrolment read, on a real Windows.
//
//   node --experimental-strip-types --no-warnings tools/lab/windows/security-lab.mjs --part <dir> [--work C:\lab\sec]
//   node --experimental-strip-types --no-warnings tools/lab/windows/security-lab.mjs --dry-run
//
// What runs is the agent's own code, cut out of buildSignedWindowsScript()
// exactly as the portal serves it, under Windows PowerShell 5.1, as the
// runner's administrator and as SYSTEM (a scheduled task, as the heartbeat
// runs):
//
//   1. sec.vuln-ubr-lab. The heartbeat's inventory functions
//      (Get-Rem0teInventory and the uninstall-kind helpers it calls). The
//      whole inventory is serialised as the agent posts it (ConvertTo-Json
//      -Depth 8) and osRevision is read back through the server's own
//      bounds (0–999999, as endpoint-inventory.service.ts keeps it). It must
//      equal the UBR that reg.exe reads and the fourth number `ver` prints,
//      and osBuild the third: two sources that are not PowerShell.
//   2. The build match. vuln-msrc.ts's parseMsrcDoc and buildExposure, on a
//      recorded real Security Update Guide month committed to the repository
//      (apps/api/scripts/fixtures/msrc-cvrf-2026-Nov.json.gz, its source and
//      digests in the .source.json beside it). Nothing is fetched: the lab
//      checks the file's SHA-256 against the record, and the parse against
//      the digest recorded from the full document. The runner's build, family
//      and revision must be decided (matched or no match, never unknown), and
//      the decision must agree with a count made here from the rows.
//   3. sec.authority-enrolment-lab. Get-Rem0tePalEnrolment and the presence
//      read it calls. On this runner, which no MDM has enrolled, it must say
//      absent or nokey (not enrolled once sanitised and judged by controls.ts
//      mdmEnrolment). Then a synthetic enrolment is written: a new GUID-named
//      key under HKLM\SOFTWARE\Microsoft\Enrollments with a
//      DiscoveryServiceFullURL on lab.invalid. It must flip the read to set
//      (enrolled) for both callers; the same GUID key without the value, and
//      a key whose name is not a GUID with it, must not; and once the keys
//      are removed the read must be what it was. The keys are removed in a
//      finally block, and the lab refuses to write anything unless it runs on
//      a GitHub-hosted runner and the computer was not enrolled to begin with.
//
// Network: none. Nothing here opens a socket; the CVRF month is a committed
// file. Writes: the work directory, the part directory, one scheduled task
// (removed) and the synthetic registry keys (removed).
//
// Writes to the part directory: security-lab-evidence.jsonl (one line per
// result) and security-lab-os.json.

import { mkdirSync, writeFileSync, readFileSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { loadTs, repoRoot as root } from '../ts-hooks.mjs';

const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : d; };
const dryRun = args.includes('--dry-run');

const ws = await loadTs('apps/api/src/public/windows-script.ts');
const cat = await loadTs('apps/api/src/diagnostics-catalog/catalog.ts');
const ctl = await loadTs('apps/api/src/security-center/controls.ts');
const msrc = await loadTs('apps/api/src/security-center/vuln-msrc.ts');
const VERSION = JSON.parse(readFileSync(join(root, 'version.json'), 'utf8')).version;

// ── The agent's code, as served ────────────────────────────────────────────
const script = ws.buildSignedWindowsScript(VERSION);
const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(script)?.[1];
if (!hb) throw new Error('no heartbeat body in the signed installer');
const INV_FROM = "# How a program's uninstall key could be removed silently (0.42)";
const INV_TO = 'function Get-Rem0tePendingUpdates';
const ia = hb.indexOf(INV_FROM), ib = hb.indexOf(INV_TO);
if (ia < 0 || ib < ia) throw new Error('no inventory functions in the heartbeat');
const inventoryRegion = hb.slice(ia, ib);
if (!/function Get-Rem0teInventory \{/.test(inventoryRegion) || !/osRevision = \$ubr/.test(inventoryRegion)) throw new Error('the inventory region has no Get-Rem0teInventory reporting osRevision');
/** One function's text, from `function <name>` to the first closing brace at column 0. */
function fnText(name) {
  const a = hb.indexOf(`\nfunction ${name}`);
  if (a < 0) throw new Error(`no ${name} in the heartbeat`);
  const b = hb.indexOf('\n}\n', a);
  return hb.slice(a + 1, b + 3);
}
const enrolmentRegion = fnText('Get-Rem0tePalPresent') + fnText('Get-Rem0tePalEnrolment');
if (!enrolmentRegion.includes("'HKLM:\\SOFTWARE\\Microsoft\\Enrollments'") || !enrolmentRegion.includes(`'${cat.MDM_ENROLLMENT.marker}'`)) throw new Error('the enrolment read does not name Enrollments and its marker');

// ── The recorded Security Update Guide month ────────────────────────────────
const FIX = join(root, 'apps/api/scripts/fixtures/msrc-cvrf-2026-Nov.json.gz');
const FIX_SOURCE = JSON.parse(readFileSync(join(root, 'apps/api/scripts/fixtures/msrc-cvrf-2026-Nov.source.json'), 'utf8'));
const sha = (b) => createHash('sha256').update(b).digest('hex');

// ── PowerShell: the runner, and SYSTEM through a scheduled task ─────────────
const RUNNER = String.raw`param([Parameter(Mandatory = $true)][string]$Mode, [Parameter(Mandatory = $true)][string]$Out)
# Lab harness (0.155), not agent code. Dot-sources the agent's own functions
# and writes what they return to a file.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$enc = New-Object Text.UTF8Encoding($false)
$who = @{ identity = $null; isSystem = $false; elevated = $false; psVersion = [string]$PSVersionTable.PSVersion; session = [Diagnostics.Process]::GetCurrentProcess().SessionId }
try {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    $who.identity = $me.Name; $who.isSystem = $me.IsSystem
    $who.elevated = ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $who.identity = 'unknown (' + $_.Exception.Message + ')' }
$parse = @()
foreach ($f in @((Join-Path $here 'inventory.ps1'), (Join-Path $here 'enrolment.ps1'), $MyInvocation.MyCommand.Path)) {
    $tk = $null; $er = $null
    [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tk, [ref]$er) | Out-Null
    foreach ($x in @($er)) { if ($x) { $parse += ((Split-Path -Leaf $f) + ': ' + $x.Message + ' @ line ' + $x.Extent.StartLineNumber) } }
}
. (Join-Path $here 'inventory.ps1')
. (Join-Path $here 'enrolment.ps1')
$o = @{ who = $who; parseErrors = $parse; mode = $Mode }
$sw = [Diagnostics.Stopwatch]::StartNew()
if ($Mode -eq 'inventory') {
    $inv = Get-Rem0teInventory
    # As the agent posts it (Send-Rem0teResult): the whole inventory, -Depth 8.
    [IO.File]::WriteAllText(($Out + '.inventory.json'), ($inv | ConvertTo-Json -Depth 8 -Compress), $enc)
} else {
    $o.enrolment = Get-Rem0tePalEnrolment
}
$o.ms = [int]$sw.ElapsedMilliseconds
[IO.File]::WriteAllText($Out, ($o | ConvertTo-Json -Depth 6), $enc)
`;

const AS_SYSTEM = String.raw`param([string]$Runner, [string]$Mode, [string]$Out, [string]$Ps)
$ErrorActionPreference = 'Stop'
$name = 'rem0te-lab-security-system'
Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
$act = New-ScheduledTaskAction -Execute $Ps -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $Runner + '" -Mode ' + $Mode + ' -Out "' + $Out + '"')
$set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $name -Action $act -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Settings $set | Out-Null
Start-ScheduledTask -TaskName $name
$deadline = (Get-Date).AddMinutes(10)
while (-not (Test-Path -LiteralPath $Out) -and (Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    $st = (Get-ScheduledTask -TaskName $name).State
    if ([string]$st -eq 'Ready' -and -not (Test-Path -LiteralPath $Out)) { Start-Sleep -Seconds 3; if (-not (Test-Path -LiteralPath $Out)) { break } }
}
$info = Get-ScheduledTaskInfo -TaskName $name
Unregister-ScheduledTask -TaskName $name -Confirm:$false
'last result 0x{0:X}, written {1}' -f [int64]$info.LastTaskResult, (Test-Path -LiteralPath $Out)
`;

function writeFiles(work) {
  mkdirSync(work, { recursive: true });
  const crlf = (s) => s.replace(/\r?\n/g, '\r\n');
  // A UTF-8 byte-order mark: Windows PowerShell 5.1 reads a file without one as the ANSI code page.
  const put = (name, s) => writeFileSync(join(work, name), '\ufeff' + crlf(s), 'utf8');
  put('inventory.ps1', inventoryRegion);
  put('enrolment.ps1', enrolmentRegion);
  put('runner.ps1', RUNNER);
  put('as-system.ps1', AS_SYSTEM);
}

const lines = [];
const add = (id, status, detail, extra = {}) => { lines.push({ id, status, detail, real: !dryRun, ...extra }); console.log(`${status.padEnd(4)} ${id}: ${detail}`); };
const readJson = (p) => JSON.parse(readFileSync(p, 'utf8').replace(/^\ufeff/, ''));
/** endpoint-inventory.service.ts int(): a finite number, rounded, inside the bounds, else nothing. */
const serverInt = (v, min, max) => { const n = typeof v === 'number' ? v : typeof v === 'string' ? Number(v) : NaN; if (!Number.isFinite(n)) return undefined; const r = Math.round(n); return r < min || r > max ? undefined : r; };

/** The recorded month: the committed file, checked against its record, then parsed. */
function fixture() {
  const gz = readFileSync(FIX);
  if (sha(gz) !== FIX_SOURCE.gzipSha256) return { ok: false, why: `the fixture's SHA-256 ${sha(gz)} is not the recorded ${FIX_SOURCE.gzipSha256}` };
  const raw = gunzipSync(gz);
  if (sha(raw) !== FIX_SOURCE.reducedSha256) return { ok: false, why: 'the unpacked fixture is not the recorded one' };
  const p = msrc.parseMsrcDoc(JSON.parse(raw.toString('utf8')));
  if (!p.ok) return { ok: false, why: 'parseMsrcDoc refused the recorded month' };
  if (sha(JSON.stringify(p.rows)) !== FIX_SOURCE.parseRowsSha256) return { ok: false, why: 'parseMsrcDoc no longer gives the rows recorded from the full document' };
  return { ok: true, rows: p.rows, cves: p.cves };
}

/** The build match for one build, decided by vuln-msrc.ts and counted again here from the rows. */
function buildMatch(id, rows, d) {
  const now = Date.now();
  const e = msrc.buildExposure({ platform: 'windows', agentVersion: VERSION, osCaption: d.osCaption, osBuild: d.osBuild, osRevision: d.osRevision, inventoryAt: now }, rows, 'fresh', now);
  const fam = msrc.familyOf(d.osCaption);
  const mine = rows.filter((r) => r.build === msrc.cleanBuild(d.osBuild) && r.family === fam);
  const missing = new Set(mine.filter((r) => d.osRevision < r.fixedRevision).map((r) => r.cveId));
  const want = !mine.length ? 'unknown' : missing.size ? 'matched' : 'no_match';
  const fixed = mine.map((r) => r.fixedRevision);
  const range = fixed.length ? `${Math.min(...fixed)}–${Math.max(...fixed)}` : 'none';
  const ok = e.state === want && e.state !== 'unknown' && e.cves.length === missing.size;
  add(id, ok ? 'pass' : 'fail',
    `${d.osCaption} build ${d.osBuild} revision ${d.osRevision} (${fam}): ${msrc.BUILD_STATE_LABEL[e.state]}${e.reason ? ` (${e.reason})` : ''}; the ${FIX_SOURCE.id} month lists ${mine.length} fixes for this build and family, fixed revisions ${range}; counted here: ${missing.size} CVE(s) whose fix is above this revision, expected ${want}${e.cves.length ? `; first: ${e.cves.slice(0, 5).map((c) => `${c.cve} (${c.kb ?? 'no KB'}, fixed in ${c.fixedRevision})`).join(', ')}` : ''}`,
    { state: e.state, reason: e.reason, cves: e.cves.length });
  return e;
}

/** A baseline word, sanitised and judged as the portal does. */
const judgeEnrolment = (word) => ctl.mdmEnrolment(cat.sanitizeResult('security_baseline', { authority: { read: true, hints: {}, tamperSource: null, mdmEnrollment: word } }));

if (dryRun) {
  // Off Windows: write the files, parse them with pwsh, run both modes under
  // pwsh (nearly every Windows command is missing, so the values say nothing
  // about Windows), and decide the build match for every build the recorded
  // month lists, at its lowest fixed revision minus one (matched) and at its
  // highest (no match), plus a build it does not list (unknown).
  const work = mkdtempSync(join(process.env.TMPDIR || tmpdir(), 'rem0te-seclab-'));
  writeFiles(work);
  const f = fixture();
  add('security-lab/fixture', f.ok ? 'pass' : 'fail', f.ok ? `${FIX_SOURCE.id}: ${f.rows.length} rows, ${f.cves} CVEs, the recorded SHA-256 and parse digest` : f.why);
  if (f.ok) {
    let bad = 0;
    for (const b of FIX_SOURCE.builds) {
      const cap = b.family === 'server' ? 'Microsoft Windows Server 2025 Datacenter' : 'Microsoft Windows 11 Enterprise';
      const lo = msrc.buildExposure({ platform: 'windows', agentVersion: VERSION, osCaption: cap, osBuild: b.build, osRevision: b.minFixedRevision - 1, inventoryAt: 1 }, f.rows, 'fresh', 2);
      const hi = msrc.buildExposure({ platform: 'windows', agentVersion: VERSION, osCaption: cap, osBuild: b.build, osRevision: b.maxFixedRevision, inventoryAt: 1 }, f.rows, 'fresh', 2);
      if (lo.state !== 'matched' || hi.state !== 'no_match') bad++;
    }
    const none = msrc.buildExposure({ platform: 'windows', agentVersion: VERSION, osCaption: 'Microsoft Windows 11 Pro', osBuild: '99999', osRevision: 1, inventoryAt: 1 }, f.rows, 'fresh', 2);
    add('security-lab/build-match-plumbing', !bad && none.reason === 'build_not_in_guide' ? 'pass' : 'fail', `${FIX_SOURCE.builds.length} builds of the recorded month: matched one below the lowest fixed revision, no match at the highest (${bad} wrong); a build it does not list is ${none.state} (${none.reason})`);
  }
  const pwsh = process.env.PWSH || 'pwsh';
  const probe = spawnSync(pwsh, ['-NoProfile', '-Command', '$PSVersionTable.PSVersion.ToString()'], { encoding: 'utf8' });
  if (probe.status !== 0) {
    console.log('dry run: no pwsh (set PWSH), nothing parsed or run');
  } else {
    writeFileSync(join(work, 'parse.ps1'), "$bad = 0\nforeach ($f in $args) { $t = $null; $e = $null; [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e) | Out-Null; foreach ($x in $e) { $bad++; Write-Output (\"$f : \" + $x.Message + ' @ ' + $x.Extent.StartLineNumber) } }\nexit $bad\n");
    const pr = spawnSync(pwsh, ['-NoProfile', '-File', join(work, 'parse.ps1'), ...['inventory.ps1', 'enrolment.ps1', 'runner.ps1', 'as-system.ps1'].map((x) => join(work, x))], { encoding: 'utf8' });
    add('security-lab/dry/parse', pr.status === 0 ? 'pass' : 'fail', pr.status === 0 ? `inventory.ps1 (${inventoryRegion.length} characters), enrolment.ps1 (${enrolmentRegion.length}), runner.ps1 and as-system.ps1 parse under pwsh ${probe.stdout.trim()}` : `${pr.stdout}${pr.stderr}`.slice(0, 800));
    for (const mode of ['inventory', 'enrolment']) {
      const out = join(work, `dry-${mode}.json`);
      const r = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', join(work, 'runner.ps1'), '-Mode', mode, '-Out', out], { encoding: 'utf8', timeout: 5 * 60_000 });
      if (!existsSync(out)) { add(`security-lab/dry/${mode}`, 'fail', `the runner wrote nothing (exit ${r.status}): ${(r.stdout + r.stderr).slice(-600)}`); continue; }
      const o = readJson(out);
      if (mode === 'inventory') {
        const inv = existsSync(`${out}.inventory.json`) ? readJson(`${out}.inventory.json`) : null;
        add('security-lab/dry/inventory', inv && 'osRevision' in inv ? 'pass' : 'fail', `Get-Rem0teInventory ran and its JSON carries osRevision (${JSON.stringify(inv?.osRevision ?? null)} here, off Windows)`);
      } else {
        const word = o.enrolment;
        add('security-lab/dry/enrolment', ['nokey', 'absent', 'unreadable', 'set'].includes(word) ? 'pass' : 'fail', `Get-Rem0tePalEnrolment said ${JSON.stringify(word)} (off Windows there is no HKLM), judged ${judgeEnrolment(word)}`);
      }
    }
  }
  if (opt('--part')) {
    mkdirSync(opt('--part'), { recursive: true });
    writeFileSync(join(opt('--part'), 'security-lab-evidence.jsonl'), lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
  }
  rmSync(work, { recursive: true, force: true });
  const failed = lines.filter((l) => l.status === 'fail');
  console.log(`\ndry run: ${lines.length} results, ${failed.length} plumbing failures`);
  process.exit(failed.length ? 1 : 0);
}

// ── On Windows ──────────────────────────────────────────────────────────────
if (process.platform !== 'win32') { console.error('run this on Windows (or pass --dry-run)'); process.exit(2); }
// The synthetic enrolment is written only on a disposable GitHub-hosted runner.
if (process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted') {
  console.error('refusing to run: this lab writes registry keys and runs only on a GitHub-hosted runner (GITHUB_ACTIONS=true, RUNNER_ENVIRONMENT=github-hosted)');
  process.exit(2);
}
// 0.191: without --part or RUNNER_TEMP (a job's own private directory), a fresh
// 0700 directory under the temp dir, never a predictable shared name.
const part = resolve(opt('--part', process.env.RUNNER_TEMP ? join(process.env.RUNNER_TEMP, 'lab-part') : mkdtempSync(join(tmpdir(), 'lab-part-'))));
const work = opt('--work', 'C:\\lab\\sec');
mkdirSync(part, { recursive: true });
rmSync(work, { recursive: true, force: true });
writeFiles(work);
const sys32 = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32');
const ps51 = join(sys32, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
// As diagnostics-lab.mjs: 5.1 started from PowerShell 7 must rebuild its own module path.
const psEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toUpperCase() !== 'PSMODULEPATH'));
const ps = (file, extra = [], timeout = 15 * 60_000) => spawnSync(ps51, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', join(work, file), ...extra], { encoding: 'utf8', timeout, env: psEnv });
const psCmd = (cmd) => spawnSync(ps51, ['-NoProfile', '-NonInteractive', '-Command', cmd], { encoding: 'utf8', env: psEnv });

// Two sources that are not PowerShell: reg.exe and ver.
const regq = spawnSync(join(sys32, 'reg.exe'), ['query', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', '/v', 'UBR'], { encoding: 'utf8' });
const regUbr = (() => { const m = /\bUBR\s+REG_DWORD\s+0x([0-9a-fA-F]+)/.exec(regq.stdout ?? ''); return m ? parseInt(m[1], 16) : null; })();
const verOut = spawnSync(join(sys32, 'cmd.exe'), ['/d', '/c', 'ver'], { encoding: 'utf8' }).stdout ?? '';
const verM = /\[Version (\d+)\.(\d+)\.(\d+)\.(\d+)\]/.exec(verOut);
const ver = verM ? { build: verM[3], revision: Number(verM[4]) } : null;
const osr = psCmd("$o = Get-CimInstance Win32_OperatingSystem; $c = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; @{ caption = $o.Caption; version = $o.Version; build = $o.BuildNumber; ubr = $c.UBR; displayVersion = $c.DisplayVersion; productType = $o.ProductType } | ConvertTo-Json -Compress");
const os = (() => { try { return JSON.parse(osr.stdout.trim()); } catch { return { caption: null, error: osr.stderr }; } })();
writeFileSync(join(part, 'security-lab-os.json'), JSON.stringify({ ...os, regUbr, ver: verOut.trim() }, null, 2));
add('security-lab/os', regUbr !== null && ver ? 'pass' : 'fail', `${os.caption} ${os.version}; reg.exe UBR ${regUbr}; ver "${verOut.trim()}"`);

function runAs(caller, mode) {
  const out = join(work, `${caller}-${mode}.json`);
  rmSync(out, { force: true });
  rmSync(`${out}.inventory.json`, { force: true });
  const started = Date.now();
  const r = caller === 'admin'
    ? ps('runner.ps1', ['-Mode', mode, '-Out', out])
    : ps('as-system.ps1', ['-Runner', join(work, 'runner.ps1'), '-Mode', mode, '-Out', out, '-Ps', ps51]);
  const secs = Math.round((Date.now() - started) / 1000);
  if (!existsSync(out)) return { error: `the runner wrote nothing in ${secs} s (exit ${r.status}): ${(r.stdout + r.stderr).slice(-600)}` };
  const o = readJson(out);
  const who = o.who ?? {};
  if ((caller === 'system') !== !!who.isSystem) return { error: `ran as ${who.identity}, not as ${caller}` };
  return { o, secs, who: `${who.identity} (system ${who.isSystem}, elevated ${who.elevated}, session ${who.session}, PowerShell ${who.psVersion})`, out, task: caller === 'system' ? r.stdout.trim() : '' };
}

// 1 and 2: the revision, and the build match.
const f = fixture();
add('security-lab/fixture', f.ok ? 'pass' : 'fail', f.ok ? `${FIX_SOURCE.id} (${FIX_SOURCE.title}, fetched ${FIX_SOURCE.fetchedAt} from ${FIX_SOURCE.url}, never in CI): ${f.rows.length} rows, ${f.cves} CVEs; the committed file's SHA-256 and its parse are the recorded ones` : f.why);
for (const caller of ['admin', 'system']) {
  const r = runAs(caller, 'inventory');
  if (r.error) { add(`security-lab/${caller}/ubr`, 'fail', r.error); continue; }
  const perr = [].concat(r.o.parseErrors ?? []).filter(Boolean);
  add(`security-lab/${caller}/parse`, perr.length ? 'fail' : 'pass', perr.length ? perr.join('; ').slice(0, 800) : `inventory.ps1 and enrolment.ps1 (the agent's own functions) parse under PowerShell ${r.o.who?.psVersion}; ran as ${r.who}${r.task ? `; task: ${r.task}` : ''}`);
  let inv = null;
  try { inv = readJson(`${r.out}.inventory.json`); } catch { /* reported below */ }
  const rev = serverInt(inv?.osRevision, 0, 999_999);
  const d = { osCaption: typeof inv?.osCaption === 'string' ? inv.osCaption : null, osBuild: typeof inv?.osBuild === 'string' ? inv.osBuild : null, osRevision: rev ?? null };
  const ok = rev !== undefined && rev === regUbr && ver && rev === ver.revision && d.osBuild === ver.build;
  add(`security-lab/${caller}/ubr`, ok ? 'pass' : 'fail',
    `Get-Rem0teInventory in ${r.o.ms} ms reported osBuild ${JSON.stringify(inv?.osBuild ?? null)} and osRevision ${JSON.stringify(inv?.osRevision ?? null)} (kept by the server's bounds as ${rev ?? 'nothing'}); reg.exe UBR ${regUbr}; ver ${ver ? `${ver.build}.${ver.revision}` : 'unreadable'}`,
    { caller, osBuild: d.osBuild, osRevision: rev ?? null });
  if (f.ok && rev !== undefined) buildMatch(`security-lab/${caller}/build-match`, f.rows, d);
}

// 3: the enrolment read, never enrolled, then a synthetic enrolment.
const ROOT_KEY = 'HKLM:\\SOFTWARE\\Microsoft\\Enrollments';
if (ROOT_KEY !== cat.MDM_ENROLLMENT.path) throw new Error('the lab and catalog.ts disagree on the Enrollments path');
const words = (stage) => {
  const out = {};
  for (const caller of ['admin', 'system']) {
    const r = runAs(caller, 'enrolment');
    out[caller] = r.error ? { error: r.error } : { word: r.o.enrolment, judged: judgeEnrolment(r.o.enrolment), ms: r.o.ms, who: r.who };
  }
  return out;
};
const record = (stage, got, want, note) => {
  for (const caller of ['admin', 'system']) {
    const g = got[caller];
    if (g.error) { add(`security-lab/${caller}/enrolment/${stage}`, 'fail', g.error); continue; }
    add(`security-lab/${caller}/enrolment/${stage}`, want(g) ? 'pass' : 'fail', `${note}: Get-Rem0tePalEnrolment said ${JSON.stringify(g.word)}, judged ${g.judged} (as ${g.who}, ${g.ms} ms)`, { caller, word: g.word, judged: g.judged });
  }
};
const listing = () => {
  const r = psCmd(`if (Test-Path -LiteralPath '${ROOT_KEY}') { $k = @(Get-ChildItem -LiteralPath '${ROOT_KEY}' -ErrorAction SilentlyContinue); $g = @($k | Where-Object { $_.PSChildName -match '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$' }); 'exists ' + $k.Count + ' ' + $g.Count } else { 'none 0 0' }`);
  const [state, all, guid] = (r.stdout ?? '').trim().split(/\s+/);
  return { exists: state === 'exists', all: Number(all), guid: Number(guid) };
};
const before = listing();
const base = words('baseline');
record('baseline', base, (g) => (g.word === 'absent' || g.word === 'nokey') && g.judged === 'not_enrolled',
  `never enrolled (Enrollments ${before.exists ? `holds ${before.all} keys, ${before.guid} GUID-named` : 'does not exist'})`);
const enrolledAlready = ['admin', 'system'].some((c) => base[c].word === 'set');
if (enrolledAlready) {
  add('security-lab/enrolment/synthetic', 'skip', 'this computer already reads as enrolled: no synthetic enrolment is written over a real one');
} else {
  const guid = randomUUID().toUpperCase();
  const KEY = `${ROOT_KEY}\\${guid}`;
  const ODD = `${ROOT_KEY}\\rem0te-lab-not-a-guid`;
  if (!/^[0-9A-F-]{36}$/.test(guid)) throw new Error('not a GUID');
  const created = [];
  try {
    const mk = psCmd(`$ErrorActionPreference = 'Stop'; if (Test-Path -LiteralPath '${KEY}') { throw 'exists' }; New-Item -Path '${KEY}' -Force | Out-Null; New-ItemProperty -LiteralPath '${KEY}' -Name 'DiscoveryServiceFullURL' -Value 'https://lab.invalid/EnrollmentServer/Discovery.svc' -PropertyType String | Out-Null; 'ok'`);
    if (!/ok/.test(mk.stdout)) throw new Error(`could not write the synthetic enrolment: ${mk.stderr}`);
    created.push(KEY);
    record('synthetic', words('synthetic'), (g) => g.word === 'set' && g.judged === 'enrolled', `a synthetic enrolment ${guid} with DiscoveryServiceFullURL`);

    const mk2 = psCmd(`$ErrorActionPreference = 'Stop'; Remove-ItemProperty -LiteralPath '${KEY}' -Name 'DiscoveryServiceFullURL'; New-ItemProperty -LiteralPath '${KEY}' -Name 'ProviderID' -Value 'rem0te-lab' -PropertyType String | Out-Null; if (Test-Path -LiteralPath '${ODD}') { throw 'exists' }; New-Item -Path '${ODD}' -Force | Out-Null; New-ItemProperty -LiteralPath '${ODD}' -Name 'DiscoveryServiceFullURL' -Value 'https://lab.invalid/' -PropertyType String | Out-Null; 'ok'`);
    if (!/ok/.test(mk2.stdout)) throw new Error(`could not write the unmarked enrolment: ${mk2.stderr}`);
    created.push(ODD);
    record('no-mark', words('no-mark'), (g) => g.word === 'absent' && g.judged === 'not_enrolled', 'the same GUID key without DiscoveryServiceFullURL, and a key not named by a GUID that has it');
  } catch (e) {
    add('security-lab/enrolment/write', 'fail', String(e?.message ?? e).slice(0, 600));
  } finally {
    for (const k of created) psCmd(`Remove-Item -LiteralPath '${k}' -Recurse -Force -ErrorAction SilentlyContinue`);
    if (!before.exists) psCmd(`$k = @(Get-ChildItem -LiteralPath '${ROOT_KEY}' -ErrorAction SilentlyContinue); if ($k.Count -eq 0) { Remove-Item -LiteralPath '${ROOT_KEY}' -Force -ErrorAction SilentlyContinue }`);
  }
  const after = listing();
  const gone = created.every((k) => !/True/.test(psCmd(`Test-Path -LiteralPath '${k}'`).stdout ?? ''));
  add('security-lab/enrolment/cleanup', gone && after.exists === before.exists && after.all === before.all ? 'pass' : 'fail', `the synthetic keys removed: ${gone}; Enrollments ${after.exists ? `holds ${after.all} keys, ${after.guid} GUID-named` : 'does not exist'}, as before`);
  record('removed', words('removed'), (g) => g.word === base.admin.word && g.judged === 'not_enrolled', `after removal, as at the start (${base.admin.word})`);
}

writeFileSync(join(part, 'security-lab-evidence.jsonl'), lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
const failed = lines.filter((l) => l.status === 'fail');
console.log(`\n${lines.length} results, ${failed.length} failed`);
process.exit(failed.length ? 1 : 0);
