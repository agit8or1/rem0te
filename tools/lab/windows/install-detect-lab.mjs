#!/usr/bin/env node
// Windows lab (0.181, ai.install-detection-windows): install detection
// against a real Windows process snapshot and installed-software list.
//
//   node tools/lab/windows/install-detect-lab.mjs --part <dir> [--work C:\lab\idet]
//   node tools/lab/windows/install-detect-lab.mjs --dry-run
//
// Needs the API built (apps/api/dist): the portal's own code is loaded from
// it, exactly as the server runs it.
//
// What runs on the computer is the agent's own code, cut out of
// buildSignedWindowsScript() as the portal serves it, under Windows
// PowerShell 5.1, as the runner's administrator and as SYSTEM (a scheduled
// task, as the heartbeat runs):
//   - the process snapshot (Get-Rem0teSnapProcesses and its helpers), what
//     the Processes tab's process_list key runs;
//   - the inventory (Get-Rem0teInventory and the helpers it calls), whose
//     `software` is the installed-software list.
// Each result then goes the server's way: the snapshot through
// catalog.ts sanitizeResult('process_list'), the software list through
// engine.ts sanitizeSoftware, the "added" history through engine.ts
// diffInventory between two passes, and all of it through signatures.ts
// detectInstallActivity, the one matcher install-detect.service.ts calls.
//
// Three stages, each taken by both callers:
//   1. baseline: the runner as it is. Every observation is recorded.
//   2. activity: two real Windows Installer and servicing processes, started
//      the way Windows starts them (the msiserver service runs msiexec.exe,
//      the TrustedInstaller service runs TrustedInstaller.exe), plus
//      stand-ins for remote-access tools. A stand-in is this computer's own
//      node.exe copied under the tool's image name (tvnserver.exe,
//      ScreenConnect.ClientService.exe, AnyDesk.exe) and left waiting, and
//      an uninstall key whose DisplayName is the tool's (TightVNC,
//      ScreenConnect Client) in the 64- and 32-bit views. Nothing is
//      downloaded: the stand-ins prove what Windows reports for those names
//      and what the matcher makes of it, not that the real products report
//      the same names (that needs a real install; the roadmap says so).
//      Two names that must NOT match run too (nottvnserver.exe,
//      tvnviewer.exe), and a program whose name only contains a signature's
//      ("Remote Desktop Helper for AnyDesk").
//   3. removed: the stand-ins ended, the keys deleted, the services put back
//      as they were. The remote-access observations must be gone.
//
// The lab also records how Windows reports a process name (Get-Process's
// ProcessName, without ".exe") and what the 0.172 matcher, which compared the
// image file name only, would have found: none of a real snapshot's
// processes.
//
// Network: none. Writes: the work directory, the part directory, one
// scheduled task (removed), the stand-in copies and the synthetic uninstall
// keys (removed in a finally block). It refuses to write anything except on
// a GitHub-hosted runner.
//
// Writes to the part directory: install-detect-evidence.jsonl (one line per
// result) and install-detect-os.json.

import { mkdirSync, writeFileSync, readFileSync, existsSync, mkdtempSync, rmSync, copyFileSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { spawn, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : d; };
const dryRun = args.includes('--dry-run');

const require = createRequire(import.meta.url);
const distFile = (...p) => join(root, 'apps/api/dist', ...p);
if (!existsSync(distFile('install-detect', 'signatures.js'))) {
  console.error('build the API first (pnpm --filter @reboot-remote/api build): this lab loads the portal\'s own code from apps/api/dist');
  process.exit(2);
}
const ws = require(distFile('public', 'windows-script.js'));
const cat = require(distFile('diagnostics-catalog', 'catalog.js'));
const eng = require(distFile('monitoring', 'engine.js'));
const sig = require(distFile('install-detect', 'signatures.js'));
const VERSION = JSON.parse(readFileSync(join(root, 'version.json'), 'utf8')).version;

// ── The agent's code, as served ────────────────────────────────────────────
const script = ws.buildSignedWindowsScript(VERSION);
const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(script)?.[1];
if (!hb) throw new Error('no heartbeat body in the signed installer');
function fnText(name) {
  const a = hb.indexOf(`\nfunction ${name}`);
  if (a < 0) throw new Error(`no ${name} in the heartbeat`);
  const b = hb.indexOf('\n}\n', a);
  return hb.slice(a + 1, b + 3);
}
const snapRegion = ['Get-Rem0teSnapText', 'Get-Rem0teSnapMatch', 'Get-Rem0teSnapIso', 'Get-Rem0teSnapProcesses'].map(fnText).join('');
if (!/\$pr\.ProcessName/.test(snapRegion)) throw new Error('the process snapshot no longer reads ProcessName as the lab expects');
const INV_FROM = "# How a program's uninstall key could be removed silently (0.42)";
const INV_TO = 'function Get-Rem0tePendingUpdates';
const ia = hb.indexOf(INV_FROM), ib = hb.indexOf(INV_TO);
if (ia < 0 || ib < ia) throw new Error('no inventory functions in the heartbeat');
const inventoryRegion = hb.slice(ia, ib);
if (!/function Get-Rem0teInventory \{/.test(inventoryRegion) || !/software = \$sw/.test(inventoryRegion)) throw new Error('the inventory region has no Get-Rem0teInventory reporting software');

// ── The portal's way, end to end ────────────────────────────────────────────
const names = (l) => (Array.isArray(l) ? l.map((x) => (typeof x?.name === 'string' ? x.name : '')).filter(Boolean) : []);
/**
 * What install-detect.service.ts forDevice hands the matcher, built from
 * what the agent posted: the sanitised snapshot's names, the sanitised
 * software list's names, and the software diffInventory calls added since
 * the previous pass.
 */
function portal({ procRaw, procAt, invRaw, invAt, prevInvRaw, now }) {
  const snap = procRaw ? cat.sanitizeResult('process_list', procRaw) : null;
  const sw = invRaw ? eng.sanitizeSoftware(invRaw.software) ?? null : null;
  const prevSw = prevInvRaw ? eng.sanitizeSoftware(prevInvRaw.software) ?? null : null;
  const changes = sw && prevSw
    ? eng.diffInventory({ software: prevSw }, { software: sw }).filter((c) => c.category === 'software' && c.change === 'added').map((c) => ({ subject: c.subject, at: invAt }))
    : [];
  const input = {
    processes: snap && Array.isArray(snap.processes) ? { names: names(snap.processes), at: procAt } : null,
    software: sw ? { names: names(sw), at: invAt } : null,
    changes,
  };
  const obs = sig.detectInstallActivity(input, now);
  const again = sig.detectInstallActivity(input, now);
  return { input, obs, deterministic: JSON.stringify(obs) === JSON.stringify(again), snap };
}
/** What the 0.172 matcher found: a stored name equal to a signature's image file name, nothing else. */
const matcher0172 = (procNames) => {
  const set = new Set(procNames.map((n) => n.trim().toLowerCase()));
  return sig.SIGNATURES.filter((s) => s.processes.some((p) => set.has(p))).map((s) => s.id);
};
const ids = (obs, source) => [...new Set(obs.filter((o) => !source || o.source === source).map((o) => o.signatureId))].sort();
const OBS_KEYS = 'category,current,label,seenAt,signatureId,source,suggestion';
const shaped = (obs) => obs.every((o) => Object.keys(o).sort().join(',') === OBS_KEYS && sig.SIGNATURES.some((s) => s.id === o.signatureId && s.label === o.label));

// The names the lab runs, and what each must give.
const STANDINS = [
  { image: 'tvnserver.exe', want: 'ra.tightvnc' },
  { image: 'ScreenConnect.ClientService.exe', want: 'ra.screenconnect' },
  { image: 'AnyDesk.exe', want: 'ra.anydesk' },
  { image: 'nottvnserver.exe', want: null },
  { image: 'tvnviewer.exe', want: null },
];
const PROGRAMS = [
  { view: '64', name: 'TightVNC 2.8.85', publisher: 'GlavSoft LLC.', version: '2.8.85.0', want: 'ra.tightvnc' },
  { view: '32', name: 'ScreenConnect Client (0f1e2d3c4b5a6978)', publisher: 'ScreenConnect Software', version: '25.2.4.9229', want: 'ra.screenconnect' },
  { view: '64', name: 'Remote Desktop Helper for AnyDesk', publisher: 'Rem0te lab', version: '1.0', want: null },
];
const SERVICES = [{ name: 'msiserver', image: 'msiexec', want: 'win.msiexec' }, { name: 'TrustedInstaller', image: 'TrustedInstaller', want: 'win.trustedinstaller' }];

const lines = [];
const add = (id, status, detail, extra = {}) => { lines.push({ id, status, detail, real: !dryRun, ...extra }); console.log(`${status.padEnd(4)} ${id}: ${detail}`); };
const readJson = (p) => JSON.parse(readFileSync(p, 'utf8').replace(/^\ufeff/, ''));

// ── PowerShell: the runner, and SYSTEM through a scheduled task ─────────────
const RUNNER = String.raw`param([Parameter(Mandatory = $true)][string]$Out)
# Lab harness (0.181), not agent code. Dot-sources the agent's own process
# snapshot and inventory functions and writes what they return to a file.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$enc = New-Object Text.UTF8Encoding($false)
$who = @{ identity = $null; isSystem = $false; elevated = $false; psVersion = [string]$PSVersionTable.PSVersion }
try {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    $who.identity = $me.Name; $who.isSystem = $me.IsSystem
    $who.elevated = ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $who.identity = 'unknown (' + $_.Exception.Message + ')' }
$parse = @()
foreach ($f in @((Join-Path $here 'snapshot.ps1'), (Join-Path $here 'inventory.ps1'), $MyInvocation.MyCommand.Path)) {
    $tk = $null; $er = $null
    [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tk, [ref]$er) | Out-Null
    foreach ($x in @($er)) { if ($x) { $parse += ((Split-Path -Leaf $f) + ': ' + $x.Message + ' @ line ' + $x.Extent.StartLineNumber) } }
}
. (Join-Path $here 'snapshot.ps1')
. (Join-Path $here 'inventory.ps1')
$o = @{ who = $who; parseErrors = $parse }
$sw = [Diagnostics.Stopwatch]::StartNew()
try { $o.processes = Get-Rem0teSnapProcesses } catch { $o.processError = $_.Exception.Message }
$o.processMs = [int]$sw.ElapsedMilliseconds
$sw.Restart()
try { $o.inventory = Get-Rem0teInventory } catch { $o.inventoryError = $_.Exception.Message }
$o.inventoryMs = [int]$sw.ElapsedMilliseconds
[IO.File]::WriteAllText($Out, ($o | ConvertTo-Json -Depth 8 -Compress), $enc)
`;

const AS_SYSTEM = String.raw`param([string]$Runner, [string]$Out, [string]$Ps)
$ErrorActionPreference = 'Stop'
$name = 'rem0te-lab-install-detect-system'
Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
$act = New-ScheduledTaskAction -Execute $Ps -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $Runner + '" -Out "' + $Out + '"')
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
  put('snapshot.ps1', snapRegion);
  put('inventory.ps1', inventoryRegion);
  put('runner.ps1', RUNNER);
  put('as-system.ps1', AS_SYSTEM);
}

// ── Off Windows: the plumbing ────────────────────────────────────────────────
if (dryRun) {
  // 1. The portal's way over Windows-shaped posts: names as Get-Process
  //    reports them (no extension), and software as the uninstall keys give
  //    it. Plumbing: these names are written here, not read from Windows.
  const NOW = Date.now();
  const H = 3_600_000;
  const procRaw = { processCount: 9, userNamesRead: true, processes: ['System', 'svchost', 'msiexec', 'TrustedInstaller', 'tvnserver', 'ScreenConnect.ClientService', 'AnyDesk', 'nottvnserver', 'tvnviewer'].map((name, i) => ({ name, pid: 100 + i, cpuSeconds: 1, workingSetBytes: 1e6, user: 'NT AUTHORITY\\SYSTEM', startedAt: null })) };
  const prog = (p) => ({ name: p.name, version: p.version, publisher: p.publisher, installedOn: '20261210', key: `Rem0teLab-${p.view}`, view: p.view, quiet: false, msi: false, kind: 'none' });
  const before = { software: [{ name: 'Git', version: '2.47.0', publisher: 'The Git Development Community', installedOn: '20261101', key: 'Git_is1', view: '64', quiet: true, msi: false, kind: 'inno' }] };
  const after = { software: [...before.software, ...PROGRAMS.map(prog)] };
  const p = portal({ procRaw, procAt: NOW - H, invRaw: after, invAt: NOW - H, prevInvRaw: before, now: NOW });
  const wantProc = ['ra.anydesk', 'ra.screenconnect', 'ra.tightvnc', 'win.msiexec', 'win.trustedinstaller'];
  const wantChange = ['ra.screenconnect', 'ra.tightvnc'];
  const ok1 = JSON.stringify(ids(p.obs, 'process_snapshot')) === JSON.stringify(wantProc) && JSON.stringify(ids(p.obs, 'software_change')) === JSON.stringify(wantChange)
    && !ids(p.obs, 'software_inventory').length && p.deterministic && shaped(p.obs) && p.obs.every((o) => o.current);
  add('install-detect-lab/dry/portal-way', ok1 ? 'pass' : 'fail', `sanitizeResult → sanitizeSoftware → diffInventory → detectInstallActivity over Windows-shaped posts: processes ${ids(p.obs, 'process_snapshot').join(', ')}; newly installed ${ids(p.obs, 'software_change').join(', ')}; deterministic ${p.deterministic}`);
  const old = matcher0172(p.input.processes.names);
  add('install-detect-lab/dry/0172-matcher', old.length === 0 ? 'pass' : 'fail', `the 0.172 matcher over the same names finds ${old.length ? old.join(', ') : 'nothing'}: it compared "msiexec.exe" with "msiexec"`);
  const gone = portal({ procRaw: { ...procRaw, processes: procRaw.processes.filter((x) => !/^(tvnserver|ScreenConnect\.ClientService|AnyDesk)$/.test(x.name)) }, procAt: NOW, invRaw: before, invAt: NOW, prevInvRaw: after, now: NOW });
  add('install-detect-lab/dry/removed', !ids(gone.obs).some((x) => x.startsWith('ra.')) ? 'pass' : 'fail', `after removal: ${ids(gone.obs).join(', ') || 'nothing'}`);

  // 2. The agent's code: cut, written, parsed and run under pwsh when there is one.
  const work = mkdtempSync(join(process.env.TMPDIR || tmpdir(), 'rem0te-idetlab-'));
  writeFiles(work);
  const pwsh = process.env.PWSH || 'pwsh';
  const probe = spawnSync(pwsh, ['-NoProfile', '-Command', '$PSVersionTable.PSVersion.ToString()'], { encoding: 'utf8' });
  if (probe.status !== 0) {
    console.log('dry run: no pwsh (set PWSH), nothing parsed or run');
  } else {
    writeFileSync(join(work, 'parse.ps1'), "$bad = 0\nforeach ($f in $args) { $t = $null; $e = $null; [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e) | Out-Null; foreach ($x in $e) { $bad++; Write-Output (\"$f : \" + $x.Message + ' @ ' + $x.Extent.StartLineNumber) } }\nexit $bad\n");
    const pr = spawnSync(pwsh, ['-NoProfile', '-File', join(work, 'parse.ps1'), ...['snapshot.ps1', 'inventory.ps1', 'runner.ps1', 'as-system.ps1'].map((x) => join(work, x))], { encoding: 'utf8' });
    add('install-detect-lab/dry/parse', pr.status === 0 ? 'pass' : 'fail', pr.status === 0 ? `snapshot.ps1 (${snapRegion.length} characters), inventory.ps1 (${inventoryRegion.length}), runner.ps1 and as-system.ps1 parse under pwsh ${probe.stdout.trim()}` : `${pr.stdout}${pr.stderr}`.slice(0, 800));
    const out = join(work, 'dry.json');
    const r = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', join(work, 'runner.ps1'), '-Out', out], { encoding: 'utf8', timeout: 5 * 60_000 });
    if (!existsSync(out)) add('install-detect-lab/dry/run', 'fail', `the runner wrote nothing (exit ${r.status}): ${(r.stdout + r.stderr).slice(-600)}`);
    else {
      const o = readJson(out);
      const q = portal({ procRaw: o.processes, procAt: NOW, invRaw: o.inventory ?? null, invAt: NOW, prevInvRaw: null, now: NOW });
      const n = q.input.processes?.names.length ?? 0;
      add('install-detect-lab/dry/run', n > 0 && q.deterministic ? 'pass' : 'fail', `Get-Rem0teSnapProcesses ran (${n} names kept by sanitizeResult, off Windows) and the matcher answered ${q.obs.length} observation(s)${o.processError ? `; error: ${o.processError}` : ''}`);
    }
  }
  if (opt('--part')) {
    mkdirSync(opt('--part'), { recursive: true });
    writeFileSync(join(opt('--part'), 'install-detect-evidence.jsonl'), lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
  }
  rmSync(work, { recursive: true, force: true });
  const failed = lines.filter((l) => l.status === 'fail');
  console.log(`\ndry run: ${lines.length} results, ${failed.length} plumbing failures`);
  process.exit(failed.length ? 1 : 0);
}

// ── On Windows ──────────────────────────────────────────────────────────────
if (process.platform !== 'win32') { console.error('run this on Windows (or pass --dry-run)'); process.exit(2); }
if (process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted') {
  console.error('refusing to run: this lab starts services, runs stand-in processes and writes uninstall keys, and runs only on a GitHub-hosted runner (GITHUB_ACTIONS=true, RUNNER_ENVIRONMENT=github-hosted)');
  process.exit(2);
}
// 0.191: without --part or RUNNER_TEMP (a job's own private directory), a fresh
// 0700 directory under the temp dir, never a predictable shared name.
const part = resolve(opt('--part', process.env.RUNNER_TEMP ? join(process.env.RUNNER_TEMP, 'lab-part') : mkdtempSync(join(tmpdir(), 'lab-part-'))));
const work = opt('--work', 'C:\\lab\\idet');
mkdirSync(part, { recursive: true });
rmSync(work, { recursive: true, force: true });
writeFiles(work);
const sys32 = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32');
const ps51 = join(sys32, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const psEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toUpperCase() !== 'PSMODULEPATH'));
const ps = (file, extra = [], timeout = 15 * 60_000) => spawnSync(ps51, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', join(work, file), ...extra], { encoding: 'utf8', timeout, env: psEnv });
const psCmd = (cmd) => spawnSync(ps51, ['-NoProfile', '-NonInteractive', '-Command', cmd], { encoding: 'utf8', env: psEnv });

const osr = psCmd("$o = Get-CimInstance Win32_OperatingSystem; $c = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; @{ caption = $o.Caption; version = $o.Version; build = $o.BuildNumber; ubr = $c.UBR; productType = $o.ProductType } | ConvertTo-Json -Compress");
const os = (() => { try { return JSON.parse(osr.stdout.trim()); } catch { return { caption: null, error: osr.stderr }; } })();
writeFileSync(join(part, 'install-detect-os.json'), JSON.stringify(os, null, 2));
add('install-detect-lab/os', os.caption ? 'pass' : 'fail', `${os.caption} ${os.version} (build ${os.build}.${os.ubr})`);

function snapshot(caller, stage) {
  const out = join(work, `${caller}-${stage}.json`);
  rmSync(out, { force: true });
  const r = caller === 'admin'
    ? ps('runner.ps1', ['-Out', out])
    : ps('as-system.ps1', ['-Runner', join(work, 'runner.ps1'), '-Out', out, '-Ps', ps51]);
  const at = Date.now();
  if (!existsSync(out)) return { error: `the runner wrote nothing (exit ${r.status}): ${(r.stdout + r.stderr).slice(-600)}` };
  const o = readJson(out);
  const who = o.who ?? {};
  if ((caller === 'system') !== !!who.isSystem) return { error: `ran as ${who.identity}, not as ${caller}` };
  const perr = [].concat(o.parseErrors ?? []).filter(Boolean);
  if (perr.length) return { error: `parse errors: ${perr.join('; ').slice(0, 600)}` };
  return { o, at, who: `${who.identity} (system ${who.isSystem}, elevated ${who.elevated}, PowerShell ${who.psVersion})` };
}

const CALLERS = ['admin', 'system'];
const base = {};
const lc = (s) => String(s).toLowerCase();

// 1. Baseline.
for (const caller of CALLERS) {
  const s = snapshot(caller, 'baseline');
  if (s.error) { add(`install-detect-lab/${caller}/baseline`, 'fail', s.error); continue; }
  base[caller] = s;
  const p = portal({ procRaw: s.o.processes, procAt: s.at, invRaw: s.o.inventory, invAt: s.at, prevInvRaw: null, now: Date.now() });
  const kept = p.input.processes?.names ?? [];
  const withExe = kept.filter((n) => lc(n).endsWith('.exe'));
  add(`install-detect-lab/${caller}/baseline/names`, kept.length > 0 && withExe.length === 0 ? 'pass' : 'fail',
    `as ${s.who}: Get-Rem0teSnapProcesses took ${s.o.processMs} ms, Windows counted ${s.o.processes?.processCount} processes and sanitizeResult kept ${kept.length} names; ${withExe.length} end in ".exe" (Get-Process reports ProcessName without the extension)${withExe.length ? `: ${withExe.slice(0, 5).join(', ')}` : ''}; the software list has ${p.input.software?.names.length ?? 'no'} programs`,
    { caller, processes: kept.length, withExe: withExe.length });
  add(`install-detect-lab/${caller}/baseline/observations`, p.deterministic && shaped(p.obs) ? 'pass' : 'fail',
    `a GitHub runner as it is: ${p.obs.length ? p.obs.map((o) => `${o.signatureId} (${o.source})`).join(', ') : 'no observation'}; the 0.172 matcher would have found ${matcher0172(kept).join(', ') || 'nothing'} in the snapshot`,
    { caller, observations: p.obs.map((o) => ({ id: o.signatureId, source: o.source })) });
}

// 2. Activity.
const tag = randomUUID().slice(0, 8);
const UNINSTALL = { '64': 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall', '32': 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall' };
const keys = PROGRAMS.map((p, i) => ({ ...p, key: `${UNINSTALL[p.view]}\\Rem0teLab-${tag}-${i}` }));
const children = [];
const createdKeys = [];
const svcBefore = {};
const after = {};
try {
  for (const s of SERVICES) {
    svcBefore[s.name] = (psCmd(`(Get-Service -Name '${s.name}').Status`).stdout ?? '').trim();
    const st = psCmd(`$ErrorActionPreference = 'Stop'; Start-Service -Name '${s.name}'; (Get-Service -Name '${s.name}').Status`);
    add(`install-detect-lab/service/${s.name}`, /Running/.test(st.stdout ?? '') ? 'pass' : 'skip', `${s.name} was ${svcBefore[s.name] || 'unknown'}; started: ${(st.stdout ?? '').trim() || (st.stderr ?? '').trim().slice(0, 300)}`);
  }
  const dir = join(work, 'standin');
  mkdirSync(dir, { recursive: true });
  for (const s of STANDINS) {
    const exe = join(dir, s.image);
    copyFileSync(process.execPath, exe);
    const c = spawn(exe, ['-e', 'setTimeout(() => {}, 15 * 60 * 1000)'], { stdio: 'ignore', windowsHide: true });
    children.push(c);
  }
  for (const k of keys) {
    const mk = psCmd(`$ErrorActionPreference = 'Stop'; if (Test-Path -LiteralPath '${k.key}') { throw 'exists' }; New-Item -Path '${k.key}' -Force | Out-Null; New-ItemProperty -LiteralPath '${k.key}' -Name DisplayName -Value '${k.name}' -PropertyType String | Out-Null; New-ItemProperty -LiteralPath '${k.key}' -Name DisplayVersion -Value '${k.version}' -PropertyType String | Out-Null; New-ItemProperty -LiteralPath '${k.key}' -Name Publisher -Value '${k.publisher}' -PropertyType String | Out-Null; 'ok'`);
    if (!/ok/.test(mk.stdout ?? '')) throw new Error(`could not write ${k.key}: ${mk.stderr}`);
    createdKeys.push(k.key);
  }
  // Give every stand-in time to start.
  spawnSync(ps51, ['-NoProfile', '-Command', 'Start-Sleep -Seconds 3']);

  for (const caller of CALLERS) {
    if (!base[caller]) continue;
    const s = snapshot(caller, 'activity');
    if (s.error) { add(`install-detect-lab/${caller}/activity`, 'fail', s.error); continue; }
    after[caller] = s;
    const p = portal({ procRaw: s.o.processes, procAt: s.at, invRaw: s.o.inventory, invAt: s.at, prevInvRaw: base[caller].o.inventory, now: Date.now() });
    const kept = p.input.processes?.names ?? [];
    const reported = STANDINS.map((x) => `${x.image} → ${JSON.stringify(kept.find((n) => lc(n) === lc(x.image.replace(/\.exe$/i, ''))) ?? null)}`);
    add(`install-detect-lab/${caller}/activity/names`, 'pass', `what Windows reported for each stand-in: ${reported.join('; ')}; services: ${SERVICES.map((x) => `${x.image} ${kept.some((n) => lc(n) === lc(x.image)) ? 'seen' : 'not seen'}`).join(', ')}`, { caller });
    const proc = ids(p.obs, 'process_snapshot');
    const baseProc = new Set(ids(portal({ procRaw: base[caller].o.processes, procAt: base[caller].at, invRaw: null, invAt: null, prevInvRaw: null, now: Date.now() }).obs, 'process_snapshot'));
    const running = SERVICES.filter((x) => kept.some((n) => lc(n) === lc(x.image)));
    const wantProc = [...STANDINS.filter((x) => x.want).map((x) => x.want), ...running.map((x) => x.want)];
    const missing = wantProc.filter((w) => !proc.includes(w));
    const extraRa = proc.filter((x) => x.startsWith('ra.') && !wantProc.includes(x) && !baseProc.has(x));
    add(`install-detect-lab/${caller}/activity/processes`, !missing.length && !extraRa.length && p.deterministic && shaped(p.obs) ? 'pass' : 'fail',
      `process_snapshot observations: ${proc.join(', ') || 'none'}; expected ${wantProc.join(', ')}${missing.length ? `; MISSING ${missing.join(', ')}` : ''}${extraRa.length ? `; unexpected ${extraRa.join(', ')} (nottvnserver.exe and tvnviewer.exe must match nothing)` : ''}; the 0.172 matcher would have found ${matcher0172(kept).join(', ') || 'nothing'}`,
      { caller, observed: proc, expected: wantProc });
    const changed = ids(p.obs, 'software_change');
    const wantChange = PROGRAMS.filter((x) => x.want).map((x) => x.want).sort();
    const listed = PROGRAMS.map((x) => `${x.name} (${x.view}-bit) ${p.input.software?.names.includes(x.name) ? 'listed' : 'NOT LISTED'}`);
    add(`install-detect-lab/${caller}/activity/software`, JSON.stringify(changed.filter((x) => x.startsWith('ra.'))) === JSON.stringify(wantChange) ? 'pass' : 'fail',
      `the inventory: ${listed.join('; ')}; diffInventory against the baseline pass, then the matcher, says newly installed: ${changed.join(', ') || 'nothing'}; expected ${wantChange.join(', ')} ("Remote Desktop Helper for AnyDesk" must match nothing)`,
      { caller, observed: changed, expected: wantChange });
  }
} catch (e) {
  add('install-detect-lab/activity/setup', 'fail', String(e?.message ?? e).slice(0, 600));
} finally {
  // 3. Removed: everything put back.
  for (const c of children) { try { c.kill(); } catch { /* reported below */ } }
  for (const k of createdKeys) psCmd(`Remove-Item -LiteralPath '${k}' -Recurse -Force -ErrorAction SilentlyContinue`);
  for (const s of SERVICES) if (svcBefore[s.name] && !/Running/.test(svcBefore[s.name])) psCmd(`Stop-Service -Name '${s.name}' -Force -ErrorAction SilentlyContinue`);
  spawnSync(ps51, ['-NoProfile', '-Command', 'Start-Sleep -Seconds 3']);
}
const left = createdKeys.filter((k) => /True/.test(psCmd(`Test-Path -LiteralPath '${k}'`).stdout ?? ''));
add('install-detect-lab/cleanup', !left.length ? 'pass' : 'fail', `${createdKeys.length} uninstall keys removed (${left.length} left), ${children.length} stand-ins ended, services put back to ${SERVICES.map((s) => `${s.name} ${svcBefore[s.name] || 'unknown'}`).join(', ')}`);
for (const caller of CALLERS) {
  if (!after[caller]) continue;
  const s = snapshot(caller, 'removed');
  if (s.error) { add(`install-detect-lab/${caller}/removed`, 'fail', s.error); continue; }
  const p = portal({ procRaw: s.o.processes, procAt: s.at, invRaw: s.o.inventory, invAt: s.at, prevInvRaw: after[caller].o.inventory, now: Date.now() });
  const baseIds = new Set(ids(portal({ procRaw: base[caller].o.processes, procAt: base[caller].at, invRaw: base[caller].o.inventory, invAt: base[caller].at, prevInvRaw: null, now: Date.now() }).obs).filter((x) => x.startsWith('ra.')));
  const ra = ids(p.obs).filter((x) => x.startsWith('ra.') && !baseIds.has(x));
  add(`install-detect-lab/${caller}/removed`, !ra.length ? 'pass' : 'fail', `after removal: ${p.obs.length ? p.obs.map((o) => `${o.signatureId} (${o.source})`).join(', ') : 'no observation'}${ra.length ? `; remote-access observations left: ${ra.join(', ')}` : ''}`, { caller });
}

writeFileSync(join(part, 'install-detect-evidence.jsonl'), lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
const failed = lines.filter((l) => l.status === 'fail');
console.log(`\n${lines.length} results, ${failed.length} failed`);
process.exit(failed.length ? 1 : 0);
