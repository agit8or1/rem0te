#!/usr/bin/env node
// Tests for reading CiTool's App Control policy list (0.321, §86,
// sec.device-control-citool; the owner's decision of 2026-12-29), against
// dist:
//
//   cd apps/api && npx nest build && node scripts/unit-app-control-policies.mjs
//
// The owner allowed exactly `CiTool.exe -lp -json` (list App Control
// policies, read only) in the guarded read-only palette, with a fixed argv,
// System32's absolute path, and bounded output and time. This proves:
//   - the palette guard (assertPaletteBlockSafe) passes the shipped script
//     and refuses every other use: other arguments, another path, a second
//     process, no time limit, no output bound, a reassigned start info;
//   - the server keeps only the closed fields (sanitizeCiPolicies): GUID ids,
//     booleans, at most 64, `base` decided from the ids, never a name;
//   - the device-control report and the application-control judge use them:
//     the policies in effect named in the words and basis; Win32_DeviceGuard
//     unread but a policy in effect, enforced and covering user mode is a
//     pass; the two reads disagreeing is unknown, never pass or fail; an
//     unread list is unknown, never "none"; an agent before 0.321 is judged
//     exactly as before;
//   - with pwsh (PATH or PWSH=): the agent's own Get-Rem0tePalCiPolicies run
//     against a stand-in CiTool (a script at the path the function would
//     use) in six worlds: a real-shaped list (a name holding a brace and a
//     secret), a non-zero exit, a non-list answer, more than 256 KB, a tool
//     that never finishes (stopped after 15 seconds), and no tool at all.
//     The stand-in records its arguments: exactly `-lp -json`.
//
// SIMULATED: a stand-in plays CiTool. Nothing here has run on a real Windows
// computer, and CiTool's JSON shape is taken from Microsoft's documentation.
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { mkdtempSync, writeFileSync, readFileSync, existsSync, rmSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const c = dist('diagnostics-catalog', 'catalog.js');
const k = dist('security-center', 'controls.js');
const w = dist('public', 'windows-script.js');

let pass = 0, fail = 0;
const failures = [];
const check = (cond, n, d = '') => { if (cond) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x);
const AT = '2026-12-29T12:00:00.000Z';
const G1 = 'D2BDA982-CCF6-4344-AC5B-0B44427B6816', G2 = 'A244370E-44C9-4C06-B551-F6016E563076', G3 = '1283AC0F-FFF1-49AE-ADA1-8A933130CAD6';

section('The palette guard: CiTool only as shipped');
const signed = w.buildSignedWindowsScript('0.321.0');
{
  check(w.assertPaletteBlockSafe(signed) === signed, 'the guard passes the shipped script');
  const start = signed.indexOf('function Get-Rem0tePalCiPolicies {');
  check(start > signed.indexOf(w.PALETTE_BLOCK_START) && start < signed.indexOf('# ---- Snapshots (0.33)'), 'the function is inside the guarded palette block');
  check(signed.includes('laps = (Get-Rem0tePalLapsPolicy); appControlPolicies = (Get-Rem0tePalCiPolicies); authority = '), 'security_baseline calls it once, beside device control');
  check(w.PALETTE_CITOOL_LINES.every((l) => signed.split(l).length === 2), 'each fixed line appears once');
  const refuses = (label, from, to) => {
    const i = signed.indexOf(from, start);
    if (i < 0) { fail++; failures.push(`guard mutation "${label}": anchor not found`); return; }
    let threw = null;
    try { w.assertPaletteBlockSafe(signed.slice(0, i) + to + signed.slice(i + from.length)); } catch (e) { threw = String(e.message); }
    check(!!threw, `the guard refuses ${label}`, 'it accepted the mutated script');
  };
  refuses('other arguments (--update-policy)', "Arguments = '-lp -json'", "Arguments = '--update-policy C:\\x.cip'");
  refuses('another path (not System32)', "Join-Path ([Environment]::SystemDirectory) 'CiTool.exe'", "Join-Path 'C:\\Temp' 'CiTool.exe'");
  refuses('another tool from System32', "[Environment]::SystemDirectory) 'CiTool.exe'", "[Environment]::SystemDirectory) 'cmd.exe'");
  refuses('a second process start', '$ciProc = [Diagnostics.Process]::Start($ciPsi)', '$ciProc = [Diagnostics.Process]::Start($ciPsi); $x = [Diagnostics.Process]::Start($ciPsi)');
  refuses('no time limit', 'if (-not $ciProc.WaitForExit(15000)) {', 'if (-not $ciProc.WaitForExit()) {');
  refuses('a longer time limit', 'if (-not $ciProc.WaitForExit(15000)) {', 'if (-not $ciProc.WaitForExit(600000)) {');
  refuses('no output bound', 'if ($txt.Length -gt 262144) {', 'if ($txt.Length -gt 26214400) {');
  refuses('the start info set again', '$ciProc = [Diagnostics.Process]::Start($ciPsi)', "$ciPsi = [Diagnostics.ProcessStartInfo]@{ FileName = 'C:\\x.exe' }; $ciProc = [Diagnostics.Process]::Start($ciPsi)");
  refuses('the call operator on it', '$ciProc = [Diagnostics.Process]::Start($ciPsi)', "$null = & $citool '-rp' 'x'; $ciProc = [Diagnostics.Process]::Start($ciPsi)");
  refuses('Start-Process', '$ciProc = [Diagnostics.Process]::Start($ciPsi)', "Start-Process -FilePath $citool; $ciProc = [Diagnostics.Process]::Start($ciPsi)");
  // Outside the function, anywhere in the palette: no other process may be started this way.
  const dc = signed.indexOf('function Get-Rem0tePalDeviceControl {');
  const at = signed.indexOf('$al = @{ read = $false; collections = @(); error = $null }', dc);
  let threw = null;
  try { w.assertPaletteBlockSafe(`${signed.slice(0, at)}$p2 = [Diagnostics.Process]::Start('cmd.exe'); ${signed.slice(at)}`); } catch (e) { threw = e.message; }
  check(!!threw, 'the guard refuses a process started anywhere else in the palette');
}

section('The server keeps the closed fields (sanitizeCiPolicies)');
const pol = (o = {}) => ({ id: G1, baseId: G1, signed: false, system: false, onDisk: true, enforced: true, authorized: true, audit: false, umci: true, ...o });
{
  check(J(c.sanitizeCiPolicies(undefined)) === J({ reported: false }) && J(c.sanitizeCiPolicies([])) === J({ reported: false }), 'an agent before 0.321 sends none: not reported');
  const s = c.sanitizeCiPolicies({ read: true, ran: true, exitCode: 0, total: 3, error: null, policies: [
    pol({ id: G1.toLowerCase(), name: 'SECRET policy name', friendlyName: 'SECRET', options: ['Enabled:UMCI'] }),
    pol({ id: G2, baseId: G1, signed: 'true', audit: 'yes' }),
    pol({ id: 'not-a-guid' }), pol({ id: G1 }), 'garbage', pol({ id: G3, baseId: null, enforced: null }),
  ] });
  check(!/SECRET|friendlyName|options/.test(J(s)), 'no name or other field survives', J(s));
  check(s.reported && s.read && s.policies.length === 3 && s.policies.map((p) => p.id).join() === [G1, G2, G3].join(), 'GUID ids only, upper-cased, each once', J(s.policies.map((p) => p.id)));
  check(s.policies[0].base === true && s.policies[1].base === false && s.policies[2].base === null, 'base is decided from the ids here (equal: base; different: supplemental; unknown: null)');
  check(s.policies[1].signed === true && s.policies[1].audit === null && s.policies[2].enforced === null, 'booleans only: "yes" is null, never true');
  check(Object.keys(s.policies[0]).sort().join() === ['audit', 'authorized', 'base', 'baseId', 'enforced', 'id', 'onDisk', 'signed', 'system', 'umci'].sort().join(), 'exactly the closed fields per policy');
  const many = c.sanitizeCiPolicies({ read: true, total: 500, policies: [...Array(80)].map((_, i) => pol({ id: `${String(i).padStart(8, '0')}-0000-4000-8000-000000000000`, baseId: null })) });
  check(many.policies.length === c.CITOOL_MAX_POLICIES && c.CITOOL_MAX_POLICIES === 64 && many.total === 500, 'at most 64 policies kept; the total as listed');
  const unread = c.sanitizeCiPolicies({ read: false, ran: true, exitCode: 1, policies: [pol()], error: 'CiTool exited with code 1.' });
  check(unread.read === false && unread.policies.length === 0 && unread.error === 'CiTool exited with code 1.', 'an unread list keeps no policy, only its error');
  check(c.CITOOL_MIN_AGENT === '0.321.0', 'the agent release that reads it');
}

section('Device control and application control use them (controls.ts)');
const base = (ci, cp) => c.sanitizeResult('security_baseline', {
  deviceControl: {
    removableStorage: {}, appLocker: { read: true, collections: [{ type: 'Exe', mode: 'NotConfigured', rules: 0 }], error: null },
    appIdService: { read: true, status: 'Stopped', startType: 'Manual', error: null }, codeIntegrity: ci,
  },
  ...(cp === undefined ? {} : { appControlPolicies: cp }),
});
const judge = (r) => k.controlById('win.app_control.enforced').judge(r, AT);
const list = (...ps) => ({ read: true, ran: true, exitCode: 0, total: ps.length + 1, error: null, policies: [pol({ id: G3, baseId: G3, system: true, signed: true }), ...ps] });
{
  const ENF = { read: true, kernel: 2, usermode: 2, error: null }, OFF = { read: true, kernel: 2, usermode: 0, error: null }, AUD = { read: true, kernel: 2, usermode: 1, error: null };
  const UNREAD = { read: false, kernel: null, usermode: null, error: 'Invalid namespace' };
  const rep = k.deviceControlReport(base(ENF, list(pol(), pol({ id: G2, baseId: G1, signed: true, audit: true }))));
  check(rep.applicationControl.policies?.read === true && rep.applicationControl.policies.policies.length === 3
    && J(rep.applicationControl.policies.policies[1]) === J({ id: G1, base: true, signed: false, system: false, active: true, mode: 'enforced', userMode: true })
    && rep.applicationControl.policies.policies[2].mode === 'audit' && rep.applicationControl.policies.policies[2].base === false,
    'the report lists each policy: base or supplemental, signed, in effect, mode, user mode', J(rep.applicationControl.policies));
  check(k.deviceControlReport(base(ENF)).applicationControl.policies === null, 'an agent before 0.321: no list in the report (null)');
  let j = judge(base(ENF, list(pol(), pol({ id: G2, baseId: G1, signed: true, audit: true }))));
  check(j.status === 'pass' && /CiTool lists 2 App Control policies in effect besides Windows' own \(1 enforced, 1 in audit mode, 1 signed, 1 supplemental\)/.test(j.summary ?? j.message ?? J(j)),
    'enforced by Device Guard: pass, and the words name what CiTool lists (Windows\' own left out)', J(j));
  check(j.basis?.appControlPolicies?.inEffect === 2 && j.basis.appControlPolicies.userModeEnforced === 1, 'the basis carries the counts', J(j.basis));
  j = judge(base(UNREAD, list(pol())));
  check(j.status === 'pass' && /Win32_DeviceGuard's own state could not be read/.test(J(j)), 'Device Guard unread, CiTool lists one in effect, enforced, user mode: pass, saying how', J(j));
  j = judge(base(UNREAD, list(pol({ audit: true }))));
  check(j.status === 'unknown', 'Device Guard unread and only an audit-mode policy: unknown', J(j));
  j = judge(base(UNREAD, list(pol({ umci: false }))));
  check(j.status === 'unknown', 'Device Guard unread and an enforced policy without user mode: unknown (kernel only is no allow list)', J(j));
  j = judge(base(UNREAD, list(pol({ audit: null }))));
  check(j.status === 'unknown', 'Device Guard unread and a policy of unknown mode: unknown', J(j));
  j = judge(base(OFF, list(pol())));
  check(j.status === 'unknown' && /CiTool lists a policy in effect, enforced and covering user mode/.test(J(j)), 'the two reads disagree (Device Guard off, CiTool enforced): unknown, never pass or fail', J(j));
  j = judge(base(OFF, list()));
  check(j.status === 'fail' && /CiTool lists no App Control policy in effect besides Windows' own/.test(J(j)), 'off, and CiTool lists only Windows\' own: fail, saying so', J(j));
  j = judge(base(AUD, list(pol({ audit: true }))));
  check(j.status === 'fail' && /1 in audit mode/.test(J(j)), 'audit mode by both reads: fail, naming the audit policy', J(j));
  j = judge(base(OFF, { read: false, ran: false, exitCode: null, total: 0, policies: [], error: 'CiTool is not on this computer (Windows 11 22H2 and later have it).' }));
  check(j.status === 'fail' && /CiTool's policy list could not be read \(CiTool is not on this computer/.test(J(j)) && j.basis?.appControlPolicies?.state === 'unread', 'an unread list changes no decision and says it was not read, never "none"', J(j));
  const before = judge(base(OFF)), beforeU = judge(base(UNREAD)), beforeE = judge(base(ENF));
  check(before.status === 'fail' && beforeU.status === 'unknown' && beforeE.status === 'pass' && !('appControlPolicies' in (before.basis ?? {})) && !/CiTool/.test(J([before, beforeU, beforeE])),
    'an agent before 0.321 is judged exactly as before', J([before.status, beforeU.status, beforeE.status]));
}

const pwsh = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
if (!pwsh || (process.env.PWSH && !existsSync(process.env.PWSH))) console.log('  (pwsh not found: the PowerShell is not run)');
else if (process.platform === 'win32') console.log('  (Windows: the stand-in is a POSIX script; not run here)');
else {
  section('pwsh: Get-Rem0tePalCiPolicies against a stand-in CiTool');
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-citool-'));
  const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(signed)[1];
  const diag = hb.slice(hb.indexOf('# ---- Diagnostics catalog (0.31)'), hb.indexOf('# ---- Monitoring (0.29)'));
  const json = J({ Policies: [
    { PolicyID: G3.toLowerCase(), BasePolicyID: G3.toLowerCase(), FriendlyName: 'Microsoft Windows Driver Policy', Version: '1', VersionString: '10.0.0.0', IsSystemPolicy: true, IsSignedPolicy: true, IsOnDisk: false, IsEnforced: true, IsAuthorized: true, PolicyOptions: null },
    { PolicyID: `{${G1}}`, BasePolicyID: `{${G1}}`, FriendlyName: 'SECRET Contoso } base "policy"', Version: '2', VersionString: '1.0.0.1', IsSystemPolicy: false, IsSignedPolicy: false, IsOnDisk: true, IsEnforced: true, IsAuthorized: true, PolicyOptions: ['Enabled:UMCI', 'Enabled:Inherit Default Policy', 'Required:Enforce Store Applications'] },
    { PolicyID: G2.toLowerCase(), BasePolicyID: G1.toLowerCase(), FriendlyName: 'SECRET supplemental {x}', Version: '3', VersionString: '1.0.0.0', IsSystemPolicy: false, IsSignedPolicy: true, IsOnDisk: true, IsEnforced: true, IsAuthorized: true, PolicyOptions: ['Enabled:Audit Mode', 'Enabled:UMCI'] },
  ], OperationResult: 0 });
  writeFileSync(join(dir, 'list.json'), json);
  writeFileSync(join(dir, 'big.json'), `{"Policies":[${'{"PolicyID":"x"},'.repeat(20000)}{}]}`);
  const args = join(dir, 'args.txt');
  const tool = (name, body) => { const p = join(dir, name); writeFileSync(p, `#!/bin/sh\nprintf '%s\\n' "$*" >> '${args}'\n${body}\n`); chmodSync(p, 0o755); return p; };
  const worlds = {
    list: tool('list.sh', `cat '${join(dir, 'list.json')}'`),
    exit: tool('exit.sh', "echo 'Access denied'; exit 5"),
    garbage: tool('garbage.sh', "echo 'Usage: CiTool.exe [options]'"),
    big: tool('big.sh', `cat '${join(dir, 'big.json')}'`),
    hang: tool('hang.sh', 'exec sleep 40'),
    missing: join(dir, 'no-such-CiTool.exe'),
  };
  const run = (name) => {
    const out = join(dir, `${name}.out.json`);
    const fn = diag.replace("try { $citool = Join-Path ([Environment]::SystemDirectory) 'CiTool.exe' } catch { $citool = $null }", `$citool = '${worlds[name]}'`);
    writeFileSync(join(dir, 'run.ps1'), `$ErrorActionPreference = 'Continue'\n${fn}\n$sw = [Diagnostics.Stopwatch]::StartNew()\n$r = Get-Rem0tePalCiPolicies\n$r['ms'] = [int]$sw.ElapsedMilliseconds\n[IO.File]::WriteAllText('${out}', ($r | ConvertTo-Json -Depth 6 -Compress))\n`);
    const rr = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', join(dir, 'run.ps1')], { encoding: 'utf8', timeout: 120_000 });
    if (rr.status !== 0 || !existsSync(out)) { fail++; failures.push(`pwsh ${name}: exit ${rr.status} ${rr.stderr.slice(0, 600)}`); return null; }
    return JSON.parse(readFileSync(out, 'utf8').replace(/^\uFEFF/, ''));
  };
  const R = Object.fromEntries(Object.keys(worlds).map((n) => [n, run(n)]));
  const L = R.list;
  check(L?.read === true && L.ran === true && L.exitCode === 0 && L.total === 3 && L.policies.length === 3, 'a real-shaped list: read, three policies (the name\'s braces do not split one)', J(L));
  const byId = Object.fromEntries((L?.policies ?? []).map((p) => [p.id, p]));
  check(byId[G1]?.baseId === G1 && byId[G1].signed === false && byId[G1].audit === false && byId[G1].umci === true && byId[G1].enforced === true && byId[G1].system === false,
    'the base policy: unbraced id, unsigned, enforced mode, user mode, in effect', J(byId[G1]));
  check(byId[G2]?.baseId === G1 && byId[G2].signed === true && byId[G2].audit === true, 'the supplemental policy: its base, signed, audit mode', J(byId[G2]));
  check(byId[G3]?.system === true && byId[G3].audit === null && byId[G3].umci === null, 'Windows\' own policy: system, options not given so mode unknown', J(byId[G3]));
  check(!/SECRET|Contoso|VersionString|10\.0\.0\.0|Inherit Default|Store Applications/.test(J(L)), 'no name, version or other option leaves the function', J(L).slice(0, 300));
  const back = k.deviceControlReport(c.sanitizeResult('security_baseline', { deviceControl: { codeIntegrity: { read: true, kernel: 2, usermode: 2, error: null } }, appControlPolicies: L }));
  check(back.applicationControl.policies?.policies.find((p) => p.id === G2)?.base === false && back.applicationControl.policies.policies.find((p) => p.id === G1)?.base === true, 'through the server: base and supplemental decided from the ids');
  check(R.exit?.read === false && R.exit.ran === true && R.exit.exitCode === 5 && /exited with code 5/.test(R.exit.error ?? '') && R.exit.policies.length === 0, 'a non-zero exit: unread, with its code', J(R.exit));
  check(R.garbage?.read === false && /did not answer with its list/.test(R.garbage.error ?? ''), 'an answer that is not the list: unread', J(R.garbage));
  check(R.big?.read === false && /more than 256 KB/.test(R.big.error ?? ''), 'more than 256 KB: not parsed, unread', J(R.big?.error));
  check(R.hang?.read === false && /did not finish within 15 seconds/.test(R.hang.error ?? '') && R.hang.ms >= 14_000 && R.hang.ms < 30_000, 'a tool that never finishes: stopped after 15 seconds, unread', J(R.hang));
  check(R.missing?.read === false && R.missing.ran === false && /not on this computer/.test(R.missing.error ?? ''), 'no CiTool: not run, unread', J(R.missing));
  const seen = existsSync(args) ? readFileSync(args, 'utf8').trim().split('\n') : [];
  check(seen.length === 5 && seen.every((a) => a === '-lp -json'), 'every run passed exactly -lp -json', J(seen));
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
