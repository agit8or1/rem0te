/* eslint-disable no-useless-escape --
 * PowerShell inside JS template literals: the heartbeat body writes `\$` for
 * every PowerShell variable, exactly as it did in public.controller.ts where
 * this template lived until 0.24. See that file's header for why the escapes
 * stay. */
/**
 * Every RustDesk permission, written explicitly into the installed
 * computer's RustDesk2.toml (0.191.3, the owner's request of 2026-12-11:
 * "make sure all options are enabled").
 *
 * Pure: no import, no clock. It lives here, not in its own module, because
 * windows-script.ts imports nothing (the signed installer and the Windows lab
 * load it alone; unit-security-findings.mjs); rustdesk-permissions.ts
 * re-exports it for the Linux and macOS installers. The installers (Windows, Linux, macOS) overwrite
 * RustDesk2.toml on every install, RustDesk upgrade and reinstall; until
 * 0.191.3 they wrote only the server lines, so each permission fell back to
 * RustDesk's own default. That default is on, but a value a person set in
 * RustDesk's settings on the computer, or a future RustDesk default, could
 * leave one off with nothing in Rem0te saying so. Privacy mode, for one, is
 * drawn in the technician's Display menu only when the controlled computer
 * grants `enable-privacy-mode` and keyboard control.
 *
 * `access-mode = 'custom'` is RustDesk's "Custom" (each enable-* key is read):
 * never `full`, which RustDesk's Flutter builds read as every permission on
 * whatever the keys say, and which Managed Secure Access refuses to write
 * (§82, `args.go` `refused`). These are exactly the twelve enable-* keys the
 * signed agent governs under Managed Secure Access (the enable-* entries of
 * `internal/msa/enforce`'s `order`), in its order; a verified managed computer's grants still set its own
 * values per session, and its rollback restores what was saved.
 */
export const RUSTDESK_PERMISSION_KEYS = [
  'enable-keyboard',
  'enable-clipboard',
  'enable-file-transfer',
  'enable-audio',
  'enable-tunnel',
  'enable-remote-restart',
  'enable-terminal',
  'enable-camera',
  'enable-remote-printer',
  'enable-block-input',
  'enable-privacy-mode',
  'enable-record-session',
] as const;

/** The [options] lines: access-mode custom, then every permission 'Y'. */
export const RUSTDESK_PERMISSION_TOML: string = [
  "access-mode = 'custom'",
  ...RUSTDESK_PERMISSION_KEYS.map((k) => `${k} = 'Y'`),
].join('\n');

// The Windows installer script, in two variants built from one template.
//
//   legacy — what the portal has always served at /public/install/windows.ps1:
//            values baked into a constants block, the RustDesk build
//            downloaded by the script, and a heartbeat whose update hook pipes
//            the portal's current script into PowerShell (`irm | iex`).
//   signed — the same body, published as the signed target
//            `windows/install.ps1`. It contains no portal-chosen value: it
//            reads a parameters file written by rem0te-agent.exe (which has
//            already verified the RustDesk build against signed metadata),
//            and its heartbeat hook runs `rem0te-agent.exe update`, which
//            verifies everything again. Nothing the portal sends is code.
//
// Every difference between the two is one of the `v.*` slots below, so a
// change to the body changes both, and the static invariant check
// (scripts/check-security-invariants.mjs § 12) asserts the signed variant has
// no `iex`, no download and no Authenticode-only fallback.

const HOSTNAME_RE = /^[a-zA-Z0-9._-]{1,253}$/;
const BASE64_RE = /^[A-Za-z0-9+/]{16,512}={0,2}$/;
const HEX_TOKEN_RE = /^[A-Fa-f0-9]{16,128}$/;
const VERSION_RE = /^[a-zA-Z0-9._+-]{1,32}$/;

export interface LegacyScriptOptions {
  version: string;
  host: string | null;
  key: string | null;
  enrollToken?: string;
  clientSha256?: string | null;
  updateNonce?: string | null;
  agentVersion: string;
  fallbackVersion: string;
  /** SHA-256 of the rem0te-tray.exe this portal serves (0.36); empty when it has none. */
  traySha256?: string | null;
}

interface Variant {
  paramBlock: string;
  constants: string;
  download: string;
  updateHook: string;
  /** 0.36: the signed agent's own periodic update check; nothing on the legacy channel. */
  selfCheckHook: string;
  /** 0.51: a standard heartbeat on a computer the signed agent reports from hands over to it (standard only). */
  retireHook: string;
  channelReport: string;
  actionHook: string;
  /** The tray (0.36): installed by the script (standard) or by the agent (signed). */
  trayInstall: string;
  /** In the heartbeat, before it is sent: what the tray is (standard only; signed reads agent-status.json). */
  trayReport: string;
  /** In the heartbeat, after the response: pair (standard) or start the tray host (signed). */
  trayHook: string;
  /**
   * 0.288 (agent.offline-metric-buffer): the signed agent's offline metric
   * buffer. Before the send (appended to trayReport's line: the readings
   * held, as bufferedMetrics), in the send's catch (keep this beat's reading)
   * and after the response (appended to actionHook's line: remove what the
   * portal acknowledged). Empty on the standard channel, which has no agent
   * to hold them, so its script is unchanged byte for byte.
   */
  metricBufferReport: string;
  metricBufferHold: string;
  metricBufferAck: string;
}

// ── Build-time guard for the 0.33 snapshot block ─────────────────────────────
//
// The heartbeat is one template literal, not joinPs() statements, so it gets
// its own refusal at build time — the same idea as RustdeskService.joinPs():
// a mistake that would only show on someone else's machine throws here, with
// a stack trace, instead. For the Processes / Services / Network snapshot
// functions it refuses:
//   - any command that is not a Get-* cmdlet (Sort-Object and Select-Object
//     only reorder and cut what was read);
//   - Invoke-*, iex, script blocks, the call and dot-source operators,
//     Add-Type, New-Object, Start-*, and the properties that carry command
//     lines, binary paths, modules or the environment;
//   - a result field whose value did not come through Get-Rem0teSnapText
//     (control characters out, clamped) or Get-Rem0teSnapMatch (an explicit
//     charset), a numeric cast, or a fixed lookup table.
export const SNAPSHOT_BLOCK_START = '# ---- Snapshots (0.33): processes, services, network adapters';
const SNAPSHOT_BLOCK_END = 'if ($state.agentSecret -and $resp -and $resp.data -and $resp.data.diagnostics) {';
const SNAP_ALLOWED_COMMANDS = /^(Get-[A-Za-z0-9]+|Sort-Object|Select-Object)$/;
const SNAP_FORBIDDEN = /Invoke-|\biex\b|\[scriptblock\]|\.Invoke\(|\.Create\(|&\s*[$'"({]|^\s*\.\s|Add-Type|New-Object|Start-|Stop-|Set-|Out-File|PathName|CommandLine|ExecutablePath|MainModule|\.Modules\b|\.Path\b|\.Environment|EnvironmentVariables|\$env:/im;
const SNAP_ROW_VALUE = [
  /^\$[A-Za-z][A-Za-z0-9]*$/,                                  // a variable, itself checked below
  /^\(Get-Rem0teSnap(?:Text|Match) [^()]*\)$/,                // through a charset helper
  /^\[(int|double)\]\$[A-Za-z][A-Za-z0-9.]*$/,                 // a number
  /^\[string\]\$names\[\$st\]$/,                               // the fixed status table
  /^\(\$st -eq 2\)$/,
];
const SNAP_VAR_SOURCE = [
  /^Get-Rem0teSnap(Text|Match|Iso) /, /^\$null$/, /^@\(\)$/, /^\$true$/, /^\$false$/, /^-1$/,
  /^\[math\]::Round\(\[double\]\$[A-Za-z.]+, 1\)$/, /^\[(bool|double|int)\]\$[A-Za-z][A-Za-z0-9.]*$/,
  /^\[string\]\$modes\[\[string\]\$s\.StartMode\]$/, /^'[A-Za-z]+'$/, /^\$v$/,
];

export function assertSnapshotBlockSafe(script: string): string {
  const a = script.indexOf(SNAPSHOT_BLOCK_START);
  const b = script.indexOf(SNAPSHOT_BLOCK_END, a);
  if (a < 0 || b < 0) throw new Error('heartbeat: the snapshot block is missing');
  const code = script.slice(a, b).split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  const fail = (why: string) => { throw new Error(`heartbeat snapshot block refused: ${why}`); };
  const bad = SNAP_FORBIDDEN.exec(code);
  if (bad) fail(`forbidden construct "${bad[0]}"`);
  for (const m of code.matchAll(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g)) {
    if (!SNAP_ALLOWED_COMMANDS.test(m[0])) fail(`"${m[0]}" is not a Get-* cmdlet`);
  }
  if (!/\$t = \(\(\[string\]\$v\) -replace '\[\\x00-\\x1f\\x7f\]', ' '\)\.Trim\(\)/.test(code) || !/if \(\$t\.Length -gt \$max\) \{ \$t = \$t\.Substring\(0, \$max\) \}/.test(code)) {
    fail('Get-Rem0teSnapText must strip control characters and clamp');
  }
  if (!/if \(\$null -eq \$t -or \$t -notmatch \$re\) \{ return \$null \}/.test(code)) fail('Get-Rem0teSnapMatch must drop a value failing its charset');
  // Every field of every result row, and every variable that feeds one.
  const rows = [...code.matchAll(/\$(?:out|ads) \+= @\{([^{}]*)\}/g)].map((m) => m[1]);
  if (rows.length < 3) fail('expected a result row in each snapshot function');
  const seen = new Set<string>();
  const checkVar = (name: string, depth = 0) => {
    if (seen.has(name)) return;
    seen.add(name);
    if (depth > 4) fail(`$${name} is assigned through too many steps`);
    // Look up the PowerShell variable literally. Check every assignment,
    // including +=, without treating the script as a regular expression.
    const variable = '$' + name;
    const assignment = /\s*\+?=\s*([^\s;][^;\n]*?)(?=;|\s\}|\n|$)/y;
    const sources: string[] = [];
    for (let i = code.indexOf(variable); i !== -1; i = code.indexOf(variable, i + variable.length)) {
      assignment.lastIndex = i + variable.length;
      const match = assignment.exec(code);
      if (match) sources.push(match[1].trim());
    }
    if (!sources.length) fail(`$${name} is used in a result but never assigned`);
    for (const src of sources) {
      if (!SNAP_VAR_SOURCE.some((re) => re.test(src))) fail(`$${name} is assigned from "${src}", which is not a checked source`);
      if (src === '$v') checkVar('v', depth + 1);
    }
  };
  for (const body of rows) {
    for (const pair of body.split(/;|\n/).map((p) => p.trim()).filter(Boolean)) {
      const m = /^([A-Za-z0-9]+) = (.+)$/.exec(pair);
      if (!m) fail(`unreadable result field "${pair}"`);
      const value = m![2].trim();
      if (!SNAP_ROW_VALUE.some((re) => re.test(value))) fail(`result field ${m![1]} = ${value} is not checked against a charset`);
      const v = /^\$([A-Za-z][A-Za-z0-9]*)$/.exec(value);
      if (v) checkVar(v[1]);
    }
  }
  return script;
}

// ── Build-time guard for the 0.76 read-only palette block ────────────────────
//
// The same idea as the snapshot guard above, for the thirteen palette keys
// (security posture, networking, maintenance). It refuses, at build time:
//   - any command but Get-*, Test-Path, Join-Path, Select-Object, Sort-Object,
//     Confirm-SecureBootUEFI, New-Object (once, for the TcpClient) and the
//     block's own Test-Rem0tePal* helpers — so no Set-, Enable-, Disable-,
//     Remove-, Start-, Stop-, Restart-, Register- or anything else that changes
//     the computer;
//   - Invoke-*, iex, script blocks, Add-Type, a download, the environment;
//   - any static .NET call or method not on a fixed list;
//   - the call operator anywhere but the fixed w32tm.exe line and (0.282,
//     §289) the fixed dsregcmd.exe /status line;
//   - reading a BitLocker recovery password or protector id, a product key,
//     or a scheduled task's actions;
//   - a host-name check that is not the portal's rule.
// String literals are blanked before commands are looked for, so an event
// provider's name ('Microsoft-Windows-Kernel-Power') is not a command.
export const PALETTE_BLOCK_START = '# ---- Read-only palette (0.76): security, networking, maintenance';
const PALETTE_ALLOWED_COMMANDS = /^(Get-[A-Za-z0-9]+|Test-Path|Join-Path|Select-Object|Sort-Object|Confirm-SecureBootUEFI|New-Object|Test-Rem0tePal[A-Za-z]+)$/;
const PALETTE_FORBIDDEN = /Invoke-|\biex\b|\[scriptblock\]|\.Invoke\(|Add-Type|\b(Set|Enable|Disable|Remove|Start|Stop|Restart|Suspend|Resume|Clear|Register|Unregister|Update|Install|Uninstall|Backup|Unlock|Lock|Out|Export|Write|Rename|Move|Copy|Grant|Revoke|Initialize|Repair|Reset)-[A-Za-z]|DownloadString|DownloadFile|WebClient|\$env:|RecoveryPassword|KeyProtectorId|\.(PartialProductKey|ProductKey|OA3xOriginalProductKey)\b|\.Actions\b|CommandLine|ExecutablePath|\{\s*param\b|\.PrivateKey\b|PrivateKey\(|\.Export\(|CurrentUser/m;
// 0.321 (§86, sec.device-control-citool; the owner's decision of 2026-12-29): [Diagnostics.Process]::Start, once, on PALETTE_CITOOL_START_LINE only.
const PALETTE_STATIC_CALLS = ['[Diagnostics.Process]::Start', '[Diagnostics.Stopwatch]::StartNew', '[Environment]::SystemDirectory', '[Globalization.CultureInfo]::CurrentCulture', '[System.Net.Dns]::BeginGetHostAddresses', '[System.Net.Dns]::EndGetHostAddresses', '[datetime]::Parse'];
// 0.269 (§272): ToXml, an event's own XML, read by app_control_audit.
// 0.321 (§86): Kill, ReadToEndAsync, Wait and WaitForExit, for CiTool's bounded read only.
const PALETTE_METHODS = ['AddDays', 'BeginConnect', 'Close', 'ContainsKey', 'EndConnect', 'IndexOf', 'Kill', 'ReadToEndAsync', 'Replace', 'Substring', 'ToString', 'ToUniversalTime', 'ToUpper', 'ToXml', 'Trim', 'Wait', 'WaitForExit', 'WaitOne'];
/** The host-name rule for dns_lookup and tcp_port: catalog.ts HOSTNAME_RE_SOURCE and migration 0092, character for character (§86). */
export const PALETTE_HOSTNAME_RE = '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$';
/** The one process the palette runs, on the one line allowed to. */
/** 0.140 (§132): the LocalMachine certificate stores the palette may read, the same list as catalog.ts CERT_STORES (§132 checks they agree). */
export const PALETTE_CERT_STORES = ['My', 'Root', 'AuthRoot', 'CA'] as const;
export const PALETTE_EXEC_LINE = "$lines = @(& $w32tm '/query' '/status' | Select-Object -First 40)";
/**
 * 0.282 (§289): the second, and last, process the palette runs: System32's
 * dsregcmd.exe with the one fixed argument /status, for the computer's own
 * Entra join state and device id (security_baseline's identity section). The
 * call operator is allowed exactly on these lines, each once.
 */
export const PALETTE_DSREG_LINE = "$dsLines = @(& $dsreg '/status' | Select-Object -First 200)";
export const PALETTE_EXEC_LINES = [PALETTE_EXEC_LINE, PALETTE_DSREG_LINE] as const;
/**
 * 0.321 (§86, sec.device-control-citool; the owner's decision of 2026-12-29):
 * the third process the palette runs, and the only one not through the call
 * operator, so that it can be bounded in time: System32's CiTool.exe with the
 * one fixed argument line `-lp -json` (list App Control policies, read only),
 * started without a shell on exactly these lines, each once, waited for at
 * most 15 seconds and then stopped.
 */
export const PALETTE_CITOOL_PATH_LINE = "try { $citool = Join-Path ([Environment]::SystemDirectory) 'CiTool.exe' } catch { $citool = $null }";
export const PALETTE_CITOOL_PSI_LINE = "$ciPsi = [Diagnostics.ProcessStartInfo]@{ FileName = $citool; Arguments = '-lp -json'; UseShellExecute = $false; RedirectStandardOutput = $true; CreateNoWindow = $true }";
export const PALETTE_CITOOL_START_LINE = '$ciProc = [Diagnostics.Process]::Start($ciPsi)';
export const PALETTE_CITOOL_LINES = [PALETTE_CITOOL_PATH_LINE, PALETTE_CITOOL_PSI_LINE, PALETTE_CITOOL_START_LINE, 'if (-not $ciProc.WaitForExit(15000)) {', 'try { $ciProc.Kill() } catch { $null = $_ }', "if ($txt.Length -gt 262144) {"] as const;

export function assertPaletteBlockSafe(script: string): string {
  const a = script.indexOf(`\n${PALETTE_BLOCK_START}`);
  const b = script.indexOf(`\n${SNAPSHOT_BLOCK_START}`, a);
  if (a < 0 || b < 0) throw new Error('heartbeat: the palette block is missing');
  const code = script.slice(a, b).split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  const fail = (why: string) => { throw new Error(`heartbeat palette block refused: ${why}`); };
  const bad = PALETTE_FORBIDDEN.exec(code);
  if (bad) fail(`forbidden construct "${bad[0]}"`);
  const bare = code.replace(/'[^'\n]*'/g, "''").replace(/"[^"\n]*"/g, '""');
  for (const m of bare.matchAll(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g)) {
    if (!PALETTE_ALLOWED_COMMANDS.test(m[0])) fail(`"${m[0]}" is not an allowed read-only command`);
  }
  if ((bare.match(/\bNew-Object\b/g) ?? []).length !== 1 || !/New-Object System\.Net\.Sockets\.TcpClient\n/.test(code)) fail('New-Object is allowed once, for System.Net.Sockets.TcpClient');
  for (const m of code.matchAll(/\[[A-Za-z.]+\]::[A-Za-z]+/g)) {
    if (!PALETTE_STATIC_CALLS.includes(m[0])) fail(`static call ${m[0]} is not on the list`);
  }
  for (const m of bare.matchAll(/\.([A-Za-z]+)\(/g)) {
    if (!PALETTE_METHODS.includes(m[1])) fail(`method .${m[1]}( is not on the list`);
  }
  if ([...bare.matchAll(/&\s*[$'"({]/g)].length !== PALETTE_EXEC_LINES.length || !PALETTE_EXEC_LINES.every((l) => code.split(l).length === 2)) fail('the call operator is allowed only on the fixed w32tm and dsregcmd lines, each once');
  if (!code.includes("$w32tm = Join-Path ([Environment]::SystemDirectory) 'w32tm.exe'")) fail('w32tm.exe must be System32\'s, by absolute path');
  if (!code.includes("$dsreg = Join-Path ([Environment]::SystemDirectory) 'dsregcmd.exe'")) fail('dsregcmd.exe must be System32\'s, by absolute path');
  // 0.321 (§86): CiTool, once, System32's, with the fixed argument line; nothing else starts a process or names $citool, $ciPsi or $ciProc otherwise.
  if (!PALETTE_CITOOL_LINES.every((l) => code.split(l).length === 2)) fail('CiTool must be System32\'s, started once with -lp -json, waited for 15 seconds and its output bounded, each on its fixed line');
  if ((code.match(/\[Diagnostics\.Process\]::Start\(/g) ?? []).length !== 1 || (code.match(/ProcessStartInfo/g) ?? []).length !== 1 || (code.match(/\.Kill\(/g) ?? []).length !== 1) fail('one process start, one ProcessStartInfo and one Kill, for CiTool');
  if ((code.match(/\$citool = /g) ?? []).length !== 3 || (code.match(/\$ciPsi = /g) ?? []).length !== 1 || (code.match(/\$ciProc = /g) ?? []).length !== 1) fail('$citool, $ciPsi and $ciProc are set only on CiTool\'s fixed lines');
  if (!code.includes(`return ($v -cmatch '${PALETTE_HOSTNAME_RE}')`)) fail('Test-Rem0tePalHost must check the portal\'s host-name rule');
  // 0.140 (§132): certificates only from the four LocalMachine stores, each by its fixed path, each read once.
  const certPaths = [...code.matchAll(/Cert:[^'"\s]*/gi)].map((m) => m[0]);
  const allowed = PALETTE_CERT_STORES.map((st) => `Cert:\\LocalMachine\\${st}`);
  if (certPaths.length !== allowed.length || !allowed.every((p) => certPaths.includes(p))) fail(`certificate stores must be exactly ${allowed.join(', ')}, each once (found ${certPaths.join(', ') || 'none'})`);
  return script;
}

// ── Build-time guard for the 0.311 program-signer block (§315) ───────────────
//
// sec.application-control-inventory-rules: the inventory pass reads the
// Authenticode signer and hashes of installed programs' main executables.
// Refused at build time, so a mistake throws here rather than on someone
// else's computer:
//   - any command but Get-Item, Get-AuthenticodeSignature, Get-FileHash,
//     Get-AppLockerFileInformation and the block's own helpers;
//   - Invoke-*, iex, script blocks, Add-Type, New-Object, the call operator,
//     a process, a download, the environment, opening a file;
//   - a static call or method not on a fixed list;
//   - losing a bound: 30 files, 100 MB each, 25 seconds, links refused, only
//     under Program Files, SHA-256;
//   - a result field that is not a checked variable or a number.
export const SIGNERS_BLOCK_START = '# ---- Program signers (0.311, §315): installed programs\' main executables, read only';
export const SIGNERS_BLOCK_END = '# ---- End of program signers';
const SIGNERS_ALLOWED_COMMANDS = /^(Get-Item|Get-AuthenticodeSignature|Get-FileHash|Get-AppLockerFileInformation|Get-Rem0teSignerText|Get-Rem0teSignerMatch|Get-Rem0teProgramSigners)$/;
const SIGNERS_FORBIDDEN = /Invoke-|\biex\b|\[scriptblock\]|\.Invoke\(|Add-Type|New-Object|&\s*[$'"({]|Start-|Stop-|Set-|Remove-|Out-|Write-|Export-|Copy-|Move-|\$env:|DownloadString|DownloadFile|WebClient|OpenRead|OpenWrite|\.Open\(|ReadAll|\.Delete\(/m;
const SIGNERS_STATIC_CALLS = ['[Environment]::GetFolderPath', '[Diagnostics.Stopwatch]::StartNew', '[IO.FileAttributes]::ReparsePoint'];
const SIGNERS_METHODS = ['ContainsKey', 'LastIndexOf', 'StartsWith', 'Substring', 'ToLowerInvariant', 'Trim', 'TrimEnd', 'Contains'];
const SIGNERS_FIELDS = ['program', 'file', 'size', 'status', 'subject', 'sha256', 'appLockerPublisher', 'authenticodeSha256'];

export function assertProgramSignersBlockSafe(script: string): string {
  const a = script.indexOf(SIGNERS_BLOCK_START);
  const b = script.indexOf(SIGNERS_BLOCK_END, a);
  if (a < 0 || b < 0 || script.indexOf(SIGNERS_BLOCK_START, a + 1) >= 0) throw new Error('heartbeat: the program-signer block is missing or repeated');
  const code = script.slice(a, b).split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  const fail = (why: string) => { throw new Error(`heartbeat program-signer block refused: ${why}`); };
  const bad = SIGNERS_FORBIDDEN.exec(code);
  if (bad) fail(`forbidden construct "${bad[0]}"`);
  const bare = code.replace(/'[^'\n]*'/g, "''");
  for (const m of bare.matchAll(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g)) {
    if (!SIGNERS_ALLOWED_COMMANDS.test(m[0])) fail(`"${m[0]}" is not a command the block may run`);
  }
  for (const m of code.matchAll(/\[[A-Za-z.]+\]::[A-Za-z]+/g)) {
    if (!SIGNERS_STATIC_CALLS.includes(m[0])) fail(`static call ${m[0]} is not on the list`);
  }
  for (const m of bare.matchAll(/\.([A-Za-z]+)\(/g)) {
    if (!SIGNERS_METHODS.includes(m[1])) fail(`method .${m[1]}( is not on the list`);
  }
  const need: [RegExp, string][] = [
    [/if \(\$out\.Count -ge 30 -or \$clock\.Elapsed\.TotalSeconds -ge 25\) \{ break \}/, 'at most 30 files and 25 seconds, checked before each file'],
    [/\$it\.PSIsContainer -or \(\$it\.Attributes -band \[IO\.FileAttributes\]::ReparsePoint\) -or \$it\.Length -gt 104857600\) \{ continue \}/, 'a regular file (no link or junction) of at most 100 MB'],
    [/foreach \(\$sf in @\('ProgramFiles', 'ProgramFilesX86'\)\)/, 'only under the two Program Files folders'],
    [/if \(-not \$under\) \{ continue \}/, 'a file outside Program Files is skipped'],
    [/Get-FileHash -LiteralPath \$p -Algorithm SHA256 -ErrorAction Stop/, 'SHA-256 by literal path'],
    [/Get-AuthenticodeSignature -LiteralPath \$p -ErrorAction Stop/, 'the signature by literal path'],
  ];
  for (const [re, why] of need) if (!re.test(code)) fail(why);
  if ((code.match(/Get-Item /g) ?? []).length !== 1) fail('Get-Item once, by literal path');
  const rows = [...code.matchAll(/\$out \+= @\{([^{}]*)\}/g)].map((m) => m[1]);
  if (rows.length !== 1) fail('one result row');
  const pairs = rows[0].split(';').map((x) => x.trim()).filter(Boolean);
  if (JSON.stringify(pairs.map((x) => x.split(' = ')[0])) !== JSON.stringify(SIGNERS_FIELDS)) fail(`result fields must be exactly ${SIGNERS_FIELDS.join(', ')}`);
  for (const pr of pairs) {
    const [k, v] = pr.split(' = ');
    if (k === 'size') { if (v !== '[double]$it.Length') fail('size is the file length'); continue; }
    const vm = /^\$([a-z]+)$/.exec(v);
    if (!vm) fail(`result field ${k} = ${v} is not a checked variable`);
    const assigned = code.split('\n').map((l) => l.trim()).filter((l) => l.startsWith(`$${vm![1]} =`));
    if (assigned.length !== 1 || !/^\$[a-z]+ = Get-Rem0teSigner(?:Text|Match) /.test(assigned[0])) fail(`result field ${k} does not come through Get-Rem0teSignerText or Get-Rem0teSignerMatch, once`);
  }
  if (!/\$t = \(\(\(\[string\]\$v\) -replace '\\p\{Cc\}', ' '\)\.Trim\(\)\)/.test(code) || !/if \(\$t\.Length -gt \$max\) \{ \$t = \$t\.Substring\(0, \$max\) \}/.test(code)) fail('Get-Rem0teSignerText must strip control characters and clamp');
  if (!/if \(\$t -cnotmatch \$re\) \{ return \$null \}/.test(code)) fail('Get-Rem0teSignerMatch must drop a value failing its pattern');
  return script;
}

// ── Build-time guard for the 0.311 per-user printer block (§236) ─────────────
//
// dm.printer-inventory-per-user: the SYSTEM inventory reads each loaded user
// hive's printer connections. Refused at build time:
//   - any command but Get-ChildItem, Get-ItemProperty, Select-Object and the
//     block's own helpers; anything that writes, runs or downloads;
//   - a registry path but HKEY_USERS itself, a hive's Printers\Connections
//     (key names only, never Get-ItemProperty there) and its CurrentVersion\
//     Windows Device value; a credential, password or print job;
//   - losing a bound (20 accounts, 32 connections) or the user-SID filter;
//   - a result field that is not the SID, a checked variable or the list.
export const USER_PRINTERS_BLOCK_START = '# ---- Per-user printers (0.311, §236): each loaded account\'s printer connections, configuration only';
export const USER_PRINTERS_BLOCK_END = '# ---- End of per-user printers';
const UP_ALLOWED_COMMANDS = /^(Get-ChildItem|Get-ItemProperty|Select-Object|Get-Rem0teUPText|Get-Rem0teUserPrinters)$/;
const UP_FORBIDDEN = /Invoke-|\biex\b|\[scriptblock\]|\.Invoke\(|Add-Type|New-Object|New-Item|&\s*[$'"({]|Start-|Stop-|Set-|Remove-|Out-|Write-|Export-|Copy-|Move-|Rename-|\$env:|DownloadString|WebClient|Credential|Password|PrintJob|reg\.exe|\.SetValue\(|\.DeleteValue\(|\.OpenSubKey\(/im;
const UP_METHODS = ['Translate', 'Split', 'Substring', 'Trim'];
const UP_PATHS = ["'Registry::HKEY_USERS'", "('Registry::HKEY_USERS\\' + $sid + '\\Printers\\Connections')", "('Registry::HKEY_USERS\\' + $sid + '\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows')"];

export function assertUserPrintersBlockSafe(script: string): string {
  const a = script.indexOf(USER_PRINTERS_BLOCK_START);
  const b = script.indexOf(USER_PRINTERS_BLOCK_END, a);
  if (a < 0 || b < 0 || script.indexOf(USER_PRINTERS_BLOCK_START, a + 1) >= 0) throw new Error('heartbeat: the per-user printer block is missing or repeated');
  const code = script.slice(a, b).split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  const fail = (why: string) => { throw new Error(`heartbeat per-user printer block refused: ${why}`); };
  const bad = UP_FORBIDDEN.exec(code);
  if (bad) fail(`forbidden construct "${bad[0]}"`);
  const bare = code.replace(/'[^'\n]*'/g, "''");
  for (const m of bare.matchAll(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g)) {
    if (!UP_ALLOWED_COMMANDS.test(m[0])) fail(`"${m[0]}" is not a command the block may run`);
  }
  if (/\[[A-Za-z.]+\]::/.test(code)) fail('no static call');
  for (const m of bare.matchAll(/\.([A-Za-z]+)\(/g)) {
    if (!UP_METHODS.includes(m[1])) fail(`method .${m[1]}( is not on the list`);
  }
  const paths = [...code.matchAll(/-LiteralPath (\('Registry::[^)]*\)|'Registry::[^']*')/g)].map((m) => m[1]);
  if (paths.length !== UP_PATHS.length || !UP_PATHS.every((x) => paths.includes(x))) fail(`registry paths must be exactly ${UP_PATHS.join(', ')} (found ${paths.join(', ')})`);
  if ((code.match(/Registry::/g) ?? []).length !== 3) fail('no other registry path');
  if (!/Get-ItemProperty -LiteralPath \('Registry::HKEY_USERS\\' \+ \$sid \+ '\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows'\) -Name Device -ErrorAction Stop/.test(code) || (code.match(/Get-ItemProperty/g) ?? []).length !== 1) fail('Get-ItemProperty once, for the Device value only');
  const need: [RegExp, string][] = [
    [/if \(\$out\.Count -ge 20\) \{ break \}/, 'at most 20 accounts'],
    [/\\Printers\\Connections'\) -ErrorAction SilentlyContinue \| Select-Object -First 32\)/, 'at most 32 connections'],
    [/if \(\$sid -cnotmatch '\^S-1-5-21\(-\[0-9\]\{1,10\}\)\{4\}\$'\) \{ continue \}/, 'only local and domain user SIDs'],
    [/\$t = \(\(\(\[string\]\$v\) -replace '\[\\p\{Cc\}\]', ' '\)\.Trim\(\)\)/, 'Get-Rem0teUPText strips control characters'],
    [/if \(\$t\.Length -gt \$max\) \{ \$t = \$t\.Substring\(0, \$max\) \}/, 'Get-Rem0teUPText clamps'],
  ];
  for (const [re, why] of need) if (!re.test(code)) fail(why);
  const rows = [...code.matchAll(/\$(out|conns) \+= @\{([^{}]*)\}/g)].map((m) => [m[1], m[2]]);
  const want: Record<string, string> = { conns: 'server = $srv; name = $pn', out: 'sid = $sid; account = $account; connections = $conns; defaultPrinter = $defaultPrinter' };
  if (rows.length !== 2 || rows.some(([k, v]) => want[k] !== v.trim())) fail('the result rows must be exactly { server, name } and { sid, account, connections, defaultPrinter }');
  for (const v of ['srv', 'pn', 'account', 'defaultPrinter']) {
    const assigned = code.split('\n').map((l) => l.trim()).filter((l) => l.startsWith(`$${v} =`));
    if (assigned.length !== 1 || !assigned[0].startsWith(`$${v} = Get-Rem0teUPText `)) fail(`$${v} must come through Get-Rem0teUPText, once`);
  }
  return script;
}

// ── Build-time guard for the 0.201 device-secret rotation blocks (§198) ──────
//
// The two blocks of the heartbeat that touch the device secret beyond sending
// it. Refused at build time, so a mistake throws here rather than on someone
// else's computer:
//   - any command but the few the protocol needs (ConvertTo-Json, Set-Content
//     to the temporary file only, Remove-Item, Add-Member, New-Object for the
//     random bytes, Invoke-RestMethod once, and the block's own helpers);
//   - anything that prints, logs or copies: Write-*, Out-*, Add-Content,
//     Tee-Object, Export-*, Start-Transcript, the installer's Log;
//   - Invoke-Expression, iex, script blocks, the environment;
//   - a call to any route but /enrollment/rotate-secret and its /confirm;
//   - reading anything from the heartbeat's answer but `rotateSecret`;
//   - a new secret from anywhere but RandomNumberGenerator, 32 bytes.
export const SECRET_ROTATION_FINISH_START = '# ---- Device-secret rotation (0.201, §198): finish one an earlier run started';
export const SECRET_ROTATION_FINISH_END = '# ---- End of device-secret rotation (finish)';
export const SECRET_ROTATION_ASKED_START = '# ---- Device-secret rotation (0.201, §198): asked for by the server';
export const SECRET_ROTATION_ASKED_END = '# ---- End of device-secret rotation (asked)';
const ROT_ALLOWED_COMMANDS = /^(ConvertTo-Json|Set-Content|Remove-Item|Add-Member|New-Object|Invoke-RestMethod|Save-Rem0teState|Send-Rem0teSecretCall|Complete-Rem0teSecretRotation)$/;
const ROT_FORBIDDEN = /\bWrite-|\bOut-(File|String|Host|Default)\b|Add-Content|Tee-Object|Export-|Start-Transcript|\bLog\b|Invoke-Expression|\biex\b|\[scriptblock\]|\$env:|Start-Process|DownloadString|WebClient/;

export function secretRotationBlocks(script: string): { finish: string; asked: string } {
  const one = (a: string, b: string) => {
    const i = script.indexOf(a);
    const j = script.indexOf(b, i);
    if (i < 0 || j < 0 || script.indexOf(a, i + 1) >= 0) throw new Error(`heartbeat: the device-secret rotation block "${a}" is missing or repeated`);
    return script.slice(i, j + b.length);
  };
  return { finish: one(SECRET_ROTATION_FINISH_START, SECRET_ROTATION_FINISH_END), asked: one(SECRET_ROTATION_ASKED_START, SECRET_ROTATION_ASKED_END) };
}

export function assertSecretRotationBlockSafe(script: string): string {
  const { finish, asked } = secretRotationBlocks(script);
  const fail = (why: string) => { throw new Error(`heartbeat device-secret rotation block refused: ${why}`); };
  const strip = (t: string) => t.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  const code = strip(finish) + '\n' + strip(asked);
  const bad = ROT_FORBIDDEN.exec(code);
  if (bad) fail(`forbidden construct "${bad[0]}"`);
  const bare = code.replace(/'[^'\n]*'/g, "''");
  for (const m of bare.matchAll(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g)) {
    if (!ROT_ALLOWED_COMMANDS.test(m[0])) fail(`"${m[0]}" is not a command the rotation may run`);
  }
  if ((code.match(/Invoke-RestMethod/g) ?? []).length !== 1 || !/Invoke-RestMethod -Uri \(\$R0_API \+ \$route\) -Method Post/.test(code)) fail('Invoke-RestMethod once, in Send-Rem0teSecretCall');
  const routes = [...code.matchAll(/Send-Rem0teSecretCall '([^']*)'/g)].map((m) => m[1]).sort();
  if (routes.join(',') !== '/enrollment/rotate-secret,/enrollment/rotate-secret/confirm') fail(`routes ${routes.join(', ')}: only /enrollment/rotate-secret and its /confirm, once each`);
  if ((code.match(/Set-Content/g) ?? []).length !== 1 || !/Set-Content -LiteralPath \$tmp /.test(code) || !/\$tmp = \$STATE_FILE \+ '\.new'/.test(code)) fail('Set-Content once, to heartbeat.dat\'s temporary copy');
  if (!/\[IO\.File\]::Replace\(\$tmp, \$STATE_FILE, \[NullString\]::Value\)/.test(code)) fail('heartbeat.dat is replaced whole from its temporary copy');
  if ((code.match(/'\*S-1-5-18:\(F\)' '\*S-1-5-32-544:\(F\)'/g) ?? []).length !== 2 || /S-1-5-32-545|S-1-1-0|S-1-5-11/.test(code)) fail('the copy and heartbeat.dat are locked to SYSTEM and Administrators, as the installer locks it');
  if ([...code.matchAll(/\$resp\.data\.([A-Za-z]+)/g)].some((m) => m[1] !== 'rotateSecret')) fail('only rotateSecret is read from the heartbeat\'s answer');
  if (!/\$nrnd = New-Object byte\[\] 32\n\s*\[Security\.Cryptography\.RandomNumberGenerator\]::Create\(\)\.GetBytes\(\$nrnd\)/.test(code)) fail('the new secret is 32 bytes from RandomNumberGenerator');
  if ((code.match(/New-Object/g) ?? []).length !== 1) fail('New-Object once, for the random bytes');
  // The new secret leaves only as the confirm's authenticator; the proposal carries its digest.
  if (!/@\{ rustdeskId = \$id; agentSecret = \$state\.agentSecret; newSecretSha256 = \$nsha \}/.test(code) || !/@\{ rustdeskId = \$id; agentSecret = \$next; enrolmentIdentity = 1 \}/.test(code)) fail('the proposal sends the digest under the current secret; the confirm sends the new secret alone, and the enrolment-identity flag');
  // 0.215 (§210): the enrolment identity is the digest of this computer's own
  // current secret, set in one place, and the confirm's answer is read only
  // as flags (confirmed, keepEnrolment); the proposal's only as accepted.
  const sets = [...code.matchAll(/enrolmentSecretSha256 -NotePropertyValue (\S+)/g)].map((m) => m[1]);
  if (sets.join() !== '$esha' || !/\$ob = \[Text\.Encoding\]::UTF8\.GetBytes\(\$prev\)\n\s*\$esha = \[BitConverter\]::ToString\(\[Security\.Cryptography\.SHA256\]::Create\(\)\.ComputeHash\(\$ob\)\)/.test(code)
    || (code.match(/\$prev = /g) ?? []).length !== 2 || !/\$prev = \[string\]\$state\.agentSecret\n\s*\$r = Send-Rem0teSecretCall '\/enrollment\/rotate-secret\/confirm'/.test(code) || !/\$prev = \$null/.test(code)) fail('the enrolment identity is set once, from the digest of the secret being replaced (read before the confirm)');
  if (/enrolmentSecretSha256\s*=/.test(code) || /\$(?:r|p)\.data\.(?!confirmed -eq \$true|keepEnrolment -eq \$true|accepted -eq \$true)/.test(code.replace(/\$(?:r|p)\.data -and/g, ''))) fail('nothing is read from an answer but the flags, and the enrolment identity is never assigned from one');
  return script;
}

function assertSafe(value: string, re: RegExp, what: string): string {
  if (!value) return '';
  if (!re.test(value)) throw new Error(`${what} is not valid for an installer script`);
  return value;
}

/**
 * The heartbeat's event log collection block (0.316, §327), as heartbeat.ps1
 * carries it. This file imports nothing (the signed installer and the Windows
 * lab load it alone), so the block is held here as text; its source of truth
 * is event-log-collection/agent-block.ts (built from redact.ts's rule table),
 * and scripts/unit-event-log-collection.mjs fails unless the two are identical.
 */
export const EVENT_COLLECT_BLOCK = String.raw`# ---- Event log collection (0.316, §327) -------------------------------------
# Only when this device's customer turned collection on. Reads, never writes;
# Security log text is redacted here and again on the server.
function Protect-Rem0teEventText([string]$s) {
    if (-not $s) { return '' }
    if ($s.Length -gt 2000) { $s = $s.Substring(0, 2000) }
    $s = $s -creplace '[\u2028\u2029\u0085]', ' '
    $s = $s -creplace '\r\n', [string][char]10
    $s = $s -creplace '[\x00-\x08\x0b-\x1f\x7f]', ' '
    $s = $s -creplace '(?im)^([ \t]*(?:Account Name|Account Domain|Security ID|Logon ID|Linked Logon ID|Logon GUID|Network Account Name|Network Account Domain|Workstation Name|Source Workstation|Source Network Address|Source Address|Destination Address|Network Address|Client Address|Client Name|Caller Computer Name|Calling Station ID|User Name|User Principal Name|SAM Account Name|Display Name|Home Directory|Profile Path|Old Account Name|New Account Name|Target Server Name|Member Name|Member ID)[ \t]*:[ \t]*)(?!-[ \t]*$)[^ \t\n][^\n]*', '$1[redacted]'
    $s = $s -creplace '(?i)(?<![A-Za-z0-9_])(password|passwd|pwd|secret|token|api[_-]?key|authorization)(["'']?[ \t]*[:=][ \t]*)((?:Bearer|Basic)[ \t]+[^ \t\n]+|"[^"\n]*"|''[^''\n]*''|[^ \t\n]+)', '$1$2[redacted]'
    $s = $s -creplace '(?i)[A-Za-z]:\\(?:Users|Documents and Settings)\\[^\\ \t\n"''<>|]+', '%USERPROFILE%'
    $s = $s -creplace '(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{40,}={0,2}', '[redacted]'
    $s = $s -creplace '(?i)(?<![A-Za-z0-9-])S-1-5-21(?:-[0-9]{1,10}){1,5}', '[redacted-sid]'
    $s = $s -creplace '(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}', '[redacted-email]'
    $s = $s -creplace '(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9]|\.[0-9])', '[redacted-ip]'
    if ($s.Length -gt 2000) { $s = $s.Substring(0, 2000) }
    return $s
}
if ($state.agentSecret -and $resp -and $resp.data -and $resp.data.eventCollect) {
    try {
        $ec = $resp.data.eventCollect
        $ecAllowed = @('Application','System','Security','Setup','Windows PowerShell')
        try { $ecMaxBytes = [int]$ec.maxBytes } catch { $ecMaxBytes = 16384 }
        if ($ecMaxBytes -lt 16384) { $ecMaxBytes = 16384 }; if ($ecMaxBytes -gt 524288) { $ecMaxBytes = 524288 }
        try { $ecMaxEvents = [int]$ec.maxEvents } catch { $ecMaxEvents = 1 }
        if ($ecMaxEvents -lt 1) { $ecMaxEvents = 1 }; if ($ecMaxEvents -gt 500) { $ecMaxEvents = 500 }
        $ecLevels = @(); foreach ($ecL in @($ec.levels)) { if ($null -ne $ecL -and ([string]$ecL -match '^[0-5]$')) { $ecLevels += ('Level=' + [string]$ecL) } }
        $ecOut = @(); $ecBytes = 0; $ecFull = $false
        $ecClock = [Diagnostics.Stopwatch]::StartNew()
        foreach ($ecQ in @($ec.logs | Select-Object -First 5)) {
            if ($ecFull -or $ecClock.Elapsed.TotalSeconds -ge 20) { break }
            $ecLn = [string]$ecQ.log
            if (-not ($ecAllowed -contains $ecLn)) { continue }
            $ecLeft = $ecMaxEvents - $ecOut.Count
            if ($ecLeft -lt 1) { $ecFull = $true; break }
            if ($ecQ.after -and ([string]$ecQ.after -match '^[0-9]{1,19}$')) { $ecCond = @('EventRecordID > ' + [string]$ecQ.after) } else { $ecCond = @('TimeCreated[timediff(@SystemTime) <= 86400000]') }
            if ($ecLevels.Count -gt 0) { $ecCond += ('(' + ($ecLevels -join ' or ') + ')') }
            $ecXp = '*[System[' + ($ecCond -join ' and ') + ']]'
            $ecEvs = @()
            # No match is an error to Get-WinEvent, not an empty result.
            try { $ecEvs = @(Get-WinEvent -LogName $ecLn -FilterXPath $ecXp -Oldest -MaxEvents $ecLeft -ErrorAction Stop) } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { continue } }
            foreach ($ce in $ecEvs) {
                if ($ecClock.Elapsed.TotalSeconds -ge 20) { $ecFull = $true; break }
                try { $ecMsg = [string]$ce.Message } catch { $ecMsg = '' }
                if ($ecLn -eq 'Security') { $ecMsg = Protect-Rem0teEventText $ecMsg } elseif ($ecMsg.Length -gt 2000) { $ecMsg = $ecMsg.Substring(0, 2000) }
                $ecPv = [string]$ce.ProviderName; if ($ecPv.Length -gt 128) { $ecPv = $ecPv.Substring(0, 128) }
                $ecSz = [Text.Encoding]::UTF8.GetByteCount($ecMsg) + [Text.Encoding]::UTF8.GetByteCount($ecPv) + 96
                if (($ecBytes + $ecSz) -gt $ecMaxBytes) { $ecFull = $true; break }
                $ecAt = $null; if ($ce.TimeCreated) { $ecAt = $ce.TimeCreated.ToUniversalTime().ToString('o') }
                $ecOut += @{ log = $ecLn; recordId = [string]$ce.RecordId; eventId = [long]$ce.Id; level = [int]$ce.Level; provider = $ecPv; at = $ecAt; message = $ecMsg }
                $ecBytes += $ecSz
            }
        }
        if ($ecOut.Count -gt 0) {
            $ecBody = @{ rustdeskId = $id; agentSecret = $state.agentSecret; events = $ecOut } | ConvertTo-Json -Compress -Depth 4
            Invoke-RestMethod -Uri ('https://' + $state.host + '/api/v1/enrollment/event-collect') -Method Post -Body ([Text.Encoding]::UTF8.GetBytes($ecBody)) -ContentType 'application/json; charset=utf-8' -UseBasicParsing -TimeoutSec 20 -ErrorAction Stop | Out-Null
        }
    } catch { $ecBody = $null; $ecOut = @() }
}
# ---- End of event log collection`;

/**
 * 0.321 (mon.event-log-redaction-monitor-fetch, §337; the owner's decision of
 * 2026-12-29): the same Protect-Rem0teEventText, taken from the collection
 * block above (so from redact.ts's one table), defined in the heartbeat
 * before the Event logs tab's fetch (Get-Rem0teEventLog) and the event
 * monitor use it on Security log text. The collection block defines it again,
 * identically.
 */
export const EVENT_REDACT_FUNCTION = (() => {
  const a = EVENT_COLLECT_BLOCK.indexOf('function Protect-Rem0teEventText(');
  return EVENT_COLLECT_BLOCK.slice(a, EVENT_COLLECT_BLOCK.indexOf('\n}\n', a) + 2);
})();

export function buildLegacyWindowsScript(o: LegacyScriptOptions): string {
  const hostVal = assertSafe(o.host ?? '', HOSTNAME_RE, 'Server relay host');
  const keyVal = assertSafe(o.key ?? '', BASE64_RE, 'Server public key');
  const claimToken = assertSafe(o.enrollToken ?? '', HEX_TOKEN_RE, 'Enrollment token');
  const version = VERSION_RE.test(o.version) ? o.version : o.fallbackVersion;
  const shaVal = /^[0-9a-f]{64}$/.test(o.clientSha256 ?? '') ? o.clientSha256! : '';
  const nonceVal = /^[A-Za-z0-9_-]{16,64}$/.test(o.updateNonce ?? '') ? o.updateNonce! : '';
  const agentVersion = VERSION_RE.test(o.agentVersion) ? o.agentVersion : 'unknown';
  const traySha = /^[0-9a-f]{64}$/.test(o.traySha256 ?? '') ? o.traySha256! : '';
  // Argument for `rustdesk.exe --config`. Plain text on purpose: RustDesk
  // parses only a string containing `host=` (or a reversed-base64 licence),
  // so the plain base64 this used to send was silently ignored and an
  // existing install kept its old key. Trailing comma for the same reason as
  // the filename below.
  const configArg = `host=${hostVal},key=${keyVal},api=,relay=${hostVal},`;
  const host = o.host;
  const v: Variant = {
    paramBlock: '',
    constants: `# ── Constants (server-side embedded) ────────────────────────────────────────
$REM0TE_HOST   = '${hostVal}'
$REM0TE_KEY    = '${keyVal}'
$REM0TE_CONFIG = '${configArg}'
$CLAIM_TOKEN   = '${claimToken}'
$VERSION       = '${version}'
# SHA-256 GitHub published for this client build; empty if the server could
# not reach GitHub, in which case the Authenticode signature is required.
$RD_SHA256     = '${shaVal}'
# The Rem0te platform version that generated this installer. Reported on every
# heartbeat so the console can tell an agent too old to collect anything from a
# machine that simply has not been asked yet.
$AGENT_VERSION = '${agentVersion}'
# Nonce of the staged update this install is for, or empty. Echoed on every
# heartbeat so the server can verify which install actually ran.
$UPDATE_NONCE  = '${nonceVal}'
# Where the RustDesk build comes from. Legacy: downloaded here and checked
# against the digest above. Signed: verified by rem0te-agent before this runs.
$RD_LOCAL      = ''
$UPDATE_CHANNEL = 'legacy'`,
    download: `$dlUrl = "https://github.com/rustdesk/rustdesk/releases/download/$VERSION/rustdesk-$VERSION-x86_64.exe"
Log "Downloading $dlUrl -> $INSTALLER"
try {
    Invoke-WebRequest -Uri $dlUrl -OutFile $INSTALLER -UseBasicParsing
} catch { Fail "ERROR: Download failed: $($_.Exception.Message)" 10 }`,
    updateHook: `try { & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "irm '\$iu' | iex" *>\$null } catch {}`,
    // A standard agent is kept current by the server asking (reinstallAgent);
    // it has nothing of its own to check against.
    selfCheckHook: '# Periodic self-check: signed channel only.',
    // 0.51: the portal answers a standard heartbeat with retireStandard when
    // the signed agent reports from this computer too (two agents), and
    // hands it nothing else. This heartbeat then runs the INSTALLED signed
    // agent's own update — the binary the signed install verified and placed
    // in Program Files\Rem0te, which the signed heartbeat itself runs — and
    // never anything the portal sends. That reinstalls the signed heartbeat
    // over this one. Only if agent-status.json names a signed build, and at
    // most once every 30 minutes, like the update hook above.
    retireHook: `try {
    if (\$resp.data.retireStandard -eq \$true) {
        \$agentExe = Join-Path \$env:ProgramFiles 'Rem0te\\rem0te-agent.exe'
        \$rst = \$null
        try { \$rst = Get-Content -Raw 'C:\\ProgramData\\Rem0te\\agent-status.json' -ErrorAction Stop | ConvertFrom-Json } catch {}
        \$rlast = \$null
        try { if (\$state.lastRetireAttempt) { \$rlast = [DateTime]\$state.lastRetireAttempt } } catch {}
        if (\$rst -and ([string]\$rst.agentSha256 -cmatch '^[0-9a-f]{64}\$') -and (Test-Path -LiteralPath \$agentExe) -and (-not \$rlast -or ((Get-Date) - \$rlast).TotalMinutes -ge 30)) {
            try {
                \$state | Add-Member -NotePropertyName lastRetireAttempt -NotePropertyValue ((Get-Date).ToString('o')) -Force
                \$state | ConvertTo-Json -Compress | Set-Content \$STATE_FILE -Encoding UTF8
            } catch {}
            try { & \$agentExe @('update') *>\$null } catch {}
        }
    }
} catch {}`,
    channelReport: "$body['updateChannel'] = 'legacy'",
    // Approved actions need the signed agent; a legacy machine is never sent one.
    actionHook: '# Approved actions: not on the legacy channel.',
    // 0.288: no agent on the standard channel to hold readings; nothing added.
    metricBufferReport: '',
    metricBufferHold: '',
    metricBufferAck: '',
    // The tray (0.36), standard agent: the same rem0te-tray.exe the signed
    // release carries, downloaded from this portal and installed only if its
    // SHA-256 is the one pinned in this script. That is the trust the standard
    // agent already places in the portal (it runs this script), no more.
    trayInstall: `$TRAY_SHA256 = '${traySha}'
if ($TRAY_SHA256) {
    $trayTmp = "$SETUP_DIR\\rem0te-tray.exe"
    try {
        Invoke-WebRequest -Uri ('https://' + $REM0TE_HOST + '/api/v1/public/install/rem0te-tray.exe') -OutFile $trayTmp -UseBasicParsing -ErrorAction Stop
        $trayGot = (Get-FileHash -Algorithm SHA256 -LiteralPath $trayTmp).Hash.ToLower()
        if ($trayGot -cne $TRAY_SHA256) {
            Log "  The tray download did not match its pinned SHA-256 ($trayGot); not installed." 'ERROR'
        } else {
            New-Item -ItemType Directory -Force -Path $TRAY_DIR | Out-Null
            icacls $TRAY_DIR /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' '*S-1-5-32-545:(OI)(CI)(RX)' *>$null
            # A running tray keeps its file open: move it aside (allowed) and put the new one in place.
            if (Test-Path -LiteralPath $TRAY_EXE) { try { Move-Item -LiteralPath $TRAY_EXE -Destination "$TRAY_EXE.old" -Force -ErrorAction Stop } catch {} }
            Copy-Item -LiteralPath $trayTmp -Destination $TRAY_EXE -Force -ErrorAction Stop
            New-ItemProperty -Path $RUN_KEY -Name 'Rem0teTray' -Value ('"' + $TRAY_EXE + '" --standard') -PropertyType String -Force | Out-Null
            Log "  Tray installed: it starts for each person at their next sign-in."
        }
    } catch { Log "  The tray could not be installed: $($_.Exception.Message)" 'WARN' }
    Remove-Item -LiteralPath $trayTmp -Force -ErrorAction SilentlyContinue
} else {
    Log "  This portal has no tray build (rem0te-tray.exe) to install; skipped." 'WARN'
}`,
    trayReport: `# The tray (0.36): installed. 0.185 (§175): protocol 2, keys per Windows
# account (below); the per-computer key id is no longer reported or paired.
if (Test-Path -LiteralPath $TRAY_EXE) {
    $body['agentTray'] = 2
}`,
    // Pairing (0.185, §175): one key per signed-in Windows account. The SYSTEM
    // heartbeat finds each account with a desktop (the owner of explorer.exe,
    // a local or domain user SID), asks for that account's key with the device
    // secret, and writes it where ONLY that account (and SYSTEM and
    // Administrators) can read it. The portal binds the key to the account, so
    // one user cannot speak as another. Before 0.185 one key per computer sat
    // in tray.json with read access for every local user, and the account was
    // whatever the caller said; that file is removed. A key is renewed weekly.
    trayHook: `try {
    if ($state.agentSecret -and (Test-Path -LiteralPath $TRAY_EXE)) {
        $TRAY_USERS = 'C:\\ProgramData\\Rem0te\\tray\\users'
        New-Item -ItemType Directory -Force -Path $TRAY_USERS | Out-Null
        icacls $TRAY_USERS /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' *>$null
        Remove-Item -LiteralPath $TRAY_JSON -Force -ErrorAction SilentlyContinue
        $traySids = @{}
        foreach ($tp in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue)) {
            try {
                $to = Invoke-CimMethod -InputObject $tp -MethodName GetOwnerSid -ErrorAction Stop
                if ([string]$to.Sid -cmatch '^S-1-5-21(-[0-9]{1,10}){4}$') { $traySids[[string]$to.Sid] = $true }
            } catch {}
        }
        $trayWeek = (Get-Date).ToUniversalTime().AddDays(-7)
        foreach ($tsid in @($traySids.Keys | Sort-Object | Select-Object -First 20)) {
            $uf = $TRAY_USERS + '\\' + $tsid + '.json'
            if ((Test-Path -LiteralPath $uf) -and ((Get-Item -LiteralPath $uf).LastWriteTimeUtc -gt $trayWeek)) { continue }
            try {
                $tacct = ([System.Security.Principal.SecurityIdentifier]$tsid).Translate([System.Security.Principal.NTAccount]).Value
                $pb = @{ rustdeskId = $id; agentSecret = $state.agentSecret; localUser = [string]$tacct } | ConvertTo-Json -Compress
                $pr = Invoke-RestMethod -Uri ('https://' + $state.host + '/api/v1/tray/pair') -Method Post -Body $pb -ContentType 'application/json' -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
                $tk = [string]$pr.data.trayKey
                if ($tk -cmatch '^tk_[a-z0-9]{24}[.][A-Za-z0-9_-]{43}$') {
                    # Written beside it under the folder's SYSTEM-only ACL, given
                    # its owner's read access, then moved into place.
                    $tmp = $uf + '.new'
                    (@{ portal = [string]$state.host; trayKey = $tk; keyId = [string]$pr.data.keyId } | ConvertTo-Json -Compress) | Set-Content -LiteralPath $tmp -Encoding ASCII
                    icacls $tmp /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' ('*' + $tsid + ':(R)') *>$null
                    if ($LASTEXITCODE -eq 0) { Move-Item -LiteralPath $tmp -Destination $uf -Force -ErrorAction Stop }
                    else { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
                }
            } catch {}
        }
    }
} catch {}`,
  };
  return assertSnapshotBlockSafe(template(v, host));
}

// The signed variant. agentVersion is the release it is built for; it is a
// literal because this file is signed per release.
export function buildSignedWindowsScript(agentVersion: string): string {
  if (!VERSION_RE.test(agentVersion)) throw new Error('invalid agent version');
  const v: Variant = {
    paramBlock: `# Signed build: run by rem0te-agent.exe with a parameters file it wrote after
# verifying the RustDesk build. Never fetched or run by anything else.
param([Parameter(Mandatory = $true)][string]$ParamsFile)

`,
    constants: `# ── Parameters (written by the signed agent; validated again here) ──────────
function Need([string]$name, $value, [string]$pattern) {
    $s = [string]$value
    if ($s -cnotmatch $pattern) { Write-Host "ERROR: install parameter '$name' is invalid."; exit 64 }
    return $s
}
try { $P = Get-Content -Raw -LiteralPath $ParamsFile -ErrorAction Stop | ConvertFrom-Json } catch { Write-Host 'ERROR: install parameters are unreadable.'; exit 64 }
if ([string]$P.schema -cne 'rem0te-install-params/1') { Write-Host 'ERROR: unknown install parameter schema.'; exit 64 }
$REM0TE_HOST   = Need 'host' $P.host '^[a-zA-Z0-9._-]{1,253}$'
$REM0TE_KEY    = Need 'key' $P.key '^[A-Za-z0-9+/]{16,512}={0,2}$'
$REM0TE_CONFIG = "host=$REM0TE_HOST,key=$REM0TE_KEY,api=,relay=$REM0TE_HOST,"
$CLAIM_TOKEN   = ''
if ($P.claimToken) { $CLAIM_TOKEN = Need 'claimToken' $P.claimToken '^[A-Fa-f0-9]{16,128}$' }
$VERSION       = Need 'rustdeskVersion' $P.rustdeskVersion '^[0-9]+(\\.[0-9]+){1,3}$'
# Digest from signed metadata, checked again below against the file on disk.
$RD_SHA256     = Need 'rustdeskSha256' $P.rustdeskSha256 '^[0-9a-f]{64}$'
# Verified by rem0te-agent into the locked staging directory.
$RD_LOCAL      = Need 'rustdeskExe' $P.rustdeskExe '^[A-Za-z]:\\\\[A-Za-z0-9 ._\\\\()-]{1,240}\\.exe$'
$AGENT_VERSION = '${agentVersion}'
$UPDATE_NONCE  = ''
if ($P.updateNonce) { $UPDATE_NONCE = Need 'updateNonce' $P.updateNonce '^[A-Za-z0-9_-]{16,64}$' }
$UPDATE_CHANNEL = 'signed'`,
    download: `Log "Using the RustDesk build rem0te-agent verified against signed metadata: $RD_LOCAL"
try {
    Copy-Item -LiteralPath $RD_LOCAL -Destination $INSTALLER -Force -ErrorAction Stop
} catch { Fail "ERROR: The verified RustDesk build is missing: $($_.Exception.Message)" 10 }`,
    // The portal can ask for an update (and name a staged job); what runs is
    // whatever the signed agent verifies, or nothing.
    updateHook: `$agentExe = Join-Path $env:ProgramFiles 'Rem0te\\rem0te-agent.exe'
            $aargs = @('update')
            if ($upd.nonce -and ([string]$upd.nonce -match '^[A-Za-z0-9_-]{16,64}$')) { $aargs += @('--nonce', [string]$upd.nonce) }
            if (Test-Path -LiteralPath $agentExe) { try { & $agentExe @aargs *>$null } catch {} }`,
    // 0.36: about once a day (20 h plus up to 8 h of jitter, so a fleet does
    // not check at the same minute), and only on a heartbeat where the portal
    // says this computer may (agentSelfCheck: not opted out, inside its
    // policy's window, no updates pause, no rollout, no session). What runs is
    // the same \`rem0te-agent.exe update\`, which refuses under the signed
    // pause and installs only what the signed repository lists. The first
    // sighting only schedules; a due time more than two days out (a clock
    // that jumped) is rescheduled, never acted on. It takes effect once a
    // signed release built from this template is published.
    retireHook: '# Handing over to the signed agent: standard channel only.',
    selfCheckHook: `try {
    $agentExe = Join-Path $env:ProgramFiles 'Rem0te\\rem0te-agent.exe'
    if ($resp.data.agentSelfCheck -eq $true -and (Test-Path -LiteralPath $agentExe)) {
        $scFile = 'C:\\ProgramData\\Rem0te\\update-check.next'
        $nowU = (Get-Date).ToUniversalTime()
        $due = $null
        try { $due = ([DateTime]::Parse(([string](Get-Content -Raw -LiteralPath $scFile -ErrorAction Stop)).Trim())).ToUniversalTime() } catch {}
        if (-not $due -or $nowU -ge $due -or $due -gt $nowU.AddDays(2)) {
            $next = $nowU.AddMinutes(1200 + (Get-Random -Minimum 0 -Maximum 480))
            Set-Content -LiteralPath $scFile -Value $next.ToString('o') -Encoding ASCII
            # Not twice in one check-in: a flag above may already have run it.
            if ($due -and $nowU -ge $due -and -not ($upd -and $upd.targetVersion)) { try { & $agentExe @('update') *>$null } catch {} }
        }
    }
} catch {}`,
    channelReport: `$body['updateChannel'] = 'signed'
try {
    $ast = Get-Content -Raw 'C:\\ProgramData\\Rem0te\\agent-status.json' -ErrorAction Stop | ConvertFrom-Json
    if ([int]$ast.trustRootVersion -gt 0) { $body['trustRootVersion'] = [int]$ast.trustRootVersion }
    if ([int]$ast.targetsVersion -gt 0) { $body['targetsVersion'] = [int]$ast.targetsVersion }
    # Approved actions (0.26): which catalog actions this signed build runs,
    # and which build it is - the portal offers nothing an agent does not list.
    if ([string]$ast.agentSha256 -cmatch '^[0-9a-f]{64}$') { $body['agentSha256'] = [string]$ast.agentSha256 }
    $acts = @(@($ast.actions) | Where-Object { [string]$_ -cmatch '^[a-z0-9.]{3,64}@[0-9]{1,4}$' } | Select-Object -First 32 | ForEach-Object { [string]$_ })
    if ($acts.Count -gt 0) { $body['agentActions'] = $acts }
    # Chat (0.34): the chat protocol this signed build speaks (2: the tray, 0.36).
    if ([int]$ast.chat -ge 1 -and [int]$ast.chat -le 99) { $body['agentChat'] = [int]$ast.chat }
    # The tray (0.36): the tray protocol this signed build speaks.
    if ([int]$ast.tray -ge 1 -and [int]$ast.tray -le 99) { $body['agentTray'] = [int]$ast.tray }
    # The enrolment identity (0.215, §210): this signed build names itself in
    # plans by the identity heartbeat.dat keeps across a secret rotation.
    if ([int]$ast.enrolmentIdentity -ge 1 -and [int]$ast.enrolmentIdentity -le 99) { $body['agentEnrolmentIdentity'] = [int]$ast.enrolmentIdentity }
} catch {}
# Results the agent wrote for approved actions, until the portal acknowledges them,
# oldest first (0.288): in the order their jobs finished.
$ACT_RESULTS = 'C:\\ProgramData\\Rem0te\\actions\\results'
try {
    $ars = @()
    $arBytes = 0
    foreach ($rf in @(Get-ChildItem -LiteralPath $ACT_RESULTS -Filter '*.json' -File -ErrorAction Stop | Sort-Object LastWriteTimeUtc, Name | Select-Object -First 10)) {
        if ($rf.BaseName -cnotmatch '^[0-9a-f]{32}$') { continue }
        # A script run's result carries up to ~180 KB of output (0.34): keep
        # the heartbeat under the portal's 1 MB body limit; the rest go next time.
        if ($ars.Count -gt 0 -and ($arBytes + $rf.Length) -gt 600000) { break }
        $arBytes += $rf.Length
        try { $ars += (Get-Content -Raw -LiteralPath $rf.FullName -ErrorAction Stop | ConvertFrom-Json) } catch {}
    }
    if ($ars.Count -gt 0) { $body['actionResults'] = $ars }
} catch {}
# Patch posture (0.27): the agent's last read-only patch-scan, sent until the
# portal acknowledges that scan.
$PATCH_DIR = 'C:\\ProgramData\\Rem0te\\patch'
$POSTURE_ACK = Join-Path $PATCH_DIR 'posture.acked'
try {
    $pf = Join-Path $PATCH_DIR 'posture.json'
    if (Test-Path -LiteralPath $pf) {
        $pj = Get-Content -Raw -LiteralPath $pf -ErrorAction Stop
        if ($pj.Length -le 600000) {
            $po = $pj | ConvertFrom-Json
            $acked = ''
            try { $acked = ([string](Get-Content -Raw -LiteralPath $POSTURE_ACK -ErrorAction Stop)).Trim() } catch {}
            if ([string]$po.scannedAt -and ($acked -cne [string]$po.scannedAt)) { $body['patchPosture'] = $po }
        }
    }
} catch {}
# RustDesk preflight (0.69): the agent's last read-only Managed Secure Access
# readiness check, sent until the portal acknowledges that check.
$MSA_DIR = 'C:\\ProgramData\\Rem0te\\msa'
$PREFLIGHT_ACK = Join-Path $MSA_DIR 'preflight.acked'
try {
    $mf = Join-Path $MSA_DIR 'preflight.json'
    if (Test-Path -LiteralPath $mf) {
        $mj = Get-Content -Raw -LiteralPath $mf -ErrorAction Stop
        if ($mj.Length -le 8000) {
            $mo = $mj | ConvertFrom-Json
            $macked = ''
            try { $macked = ([string](Get-Content -Raw -LiteralPath $PREFLIGHT_ACK -ErrorAction Stop)).Trim() } catch {}
            if ([string]$mo.checkedAt -and ($macked -cne [string]$mo.checkedAt)) { $body['rustdeskPreflight'] = $mo }
        }
    }
} catch {}`,
    // Each delivered envelope is handed to the signed agent, which verifies
    // the signature against keys from the signed update chain, the target, the
    // window, the approvals and its own journal before anything runs. The
    // portal's word is not consulted; an envelope is data, never code.
    actionHook: `try {
    foreach ($ack in @($resp.data.actionAcks)) {
        $aj = [string]$ack
        if ($aj -cmatch '^[0-9a-f]{32}$') { Remove-Item -LiteralPath (Join-Path $ACT_RESULTS "$aj.json") -Force -ErrorAction SilentlyContinue }
    }
} catch {}
try {
    $agentExe = Join-Path $env:ProgramFiles 'Rem0te\\rem0te-agent.exe'
    $inbox = 'C:\\ProgramData\\Rem0te\\actions\\inbox'
    foreach ($aj in @($resp.data.actions | Select-Object -First 3)) {
        $jid = [string]$aj.jobId
        if ($jid -cnotmatch '^[0-9a-f]{32}$' -or -not $aj.envelope) { continue }
        if (-not (Test-Path -LiteralPath $agentExe)) { break }
        if (-not (Test-Path -LiteralPath $inbox)) { New-Item -ItemType Directory -Force -Path $inbox | Out-Null }
        $ef = Join-Path $inbox "$jid.json"
        # ASCII: every envelope field is base64 or an identifier, and Windows
        # PowerShell 5 would otherwise prefix a BOM.
        ($aj.envelope | ConvertTo-Json -Compress -Depth 4) | Set-Content -LiteralPath $ef -Encoding ASCII
        $aargs = @('action', '--job', $jid, '--envelope', $ef)
        # A script run (0.34) comes with the script, base64. The agent hashes
        # the decoded bytes and refuses them unless they are the signed SHA-256.
        $sc = ''
        if ($aj.PSObject.Properties['script'] -and $aj.script -and $aj.script.PSObject.Properties['content']) { $sc = [string]$aj.script.content }
        if ($sc -and $sc.Length -le 100000 -and $sc -cmatch '^[A-Za-z0-9+/]+={0,2}$') {
            $sf = Join-Path $inbox "$jid.script"
            Set-Content -LiteralPath $sf -Value $sc -Encoding ASCII -NoNewline
            $aargs += @('--script', $sf)
        }
        # Detached (0.27): an update install outlives many heartbeats. The
        # agent reads the envelope, removes it from the inbox, and holds a lock
        # for the job while it runs; a re-delivery finds the lock and leaves.
        try { Start-Process -FilePath $agentExe -ArgumentList $aargs -WindowStyle Hidden } catch {}
    }
} catch {}
try {
    $pa = [string]$resp.data.patchPostureAck
    if ($pa -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,18}Z$') { Set-Content -LiteralPath $POSTURE_ACK -Value $pa -Encoding ASCII }
} catch {}
try {
    # The portal can ask for a read-only scan; at most one start every 30 minutes.
    if ($resp.data.patchScan -eq $true -and (Test-Path -LiteralPath $agentExe)) {
        if (-not (Test-Path -LiteralPath $PATCH_DIR)) { New-Item -ItemType Directory -Force -Path $PATCH_DIR | Out-Null }
        $stamp = Join-Path $PATCH_DIR 'scan.started'
        $last = $null
        try { $last = (Get-Item -LiteralPath $stamp -ErrorAction Stop).LastWriteTimeUtc } catch {}
        if (-not $last -or ((Get-Date).ToUniversalTime() - $last).TotalMinutes -ge 30) {
            Set-Content -LiteralPath $stamp -Value '' -Encoding ASCII
            Start-Process -FilePath $agentExe -ArgumentList @('patch-scan') -WindowStyle Hidden
        }
    }
} catch {}
try {
    $ma = [string]$resp.data.rustdeskPreflightAck
    if ($ma -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$') { Set-Content -LiteralPath $PREFLIGHT_ACK -Value $ma -Encoding ASCII }
} catch {}
try {
    # The RustDesk preflight (0.69): read-only, started at most every 30
    # minutes; the agent itself runs it at most every 6 hours, or when the
    # installed rustdesk.exe changed.
    if (Test-Path -LiteralPath $agentExe) {
        if (-not (Test-Path -LiteralPath $MSA_DIR)) { New-Item -ItemType Directory -Force -Path $MSA_DIR | Out-Null }
        $mstamp = Join-Path $MSA_DIR 'preflight.started'
        $mlast = $null
        try { $mlast = (Get-Item -LiteralPath $mstamp -ErrorAction Stop).LastWriteTimeUtc } catch {}
        if (-not $mlast -or ((Get-Date).ToUniversalTime() - $mlast).TotalMinutes -ge 30) {
            Set-Content -LiteralPath $mstamp -Value '' -Encoding ASCII
            Start-Process -FilePath $agentExe -ArgumentList @('rustdesk-preflight') -WindowStyle Hidden
        }
    }
} catch {}
try {
    # Managed Secure Access (0.72): the grant poller runs only when the portal
    # says msaPoll (MSA_GRANTS on AND a Platform Admin moved this computer
    # into Managed). Never otherwise. A second start while one runs leaves at
    # once (it holds a lock).
    if ($resp.data.msaPoll -eq $true -and (Test-Path -LiteralPath $agentExe)) {
        Start-Process -FilePath $agentExe -ArgumentList @('msa-poller') -WindowStyle Hidden
    }
} catch {}
try {
    # The remote worker (0.77): the background terminal. Started only when
    # the portal says remotePoll (a terminal is waiting on this computer);
    # it polls the portal outbound, listens on nothing, and exits when idle.
    # A second start while one runs leaves at once (it holds a lock).
    if ($resp.data.remotePoll -eq $true -and (Test-Path -LiteralPath $agentExe)) {
        Start-Process -FilePath $agentExe -ArgumentList @('remote-worker') -WindowStyle Hidden
    }
} catch {}`,
    // The tray (0.36): the signed agent installs rem0te-tray.exe itself (a
    // signed target, verified like the agent), and its tray host starts it in
    // each signed-in session. The standard agent's Run entry is removed so a
    // migrated computer does not run two.
    trayInstall: `try { Remove-ItemProperty -Path $RUN_KEY -Name 'Rem0teTray' -ErrorAction SilentlyContinue } catch {}
Log "  Tray: started by the signed agent in each signed-in session."`,
    trayReport: '# The tray (0.36): reported from agent-status.json above.',
    // 0.288 (agent.offline-metric-buffer, §295): the readings this computer
    // kept while it could not reach the portal (internal/metricbuf), oldest
    // first, with its clock now; the portal corrects and clamps their times.
    // Only when the buffer file exists, so a computer that never went offline
    // starts no process for it.
    metricBufferReport: `
# Offline metric buffer (0.288): readings kept while the portal could not be
# reached go with this beat; this beat's own reading is kept if it fails.
$MB_EXE = Join-Path $env:ProgramFiles 'Rem0te\\rem0te-agent.exe'
$MB_ARGS = @('metric-buffer', 'push')
foreach ($mk in @(@('cpuLoadPercent', '-cpu'), @('memoryTotalMb', '-mem-total'), @('memoryFreeMb', '-mem-free'), @('systemDiskTotalMb', '-disk-total'), @('systemDiskFreeMb', '-disk-free'))) {
    if ($body.ContainsKey($mk[0])) { $MB_ARGS += @($mk[1], [string][int]$body[$mk[0]]) }
}
try {
    if ((Test-Path -LiteralPath 'C:\\ProgramData\\Rem0te\\metric-buffer.json') -and (Test-Path -LiteralPath $MB_EXE)) {
        $mbo = (& $MB_EXE @('metric-buffer', 'pending') 2>$null | Out-String) | ConvertFrom-Json
        if ($mbo -and ([string]$mbo.sentAt) -and @($mbo.samples).Count -gt 0) { $body['bufferedMetrics'] = $mbo }
    }
} catch { Write-Verbose 'Metric buffer report unavailable.' }`,
    metricBufferHold: "try { if ($MB_ARGS.Count -gt 2 -and (Test-Path -LiteralPath $MB_EXE)) { & $MB_EXE $MB_ARGS *>$null } } catch { Write-Verbose 'Metric buffer storage unavailable.' }; ",
    metricBufferAck: `
try {
    $mack = [string]$resp.data.metricsAck
    if (($mack -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$') -and (Test-Path -LiteralPath $MB_EXE)) { & $MB_EXE @('metric-buffer', 'ack', '-through', $mack) *>$null }
} catch { Write-Verbose 'Metric buffer acknowledgement unavailable.' }`,
    // Every beat: start the tray host (SYSTEM). It replaces the 0.34 chat host
    // and chat window: it starts the tray in each session, speaks for it with
    // the device secret, and runs the elevated self-help tools. A second start
    // while one runs leaves at once (it holds a lock).
    trayHook: `try {
    if ([int]$ast.tray -ge 1 -and (Test-Path -LiteralPath $agentExe)) {
        Start-Process -FilePath $agentExe -ArgumentList @('tray-host') -WindowStyle Hidden
    }
} catch {}`,
  };
  return assertSnapshotBlockSafe(template(v, 'set by the signed agent'));
}

function template(v: Variant, host: string | null): string {
  return assertPaletteBlockSafe(templateText(v, host));
}

// 0.201.0 (§198): every served script also passes the device-secret rotation guard.
function templateText(v: Variant, host: string | null): string {
  return assertSecretRotationBlockSafe(templateBody(v, host));
}

// 0.311 (§315): every served script also passes the program-signer guard.
function templateBody(v: Variant, host: string | null): string {
  return assertUserPrintersBlockSafe(assertProgramSignersBlockSafe(templateSource(v, host)));
}

function templateSource(v: Variant, host: string | null): string {
  return `# Rem0te Managed Agent — Windows installer
# Server: ${host ?? 'NOT CONFIGURED'}
# Safe to re-run; existing installs will be reconfigured, not duplicated.

${v.paramBlock}$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

${v.constants}

$RDEXE = 'C:\\Program Files\\RustDesk\\rustdesk.exe'
$LOGDIR = 'C:\\ProgramData\\Rem0te\\Logs'
$LOG = "$LOGDIR\\install.log"
$STATEDIR = 'C:\\ProgramData\\Rem0te'
# Under the locked-down state directory, not $env:TEMP: on the SYSTEM reinstall
# path that is C:\\Windows\\Temp, where any local user can plant a file at
# the name the client is about to be downloaded to and executed from.
$SETUP_DIR = "$STATEDIR\\setup"

# ── Helpers ─────────────────────────────────────────────────────────────────
function Log([string]$msg, [string]$level = 'INFO') {
    try { if (-not (Test-Path $LOGDIR)) { New-Item -ItemType Directory -Force -Path $LOGDIR | Out-Null } } catch {}
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line = "[$ts] [$level] $msg"
    try { Add-Content -Path $LOG -Value $line -ErrorAction SilentlyContinue } catch {}
    switch ($level) {
        'ERROR' { Write-Host $msg -ForegroundColor Red }
        'WARN'  { Write-Host $msg -ForegroundColor Yellow }
        'OK'    { Write-Host $msg -ForegroundColor Green }
        default { Write-Host $msg }
    }
}
function Step([int]$n, [int]$total, [string]$msg) { Log ("[$n/$total] " + $msg) }
function Fail([string]$msg, [int]$code = 1) {
    Log $msg 'ERROR'
    Log "Install log: $LOG" 'ERROR'
    exit $code
}
function IsInteractive { return [Environment]::UserInteractive -and $Host.Name -notmatch 'ServerRemoteHost' }
function TestAdmin {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Stop-Rustdesk {
    & sc.exe stop RustDesk 2>$null | Out-Null
    & taskkill /F /IM rustdesk.exe /T 2>$null | Out-Null
    Start-Sleep -Seconds 2
}

# Make the RustDesk service exist and run '"<exe>" --service', whatever an
# interrupted or older install left behind (a missing service, or the
# installer's one-shot '--import-config' form). Uses CIM/New-Service rather
# than sc.exe: Windows PowerShell mangles the embedded quotes binPath= needs.
function Repair-RdService {
    $svc = Get-CimInstance Win32_Service -Filter "Name='RustDesk'" -ErrorAction SilentlyContinue
    $want = '"' + $RDEXE + '" --service'
    if (-not $svc) {
        try {
            New-Service -Name 'RustDesk' -BinaryPathName $want -DisplayName 'RustDesk Service' -StartupType Automatic -ErrorAction Stop | Out-Null
            Log "  Created RustDesk service: $want" 'WARN'
        } catch { Log "  Could not create RustDesk service: $($_.Exception.Message)" 'WARN' }
        return
    }
    if ($svc.PathName -notmatch '--service') {
        $r = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $want; StartMode = 'Automatic' }
        Log ("  RustDesk service was '" + $svc.PathName + "'; reset to --service (result " + $r.ReturnValue + ")") 'WARN'
    }
}

Write-Host ''
Write-Host '  Rem0te Managed Agent' -ForegroundColor Cyan
Write-Host ''

if (-not (TestAdmin)) { Write-Host 'ERROR: Run this script as Administrator.' -ForegroundColor Red; exit 2 }

# ── Lock down the state directory before anything is written to it ─────────
# A SYSTEM scheduled task runs heartbeat.ps1 from here every three minutes, and
# the agent secret lives here. ProgramData is writable by every local user, and
# New-Item -Force on a directory that already exists changes nothing — so a
# standard user who created C:\\ProgramData\\Rem0te (or a heartbeat.ps1 inside
# it) first stayed its owner, kept write access, and ran code as SYSTEM within
# three minutes. Every write below also has to land in a directory the user
# cannot redirect, so a junction in place of the directory is removed first.
# Identities are SIDs, not names: 'Administrators' is localised.
$trusted = @('S-1-5-18', 'S-1-5-32-544')
function OwnerSid($path) {
    try { return (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { return '' }
}
$sd = Get-Item -LiteralPath $STATEDIR -Force -ErrorAction SilentlyContinue
if ($sd -and ($sd.Attributes -band [IO.FileAttributes]::ReparsePoint)) { [IO.Directory]::Delete($STATEDIR); $sd = $null }
# Note what a non-administrator could have planted BEFORE taking ownership,
# which erases the evidence: anything owned by someone other than SYSTEM or
# Administrators, and any link. What a previous install wrote (the agent
# secret in heartbeat.dat among it) is owned by SYSTEM or Administrators and
# survives, so a re-run keeps the machine's identity.
$planted = @()
if ($sd) {
    $planted = @(Get-ChildItem -LiteralPath $STATEDIR -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
        ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ($_.PSObject.Properties['LinkType'] -and $_.LinkType) -or
        ($trusted -notcontains (OwnerSid $_.FullName))
    } | ForEach-Object { $_.FullName })
    if ($trusted -notcontains (OwnerSid $STATEDIR)) { $planted += '*' }
}
# Read the device secret a previous install left BEFORE the cleanup below can
# remove it. Every install before 0.18.22 created this directory as the user
# who ran it, so on the first re-run after that release the whole directory
# counted as planted and heartbeat.dat went with it: the installer made a new
# secret, the server held the old one, and the machine was locked out for
# good. That is how "Update" took machines offline.
#
# Whose file it is only matters when this run carries a claim token, because a
# claim binds whatever secret is sent — and a secret a non-administrator wrote
# is one they know. Without a token nothing is bound: the server compares the
# secret with the one it already holds, so a planted value can only fail.
#
# Read only AFTER the lockdown below, though, never before it: 0.18.22 through
# 0.19.1 left every existing file in this directory with an empty DACL (see the
# lockdown), so on a machine any of those installers ever ran on, heartbeat.dat
# is unreadable until it is repaired - and a read that fails makes a new secret.
# Reading after takeown is still safe: $planted was decided above, before
# ownership changed hands, and nothing is deleted until the cleanup further on.
if (-not (Test-Path -LiteralPath $STATEDIR)) { New-Item -ItemType Directory -Path $STATEDIR | Out-Null }
& takeown.exe /F $STATEDIR /R /A /D Y *>$null
# The directory, and only the directory, gets the inheritable grant; everything
# beneath it is then reset to inherit exactly that. Applying the grant with /T
# instead, as 0.18.22 through 0.19.1 did, reaches files too - and on a file
# icacls removes the inherited entries and then REFUSES the (OI)(CI) grant as
# an invalid parameter, leaving an empty DACL that denies everyone, SYSTEM
# included. Hidden behind *>$null, that broke every Windows machine the
# installer ever re-ran on: heartbeat.ps1 could no longer be read by the task
# that runs it (Last Result 1, no heartbeat at all), heartbeat.dat could not be
# read for the old secret or rewritten with the new one, and the only thing
# left talking to the server was the enrolment retry task, which deletes
# itself on its first success. The reset below also repairs a machine in that
# state: takeown above made Administrators the owner, and an owner may always
# rewrite a DACL.
& icacls.exe $STATEDIR /reset /C /Q *>$null
& icacls.exe $STATEDIR /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /C /Q *>$null
if (Get-ChildItem -LiteralPath $STATEDIR -Force -ErrorAction SilentlyContinue) {
    # /L: act on a link itself, never its target. A link here was planted, and
    # is removed by the cleanup below; until then it must not redirect an ACL
    # change onto something outside this directory.
    & icacls.exe "$STATEDIR\\*" /reset /T /L /C /Q *>$null
}
$acl = Get-Acl -LiteralPath $STATEDIR
$foreign = @($acl.Access | Where-Object {
    $sid = try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' }
    $_.AccessControlType -eq 'Allow' -and $trusted -notcontains $sid
})
if ($trusted -notcontains (OwnerSid $STATEDIR) -or $foreign.Count -gt 0) {
    Write-Host "ERROR: $STATEDIR could not be restricted to SYSTEM and Administrators. Refusing to continue." -ForegroundColor Red
    exit 3
}
# Prove the lockdown left every file usable, rather than trusting icacls -
# whose failures are invisible here - to have done so. A file nobody can open
# is a machine that silently stops reporting.
function Test-Readable($path) {
    try { [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite').Dispose(); return $true } catch { return $false }
}
$locked = @(Get-ChildItem -LiteralPath $STATEDIR -Recurse -Force -File -ErrorAction SilentlyContinue |
    Where-Object { -not (Test-Readable $_.FullName) } | ForEach-Object { $_.FullName })
if ($locked.Count -gt 0) {
    Write-Host "ERROR: These files under $STATEDIR could not be repaired and nothing can read them: $($locked -join ', '). Refusing to continue." -ForegroundColor Red
    exit 3
}
$PRIOR_SECRET = ''
# 0.201.0 (§198): a device-secret rotation the heartbeat started and has not
# heard the end of. Kept beside the secret, as the heartbeat keeps it, so the
# next heartbeat can still finish it: dropping it could lose the secret the
# server has already switched to. Never with a claim token (the claim binds
# the current secret, and the server forgets the proposal).
$PRIOR_PENDING = ''
# 0.215 (§210): the enrolment identity a rotation carried over. Kept only with
# the same secret (a re-run on the same enrolment); a new secret is a new
# enrolment, so it is dropped and the identity is the new secret's digest.
$PRIOR_ENROLMENT = ''
try {
    $hbPrior = Get-Item -LiteralPath (Join-Path $STATEDIR 'heartbeat.dat') -Force -ErrorAction Stop
    $hbUntrusted = ($planted -contains '*') -or ($planted -contains $hbPrior.FullName)
    if (-not ($hbPrior.Attributes -band [IO.FileAttributes]::ReparsePoint) -and (-not $hbUntrusted -or -not $CLAIM_TOKEN)) {
        $hbPriorState = Get-Content -LiteralPath $hbPrior.FullName -Raw -ErrorAction Stop | ConvertFrom-Json
        $c = [string]$hbPriorState.agentSecret
        if ($c -match '^[A-Za-z0-9_-]{20,128}$') { $PRIOR_SECRET = $c }
        $c = [string]$hbPriorState.pendingAgentSecret
        if ($PRIOR_SECRET -and -not $CLAIM_TOKEN -and -not $hbUntrusted -and $c -cmatch '^[A-Za-z0-9_-]{32,128}$') { $PRIOR_PENDING = $c }
        $c = [string]$hbPriorState.enrolmentSecretSha256
        if ($PRIOR_SECRET -and -not $hbUntrusted -and $c -cmatch '^[0-9a-f]{64}$') { $PRIOR_ENROLMENT = $c }
        $hbPriorState = $null
    }
} catch {}
# A directory someone else created may hold anything, so none of it is kept.
# Otherwise only the planted items go. Removing a link removes the link, not
# what it points at. The scripts are rewritten below whatever happens here.
if ($planted -contains '*') {
    Get-ChildItem -LiteralPath $STATEDIR -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
} else {
    foreach ($p in $planted) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue }
}
# setup\\signed is rem0te-agent's locked staging directory: it holds this
# script, its parameters and the RustDesk build the agent has just verified,
# so it is never cleared here. Until 0.37.3 the whole of setup went, the
# verified build with it, and every migration to the signed agent failed at
# step 1 ("The verified RustDesk build is missing"). A link or foreign-owned
# item there is in $planted and has already gone.
# heartbeat.ps1 is left too: it is rewritten below, and until then it is what
# keeps this machine reporting. Deleting it first meant a run that stopped
# before the rewrite left the heartbeat task running a missing file - silent
# for good, with nothing on the server to say why.
Get-ChildItem -LiteralPath $SETUP_DIR -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -ne 'signed' } |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

Log "Rem0te installer starting. server=$REM0TE_HOST version=$VERSION claim=$($CLAIM_TOKEN.Length -gt 0)"

# ── [1/6] Download ─────────────────────────────────────────────────────────
Step 1 6 'Preparing installer...'
try { New-Item -ItemType Directory -Force -Path $SETUP_DIR | Out-Null } catch {}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# The RustDesk MSP-config-in-filename technique: name the setup exe so its own
# filename encodes the server config. On install RustDesk parses its name and
# atomically writes the server config — no TOML shotgun required.
# https://rustdesk.com/docs/en/self-host/rustdesk-server-oss/install/#windows
# The trailing comma keeps the key intact if the name ever gains a suffix
# (Windows' " (1)"): RustDesk splits on commas, so the suffix becomes an empty
# trailing token instead of part of the key, which hbbs would reject.
$installerName = "rustdesk-host=$REM0TE_HOST,key=$REM0TE_KEY,.exe"
# Strip characters that are legal in RustDesk's config but illegal in Windows filenames.
$installerName = ($installerName -replace '[<>:"/\\\\|?*]', '_')
$INSTALLER = Join-Path $SETUP_DIR $installerName
${v.download}

# This file is about to run elevated. Pin it to the digest GitHub published for
# the release, or — when the server could not fetch that — require a valid
# Authenticode signature. Either failing means it is not the RustDesk release.
$actualSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $INSTALLER).Hash.ToLower()
if ($RD_SHA256) {
    if ($actualSha -ne $RD_SHA256) {
        Remove-Item -LiteralPath $INSTALLER -Force -ErrorAction SilentlyContinue
        Fail "ERROR: The downloaded RustDesk client does not match the published checksum (got $actualSha). Nothing was installed." 12
    }
    Log "Client checksum verified ($actualSha)."
} else {
    $sig = Get-AuthenticodeSignature -LiteralPath $INSTALLER
    if ($sig.Status -ne 'Valid') {
        Remove-Item -LiteralPath $INSTALLER -Force -ErrorAction SilentlyContinue
        Fail "ERROR: No published checksum was available and the client's signature is $($sig.Status). Nothing was installed." 12
    }
    Log "Client signature verified ($($sig.SignerCertificate.Subject))."
}

# ── [2/6] Stop existing RustDesk and install ───────────────────────────────
Step 2 6 'Installing remote-support service...'
Stop-Rustdesk
# --silent-install, NOT /S. RustDesk's exe is not an NSIS installer and has
# no /S switch: an unknown argument is ignored, so from v0.4.0 until 0.19.8
# this step never replaced an existing install. The wait below then found the
# OLD rustdesk.exe and carried on, which is why every "update" left endpoints
# on the version they started with. Success is now the installed file's
# version reaching $VERSION, not merely the file existing.
function Get-RdVersion {
    try { return [version]((Get-Item -LiteralPath $RDEXE -ErrorAction Stop).VersionInfo.ProductVersion -replace '[^0-9.].*$', '') } catch { return $null }
}
$want = [version]$VERSION
$before = Get-RdVersion
Log ("Installed RustDesk before: " + $(if ($before) { $before } else { 'none' }) + "; installing $VERSION")
$install = Start-Process -FilePath $INSTALLER -ArgumentList '--silent-install' -PassThru -WindowStyle Hidden
$install.WaitForExit(180000) | Out-Null
# The release exe is a self-extracting wrapper: it can exit before the real
# installer it launched has finished copying files.
#
# Do not stop RustDesk the moment the new file appears. Its installer goes on
# to recreate the service: first pointed at a one-shot '--import-config',
# then deleted and recreated as '--service'. Killing rustdesk.exe in between
# (0.19.8 did, right here) leaves the service as the one-shot import, which
# runs, exits and stays STOPPED — RustDesk offline, and --password below has
# no service to talk to. Wait for the final '--service' form instead.
$waited = 0
while ($waited -lt 180) {
    $now = Get-RdVersion
    $sp = (Get-CimInstance Win32_Service -Filter "Name='RustDesk'" -ErrorAction SilentlyContinue).PathName
    if ($now -and $now -ge $want -and $sp -match '--service') { break }
    Start-Sleep -Seconds 3; $waited += 3
}
Log ("Service command line after install: " + $(if ($sp) { $sp } else { 'no service' }))
if (-not (Test-Path $RDEXE)) { Fail "ERROR: Installation failed — $RDEXE not found after $waited s." 11 }
$after = Get-RdVersion
if ($after -and $after -ge $want) {
    Log "RustDesk $after installed."
} else {
    # Not fatal: configuration below still has to happen, and the console keeps
    # the update staged until the heartbeat reports the target version.
    Log "WARNING: RustDesk is still $after after installing $VERSION; the upgrade did not take." 'WARN'
}
Stop-Rustdesk
try { Remove-Item $INSTALLER -Force -ErrorAction SilentlyContinue } catch {}

# ── [3/6] Apply Rem0te server configuration ────────────────────────────────
Step 3 6 "Configuring server ($REM0TE_HOST)..."
# Stop the service so the CLI writes directly to the config, not via a running-service IPC race.
Stop-Rustdesk

# RustDesk's service stores its data under ServiceProfiles\\LocalService even
# though the service runs as LocalSystem — confirmed from the log path it
# actually writes (…\\ServiceProfiles\\LocalService\\AppData\\Roaming\\RustDesk\\log).
# This previously said \\LocalSystem, which is not a real Windows profile (that
# tree holds LocalService and NetworkService), so the write landed in a
# directory nothing reads. The service therefore ran on a DEFAULT config
# pointing at the public rustdesk.com rendezvous while every check here passed,
# and the machine never contacted our hbbs at all.
$svcDir = 'C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\RustDesk\\config'
$sysDir = 'C:\\Windows\\System32\\config\\systemprofile\\AppData\\Roaming\\RustDesk\\config'

# Wipe any pre-existing RustDesk2.toml that might be pointing at public rustdesk.com
# servers from a prior manual install. We leave RustDesk.toml alone so the assigned
# device id (if any) survives; --config below will populate the new server settings.
$wipeDirs = @($svcDir, $sysDir, "$env:APPDATA\\RustDesk\\config", 'C:\\ProgramData\\RustDesk\\config')
foreach ($d in $wipeDirs) {
    Remove-Item "$d\\RustDesk2.toml" -Force -ErrorAction SilentlyContinue
}

# --config takes a plain 'host=X,key=Y,api=,relay=Z,' string (it ignores any
# other form) and needs elevation, which this script has. A reinstall must not
# inherit a previous install's server or key, so this and the RustDesk2.toml
# writes below both overwrite unconditionally.
& $RDEXE --config $REM0TE_CONFIG *>$null

# RustDesk keeps SEPARATE configs for (a) the LocalSystem service and
# (b) every interactive Windows user's GUI. If we only fix the service the
# desktop GUI keeps displaying "For faster connection, please set up your
# own server" and can even initiate connections against public rustdesk.com
# rendezvous. So: write the authoritative RustDesk2.toml into
#   - service profile (LocalSystem + systemprofile — for the running service)
#   - every real user profile that has AppData
#   - C:\\Users\\Default so any future new user gets the Rem0te config
$toml = @"
rendezvous_server = '$($REM0TE_HOST):21116'
nat_type = 1
serial = 3

[options]
custom-rendezvous-server = '$REM0TE_HOST'
relay-server = '$REM0TE_HOST'
api-server = ''
key = '$REM0TE_KEY'
verification-method = 'use-permanent-password'
${RUSTDESK_PERMISSION_TOML}
"@

$configTargets = New-Object System.Collections.Generic.List[string]
$configTargets.Add($svcDir) | Out-Null
$configTargets.Add($sysDir) | Out-Null

# Every user profile the OS knows about — from ProfileList registry, not from
# a naive C:\\Users scan (that missed domain profiles / picked up junk like Public).
# Also collect (dir, sid) pairs so we can icacls the file grant afterwards —
# if we write as SYSTEM the file is SYSTEM-owned and the interactive user's
# RustDesk process can't necessarily read it, which is EXACTLY why the "set
# up your own server" warning keeps returning: the GUI reads its own config,
# doesn't see us in it, and shows the tip.
$userSids = @{}
try {
    $profileList = Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList' -ErrorAction Stop
    foreach ($p in $profileList) {
        $sid = Split-Path $p.Name -Leaf
        # Skip well-known system SIDs: S-1-5-18 LocalSystem, S-1-5-19 LocalService, S-1-5-20 NetworkService
        if ($sid -in @('S-1-5-18','S-1-5-19','S-1-5-20')) { continue }
        $pip = (Get-ItemProperty -Path $p.PSPath -Name 'ProfileImagePath' -ErrorAction SilentlyContinue).ProfileImagePath
        if (-not $pip) { continue }
        $ad = Join-Path $pip 'AppData\\Roaming\\RustDesk\\config'
        if (Test-Path (Split-Path $ad)) {
            $configTargets.Add($ad) | Out-Null
            $userSids[$ad] = $sid
        }
    }
} catch { Log "  Could not enumerate user profiles: $($_.Exception.Message)" 'WARN' }

# C:\\Users\\Default so future first-logins inherit the Rem0te config
$defaultDir = 'C:\\Users\\Default\\AppData\\Roaming\\RustDesk\\config'
if (Test-Path 'C:\\Users\\Default') { $configTargets.Add($defaultDir) | Out-Null }

# De-dupe
$configTargets = [System.Linq.Enumerable]::Distinct([string[]]$configTargets)

foreach ($d in $configTargets) {
    try {
        New-Item -ItemType Directory -Force -Path $d | Out-Null
        $file = "$d\\RustDesk2.toml"
        $toml | Set-Content $file -Encoding UTF8 -Force
        # Grant the profile-owning user READ access. Without this the file
        # is SYSTEM-owned and the interactive RustDesk GUI cannot read it,
        # which is why "For faster connection..." keeps coming back.
        $sid = $userSids[$d]
        if ($sid) {
            & icacls $file /grant ('*' + $sid + ':R') *>$null
            & icacls $d    /grant ('*' + $sid + ':(OI)(CI)R') *>$null
        }
        Log "  Wrote config: $file"
    } catch {
        Log "  Skip (no access): $d — $($_.Exception.Message)" 'WARN'
    }
}

# Kill any running RustDesk GUI/tray so it re-reads the new config on next start.
Get-Process -Name rustdesk -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -ne 0 } | ForEach-Object {
    try { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } catch {}
}

# Set a strong internal password so the endpoint accepts authenticated Rem0te
# sessions. Not displayed to the operator; stored server-side by heartbeat.
$rnd = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rnd)
$PERM_PW = [Convert]::ToBase64String($rnd).Replace('+','A').Replace('/','B').Replace('=','').Substring(0,20)

# Device secret. The heartbeat used to identify this machine by its RustDesk ID
# alone — a number anyone who has connected to it knows — so the server would
# hand a staged password rotation, in plaintext, to whoever asked with the right
# number. The agent proves who it is with this instead. Reused if a previous
# install left one ($PRIOR_SECRET, read before the state directory was
# cleaned), so re-running the installer does not orphan the binding the server
# already holds; the file is SYSTEM+Administrators only.
$AGENT_SECRET = $PRIOR_SECRET
if (-not $AGENT_SECRET) {
    $srnd = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($srnd)
    $AGENT_SECRET = [Convert]::ToBase64String($srnd).Replace('+','-').Replace('/','_').Replace('=','')
}

# ── [4/6] Start service and verify config ──────────────────────────────────
Step 4 6 'Starting service...'
Repair-RdService
& sc.exe config RustDesk start= auto 2>$null | Out-Null
& sc.exe start RustDesk 2>$null | Out-Null
# --password needs the service's IPC endpoint, which comes up a few seconds
# after the service reports RUNNING. The retry loop below covers the rest.
$sw = 0
while ($sw -lt 30 -and (Get-Service RustDesk -ErrorAction SilentlyContinue).Status -ne 'Running') { Start-Sleep -Seconds 2; $sw += 2 }
Start-Sleep -Seconds 4

# Set the permanent password only now. --password talks to the RUNNING service
# over IPC so the credential lands in the service's own profile; run with the
# service stopped it writes into the *calling user's* profile instead, which
# the service never reads. Rem0te then hands out a password the endpoint never
# had and one-click Connect fails with "wrong password".
#
# RustDesk prints "Done!" only when the service accepted it; otherwise it
# prints the IPC error and writes the password into the *calling* profile
# only. This used to run once with its output discarded, so a service that was
# still starting left the endpoint on its old password while the heartbeat
# reported the new one — DS-HOME1's "wrong password". Retry until RustDesk
# confirms, or until the service's own RustDesk.toml shows the password
# changed (in case this build's output cannot be captured).
function Get-SvcPwLine {
    foreach ($f in @("$svcDir\\RustDesk.toml", "$sysDir\\RustDesk.toml")) {
        try {
            $m = Select-String -LiteralPath $f -Pattern '^\\s*password\\s*=' -ErrorAction Stop | Select-Object -First 1
            if ($m) { return ($f + '|' + $m.Line.Trim()) }
        } catch {}
    }
    return ''
}
$pwBefore = Get-SvcPwLine
$PW_APPLIED = $false
for ($i = 1; $i -le 12; $i++) {
    $pwOut = ''
    try { $pwOut = (& $RDEXE --password $PERM_PW 2>&1 | Out-String).Trim() } catch { $pwOut = $_.Exception.Message }
    Start-Sleep -Seconds 1
    $pwAfter = Get-SvcPwLine
    if ($pwOut -match 'Done' -or ($pwAfter -and $pwAfter -ne $pwBefore)) { $PW_APPLIED = $true; break }
    Log ("  Password not applied yet (attempt $i): " + $(if ($pwOut) { $pwOut } else { 'no output' })) 'WARN'
    Repair-RdService
    & sc.exe start RustDesk 2>$null | Out-Null
    Start-Sleep -Seconds 5
}
if ($PW_APPLIED) {
    Log "RustDesk permanent password applied (attempt $i)."
} else {
    Log "WARNING: RustDesk did not confirm the new password. Connect may report 'wrong password'; re-run this installer." 'WARN'
}

# Verify effective config across EVERY RustDesk2.toml the OS knows about —
# not just $env:APPDATA. Detects service-vs-user divergence (service configured
# for Rem0te but the interactive user's GUI still pointed at rustdesk.com).
function Get-RdConfigPath {
    $paths = @("$svcDir\\RustDesk2.toml", "$sysDir\\RustDesk2.toml")
    try {
        $profileList = Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList' -ErrorAction Stop
        foreach ($p in $profileList) {
            $sid = Split-Path $p.Name -Leaf
            if ($sid -in @('S-1-5-18','S-1-5-19','S-1-5-20')) { continue }
            $pip = (Get-ItemProperty -Path $p.PSPath -Name 'ProfileImagePath' -ErrorAction SilentlyContinue).ProfileImagePath
            if ($pip) { $paths += (Join-Path $pip 'AppData\\Roaming\\RustDesk\\config\\RustDesk2.toml') }
        }
    } catch {}
    return ($paths | Where-Object { Test-Path $_ })
}
function Get-ConfigServer([string]$path) {
    $c = Get-Content $path -Raw -ErrorAction SilentlyContinue
    if (-not $c) { return $null }
    $r = $null; $cs = $null; $k = $null
    if ($c -match 'custom-rendezvous-server\\s*=\\s*[''"]([^''"]+)[''"]') { $cs = $Matches[1] }
    if ($c -match 'rendezvous_server\\s*=\\s*[''"]([^''"]+)[''"]') { $r = $Matches[1] }
    if ($c -match '(?m)^\\s*key\\s*=\\s*[''"]([^''"]*)[''"]') { $k = $Matches[1] }
    return [PSCustomObject]@{ path = $path; rendezvous = $r; customRendezvous = $cs; key = $k }
}
function Find-RdConfigDrift {
    $bad = @()
    foreach ($p in (Get-RdConfigPath)) {
        $s = Get-ConfigServer $p
        if (-not $s) { continue }
        $host_ok = ($s.customRendezvous -eq $REM0TE_HOST)
        # rendezvous_server may be blank on first run or contain host:port
        $rz_ok  = (-not $s.rendezvous) -or ($s.rendezvous -like "$REM0TE_HOST*")
        # hbbs/hbbr run with -k, so a missing or wrong key means the client is
        # rejected at registration: RustDesk looks "running" locally but never
        # appears on the server and the machine is invisible in Rem0te. That is
        # indistinguishable from "offline" in the UI, so verify it like the host.
        $key_ok = ($s.key -eq $REM0TE_KEY)
        $public = ($s.rendezvous -match 'rustdesk\\.com') -or ($s.customRendezvous -match 'rustdesk\\.com')
        if (-not $host_ok -or -not $rz_ok -or -not $key_ok -or $public) {
            $bad += $s
            Log ("  BAD: " + $s.path + " -> custom=" + $s.customRendezvous + " rz=" + $s.rendezvous + " key=" + $(if ($key_ok) { 'ok' } else { 'MISMATCH' })) 'WARN'
        } else {
            Log ("  OK:  " + $s.path + " -> custom=" + $s.customRendezvous + " rz=" + $s.rendezvous + " key=ok")
        }
    }
    return $bad
}
$bad = Find-RdConfigDrift
if ($bad.Count -gt 0) {
    # Repair: rewrite bad files, then re-verify.
    Log "  Repairing $($bad.Count) config file(s)..." 'WARN'
    foreach ($b in $bad) {
        try {
            $dir = Split-Path $b.path -Parent
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            $toml | Set-Content $b.path -Encoding UTF8 -Force
        } catch {}
    }
    Stop-Rustdesk
    & $RDEXE --config $REM0TE_CONFIG *>$null
    Start-Sleep -Seconds 1
    Repair-RdService
    & sc.exe start RustDesk 2>$null | Out-Null
    Start-Sleep -Seconds 3
    $bad = Find-RdConfigDrift
}
if ($bad.Count -gt 0) {
    $stillPublic = $bad | Where-Object { ($_.rendezvous -match 'rustdesk\\.com') -or ($_.customRendezvous -match 'rustdesk\\.com') }
    if ($stillPublic) {
        Fail "ERROR: RustDesk still uses a public server after repair. Refusing to report success." 20
    }
    $stillBadKey = $bad | Where-Object { $_.key -ne $REM0TE_KEY }
    if ($stillBadKey) {
        Fail "ERROR: RustDesk key does not match the server key after repair; hbbs would reject this client. Refusing to report success." 21
    }
}
Log "  Server config verified across $((Get-RdConfigPath).Count) profile(s)."

# ── [5/6] Acquire RustDesk device ID ───────────────────────────────────────
Step 5 6 'Waiting for device identity...'
function Get-RustdeskId {
    # Primary: ask the running RustDesk directly.
    try {
        $out = & $RDEXE --get-id 2>$null | Out-String
        if ($out -match '([0-9]{6,15})') { return $Matches[1] }
    } catch {}
    # Fallback: read the id from any RustDesk.toml the service has written.
    $paths = @(
        "$svcDir\\RustDesk.toml",
        "$sysDir\\RustDesk.toml",
        "$env:APPDATA\\RustDesk\\config\\RustDesk.toml"
    )
    foreach ($p in $paths) {
        if (Test-Path $p) {
            $c = Get-Content $p -Raw -ErrorAction SilentlyContinue
            if ($c -match 'id\\s*=\\s*[''"]([0-9]{6,15})[''"]') { return $Matches[1] }
        }
    }
    return ''
}
$rdId = ''
$deadline = (Get-Date).AddSeconds(120)
while (-not $rdId -and (Get-Date) -lt $deadline) {
    $rdId = Get-RustdeskId
    if (-not $rdId) { Start-Sleep -Seconds 3 }
}

# ── [6/6] Register with Rem0te ─────────────────────────────────────────────
Step 6 6 'Registering with Rem0te...'
function Register([string]$id) {
    $body = @{ rustdeskId = $id; hostname = $env:COMPUTERNAME; platform = 'Windows'; osVersion = [Environment]::OSVersion.VersionString; password = $PERM_PW; agentSecret = $AGENT_SECRET; agentVersion = $AGENT_VERSION }
    if ($CLAIM_TOKEN) {
        $body['token'] = $CLAIM_TOKEN
        $json = $body | ConvertTo-Json -Compress
        try {
            Invoke-RestMethod -Uri "https://$REM0TE_HOST/api/v1/enrollment/claim" -Method Post -Body $json -ContentType 'application/json' -UseBasicParsing -ErrorAction Stop -TimeoutSec 15 | Out-Null
            return 'CLAIMED'
        } catch {
            Log "  Claim failed: $($_.Exception.Message) — falling back to heartbeat" 'WARN'
        }
        $body.Remove('token') | Out-Null
    }
    $json = $body | ConvertTo-Json -Compress
    try {
        Invoke-RestMethod -Uri "https://$REM0TE_HOST/api/v1/enrollment/heartbeat" -Method Post -Body $json -ContentType 'application/json' -UseBasicParsing -ErrorAction Stop -TimeoutSec 15 | Out-Null
        return 'HEARTBEAT'
    } catch {
        Log "  Heartbeat failed: $($_.Exception.Message)" 'WARN'
        return ''
    }
}

$registered = ''
if ($rdId) { $registered = Register $rdId }

# ── Install a persistent Rem0teHeartbeat scheduled task ────────────────────
# RustDesk pings hbbs on its own but Rem0te has no direct visibility into
# hbbs's online state. A tiny 3-min heartbeat keeps Endpoint.isOnline true
# in the Rem0te DB (the API's stale-sweeper marks endpoints offline after
# ~10 minutes without one). Persistent, self-repairing, SYSTEM context.
try { New-Item -ItemType Directory -Force -Path $STATEDIR | Out-Null } catch {}
$hbFile = "$STATEDIR\\heartbeat.dat"
# Store the current RustDesk password too so every heartbeat can keep the
# server's stored copy in sync. Without this a re-install (or a manual
# --password change on the endpoint) desyncs and one-click Connect stops
# working because the server sends the browser an outdated password.
# File is chmod 600 to SYSTEM+Administrators only.
$hbState = [ordered]@{ host = $REM0TE_HOST; password = $PERM_PW; agentSecret = $AGENT_SECRET; agentVersion = $AGENT_VERSION }
# Set only when this install was run for a staged update (see UPDATE_NONCE).
if ($UPDATE_NONCE) { $hbState['updateNonce'] = $UPDATE_NONCE }
if ($PRIOR_PENDING -and $AGENT_SECRET -eq $PRIOR_SECRET) { $hbState['pendingAgentSecret'] = $PRIOR_PENDING }
if ($PRIOR_ENROLMENT -and $AGENT_SECRET -eq $PRIOR_SECRET) { $hbState['enrolmentSecretSha256'] = $PRIOR_ENROLMENT }
$hbPayload = [PSCustomObject]$hbState | ConvertTo-Json -Compress
try { Set-Content -Path $hbFile -Value $hbPayload -Encoding UTF8; icacls $hbFile /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' *>$null } catch {}

$hbScript = "$STATEDIR\\heartbeat.ps1"
$hbBody = @'
\$ErrorActionPreference = 'Continue'; \$ProgressPreference = 'SilentlyContinue'
\$STATE_FILE = 'C:\\ProgramData\\Rem0te\\heartbeat.dat'
try { \$state = Get-Content \$STATE_FILE -Raw | ConvertFrom-Json } catch { exit 0 }
\$RDEXE = 'C:\\Program Files\\RustDesk\\rustdesk.exe'
\$id = ''
try { \$out = & \$RDEXE --get-id 2>\$null | Out-String; if (\$out -match '([0-9]{6,15})') { \$id = \$Matches[1] } } catch {}
if (-not \$id) { exit 0 }
# ---- Device-secret rotation (0.201, §198): finish one an earlier run started
# A rotation keeps the new secret beside the current one (pendingAgentSecret)
# until the server confirms it, so a lost answer never locks this computer
# out. Neither secret is ever printed or logged; heartbeat.dat stays SYSTEM
# and Administrators only, and is replaced whole, never half-written.
\$R0_API = 'https://' + \$state.host + '/api/v1'
function Save-Rem0teState {
    \$tmp = \$STATE_FILE + '.new'
    try {
        \$state | ConvertTo-Json -Compress | Set-Content -LiteralPath \$tmp -Encoding UTF8 -ErrorAction Stop
        try { & icacls.exe \$tmp /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' *>\$null } catch {}
        [IO.File]::Replace(\$tmp, \$STATE_FILE, [NullString]::Value)
        try { & icacls.exe \$STATE_FILE /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' *>\$null } catch {}
        return \$true
    } catch {
        Remove-Item -LiteralPath \$tmp -Force -ErrorAction SilentlyContinue
        return \$false
    }
}
function Send-Rem0teSecretCall([string]\$route, \$payload) {
    \$json = \$payload | ConvertTo-Json -Compress
    try {
        \$r = Invoke-RestMethod -Uri (\$R0_API + \$route) -Method Post -Body \$json -ContentType 'application/json' -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
        return @{ code = 200; data = \$r.data }
    } catch {
        \$c = 0
        try { \$c = [int]\$_.Exception.Response.StatusCode } catch {}
        return @{ code = \$c; data = \$null }
    }
}
function Complete-Rem0teSecretRotation {
    # Confirmed: the new secret is this computer's from now on. Refused (401):
    # the server does not know it, so it is dropped and the current one kept.
    # No answer, a throttle or a server error: both kept, tried next run.
    \$next = [string]\$state.pendingAgentSecret
    if (\$next -cnotmatch '^[A-Za-z0-9_-]{32,128}\$') {
        \$state.PSObject.Properties.Remove('pendingAgentSecret')
        [void](Save-Rem0teState)
        return
    }
    \$prev = [string]\$state.agentSecret
    \$r = Send-Rem0teSecretCall '/enrollment/rotate-secret/confirm' @{ rustdeskId = \$id; agentSecret = \$next; enrolmentIdentity = 1 }
    if (\$r.code -eq 200 -and \$r.data -and \$r.data.confirmed -eq \$true) {
        \$state.agentSecret = \$next
        # 0.215 (§210): this computer's enrolment identity, which its signed
        # plans and approvals name. Kept: the digest of the secret being
        # replaced, made here, unless one is held already. Not kept: none is
        # held, so it is the new secret's digest. The answer is a flag; no
        # digest is ever taken from it. Saved with the new secret, in one write.
        if (\$r.data.keepEnrolment -eq \$true) {
            if ([string]\$state.enrolmentSecretSha256 -cnotmatch '^[0-9a-f]{64}\$') {
                \$ob = [Text.Encoding]::UTF8.GetBytes(\$prev)
                \$esha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash(\$ob)).Replace('-','').ToLower()
                \$state | Add-Member -NotePropertyName enrolmentSecretSha256 -NotePropertyValue \$esha -Force
                \$ob = \$null
            }
        } else {
            \$state.PSObject.Properties.Remove('enrolmentSecretSha256')
        }
        \$prev = \$null
        \$state.PSObject.Properties.Remove('pendingAgentSecret')
        [void](Save-Rem0teState)
    } elseif (\$r.code -eq 401) {
        \$state.PSObject.Properties.Remove('pendingAgentSecret')
        [void](Save-Rem0teState)
    }
}
if (\$state.agentSecret -and \$state.pendingAgentSecret) { Complete-Rem0teSecretRotation }
# ---- End of device-secret rotation (finish)
\$body = @{ rustdeskId = \$id; hostname = \$env:COMPUTERNAME; platform = 'Windows' }
# Identifies this machine to the server. Without it the heartbeat is treated as
# an anonymous liveness ping: online state is refreshed and nothing else, no
# credential rotation is handed back, and no inventory is written.
if (\$state.agentSecret) { \$body['agentSecret'] = \$state.agentSecret }
# This heartbeat can rotate its device secret (0.201, §198; the block above).
\$body['agentSecretRotation'] = 1
# Which Rem0te agent this is - the platform version whose installer wrote this
# script. Read from state rather than hardcoded into the body so a machine that
# upgraded reports the new version without this line changing.
if (\$state.agentVersion) { \$body['agentVersion'] = [string]\$state.agentVersion }
${v.channelReport}
# The agent's own last update check (0.34), from agent-status.json: written by
# the signed agent after every update, and by a migrate run on a standard
# machine - so a migration that failed says why. Read and reported, never acted on.
try {
    \$aus = Get-Content -Raw 'C:\\ProgramData\\Rem0te\\agent-status.json' -ErrorAction Stop | ConvertFrom-Json
    \$auAt = \$aus.lastCheck
    if (\$auAt -is [DateTime]) { \$auAt = \$auAt.ToUniversalTime().ToString('o') }
    if ([string]\$auAt -match '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,20}(Z|[+-][0-9]{2}:[0-9]{2})\$') {
        \$body['agentUpdateCheckedAt'] = [string]\$auAt
        \$auR = ([string]\$aus.lastResult) -replace '[^ -~]', ' '
        if (\$auR.Length -gt 300) { \$auR = \$auR.Substring(0, 300) }
        \$body['agentUpdateResult'] = \$auR
    }
} catch { Write-Verbose 'Agent status unavailable.' }
# Installed RustDesk version, read from the binary rather than by spawning it.
# Normalised to three segments: FileVersion reports 1.4.9.0 while the server
# compares against the GitHub release tag 1.4.9.
try {
    \$vi = (Get-Item \$RDEXE -ErrorAction Stop).VersionInfo.FileVersion
    if (\$vi -match '([0-9]+\\.[0-9]+\\.[0-9]+)') { \$body['rustdeskVersion'] = \$Matches[1] }
} catch { Write-Verbose 'RustDesk version unavailable.' }
# Include the current password so the server can keep its encrypted copy in
# sync (needed for one-click Connect after any endpoint-side password change).
if (\$state.password) { \$body['password'] = \$state.password }
# Incoming RustDesk sessions right now. RustDesk starts one 'rustdesk.exe --cm'
# connection-manager process per interactive session while someone is
# connected, and none otherwise. The server uses this ONLY to confirm or end a
# launch against this machine - it says that someone is connected, never who.
try {
    \$cmProcs = @(Get-CimInstance Win32_Process -Filter "Name='rustdesk.exe'" -ErrorAction Stop | Where-Object { \$_.CommandLine -match '--cm' })
    \$body['rustdeskSessions'] = [int]\$cmProcs.Count
} catch { Write-Verbose 'RustDesk session count unavailable.' }
# The update this machine last installed, echoed back so the server can tie
# the result to that rollout job. Written by the installer when it ran for one.
if (\$state.updateNonce) { \$body['updateNonce'] = [string]\$state.updateNonce }
# Live session state: who is at the console, and how long this machine has been
# up. Two CIM queries, cheap enough to send on every beat, and they are the
# first two things a technician looks at before connecting. The empty string is
# a deliberate value - it means nobody is signed in, and it has to clear the
# name the console last showed rather than leave a user there who left an hour
# ago.
try {
    \$cs0 = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (\$cs0.UserName) { \$body['loggedOnUser'] = [string]\$cs0.UserName } else { \$body['loggedOnUser'] = '' }
} catch { Write-Verbose 'Console user unavailable.' }
try {
    \$os0 = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    if (\$os0.LastBootUpTime) {
        \$body['lastBootAt'] = \$os0.LastBootUpTime.ToUniversalTime().ToString('o')
        \$body['uptimeSeconds'] = [int]((Get-Date) - \$os0.LastBootUpTime).TotalSeconds
    }
    # Memory every beat, not only on the six-hourly inventory pass. A gauge
    # reading six hours stale is worse than no gauge, because it looks current.
    # Both values are already on this object - they cost nothing extra here.
    if (\$os0.TotalVisibleMemorySize) { \$body['memoryTotalMb'] = [int]([math]::Round(([double]\$os0.TotalVisibleMemorySize) / 1024)) }
    if (\$os0.FreePhysicalMemory) { \$body['memoryFreeMb'] = [int]([math]::Round(([double]\$os0.FreePhysicalMemory) / 1024)) }
} catch { Write-Verbose 'System metrics unavailable.' }
# Processor load. LoadPercentage is a short sample the CIM provider maintains,
# so this is a property read rather than a counter this script has to time.
# Averaged across sockets, because a two-socket box reports one figure each.
try {
    \$loads = @()
    foreach (\$cp in (Get-CimInstance Win32_Processor -ErrorAction Stop)) {
        if (\$null -ne \$cp.LoadPercentage) { \$loads += [int]\$cp.LoadPercentage }
    }
    if (\$loads.Count -gt 0) {
        \$sum = 0
        foreach (\$l in \$loads) { \$sum += \$l }
        \$body['cpuLoadPercent'] = [int]([math]::Round(\$sum / \$loads.Count))
    }
} catch { Write-Verbose 'Processor load unavailable.' }
# Free space on the system volume, for the same reason as memory above. Only
# the volume Windows booted from; the full per-disk list stays on the slower
# inventory pass, where capacity that never changes belongs.
try {
    \$sysDrive = \$env:SystemDrive
    \$ld = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='\$sysDrive'" -ErrorAction Stop
    if (\$ld -and \$ld.Size) {
        \$body['systemDiskTotalMb'] = [int]([math]::Round(([double]\$ld.Size) / 1048576))
        \$body['systemDiskFreeMb'] = [int]([math]::Round(([double]\$ld.FreeSpace) / 1048576))
    }
} catch { Write-Verbose 'Disk metrics unavailable.' }
\$TRAY_EXE = 'C:\\Program Files\\Rem0te\\tray\\rem0te-tray.exe'
\$TRAY_JSON = 'C:\\ProgramData\\Rem0te\\tray\\tray.json'
${v.trayReport}${v.metricBufferReport}
# Depth 6: action results carry an 'observed' map, which the default depth of
# 2 would flatten into a string the portal rejects.
$body = $body | ConvertTo-Json -Compress -Depth 6
$resp = $null
try { $resp = Invoke-RestMethod -Uri ('https://' + $state.host + '/api/v1/enrollment/heartbeat') -Method Post -Body $body -ContentType 'application/json' -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop } catch { ${v.metricBufferHold}exit 0 }
# Apply any pending credential rotation. Server sends back { rotate: { password, sha256 } }
# when a rotation is staged. We apply it to RustDesk via --password (service must be running)
# and confirm to the server so it swaps pending->active. Failure keeps the OLD password.
try {
    \$rot = \$resp.data.rotate
    if (\$rot -and \$rot.password -and \$rot.sha256) {
        # Compute local sha of what we are about to apply so we do not confirm a bad payload
        \$bytes = [Text.Encoding]::UTF8.GetBytes(\$rot.password)
        \$sha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash(\$bytes)).Replace('-','').ToLower()
        if (\$sha -eq \$rot.sha256) {
            & \$RDEXE --password \$rot.password *>\$null
            Start-Sleep -Seconds 1
            \$confirm = @{ rustdeskId = \$id; sha256 = \$sha; agentSecret = \$state.agentSecret } | ConvertTo-Json -Compress
            \$confirmed = \$false
            try {
                \$cr = Invoke-RestMethod -Uri ('https://' + \$state.host + '/api/v1/enrollment/confirm-rotation') -Method Post -Body \$confirm -ContentType 'application/json' -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
                \$confirmed = [bool]\$cr.data.confirmed
            } catch {}
            # Persist the new password locally, but ONLY once the server has
            # swapped pending->active. Every heartbeat re-sends \$state.password
            # and the server takes it verbatim, so leaving the old value here
            # would clobber the rotated password back to the install-time one
            # roughly three minutes later - permanently desyncing RustDesk from
            # Rem0te while both ends believe they agree. If the confirm failed
            # we deliberately keep the old value: the server still has the
            # rotation pending and will re-offer it on the next heartbeat.
            if (\$confirmed) {
                try {
                    \$state.password = \$rot.password
                    \$state | ConvertTo-Json -Compress | Set-Content \$STATE_FILE -Encoding UTF8
                } catch {}
            }
        }
    }
} catch {}
# ---- Device-secret rotation (0.201, §198): asked for by the server
# The answer is a flag and nothing else. The new secret is made here, from
# this computer's own random source, as the installer made the first one; it
# is on disk before the server hears of it, and only its SHA-256 is sent,
# authenticated by the current secret. Then it is presented to be confirmed.
try {
    if (\$state.agentSecret -and \$resp -and \$resp.data -and \$resp.data.rotateSecret -eq \$true) {
        if (-not \$state.pendingAgentSecret) {
            \$nrnd = New-Object byte[] 32
            [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes(\$nrnd)
            \$nsec = [Convert]::ToBase64String(\$nrnd).Replace('+','-').Replace('/','_').Replace('=','')
            \$state | Add-Member -NotePropertyName pendingAgentSecret -NotePropertyValue \$nsec -Force
            if (-not (Save-Rem0teState)) { \$state.PSObject.Properties.Remove('pendingAgentSecret') }
            \$nsec = \$null
        }
        if (\$state.pendingAgentSecret) {
            \$nb = [Text.Encoding]::UTF8.GetBytes([string]\$state.pendingAgentSecret)
            \$nsha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash(\$nb)).Replace('-','').ToLower()
            \$p = Send-Rem0teSecretCall '/enrollment/rotate-secret' @{ rustdeskId = \$id; agentSecret = \$state.agentSecret; newSecretSha256 = \$nsha }
            if (\$p.code -eq 200 -and \$p.data -and \$p.data.accepted -eq \$true) {
                Complete-Rem0teSecretRotation
            } elseif (\$p.code -eq 200) {
                \$state.PSObject.Properties.Remove('pendingAgentSecret')
                [void](Save-Rem0teState)
            }
        }
    }
} catch {}
# ---- End of device-secret rotation (asked)
# ---- Collection commands -------------------------------------------------
# There is no push channel to this machine, so the server stages work and the
# heartbeat response carries it. Every command is one of three fixed, read-only
# collections. There is deliberately no "run this script" type: the server
# cannot make this agent do anything but describe the machine it runs on.
function Send-Rem0teResult(\$cmdId, \$ok, \$extra, \$err) {
    \$payload = @{ rustdeskId = \$id; agentSecret = \$state.agentSecret; commandId = [string]\$cmdId; ok = [bool]\$ok }
    if (\$err) { \$payload['error'] = [string]\$err }
    if (\$extra) { foreach (\$k in \$extra.Keys) { \$payload[\$k] = \$extra[\$k] } }
    # Depth is not optional. ConvertTo-Json defaults to 2, which renders the
    # nested disk / adapter / event objects as the literal text
    # "System.Collections.Hashtable" and throws away the whole collection.
    \$json = \$payload | ConvertTo-Json -Depth 8 -Compress
    try { Invoke-RestMethod -Uri ('https://' + \$state.host + '/api/v1/enrollment/command-result') -Method Post -Body \$json -ContentType 'application/json' -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop | Out-Null } catch {}
}
# How a program's uninstall key could be removed silently (0.42) - the same
# closed forms as the signed agent's internal/action/remove.go, so the console
# offers Uninstall exactly where the computer would act. Only a hint: the
# agent reads the key again and decides there. Nothing here runs anything; an
# NSIS uninstaller is recognised by reading the start of its file.
# Kinds: msi quiet inno nsis chromium office driver none.
function Split-Rem0teUninstall([string]\$s) {
    \$s = \$s.Trim()
    if (-not \$s -or \$s.Length -gt 1024) { return \$null }
    if (\$s -match '[\\x00-\\x1f\\x7f]') { return \$null }
    if (\$s -match '(?i)^"?(?:[A-Za-z]:\\\\Windows\\\\(?:System32|SysWOW64)\\\\)?msiexec(?:\\.exe)?"?\\s+/[XI]\\s*(\\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\})(?:\\s+/(?:qn|quiet|passive|norestart|qb!?|qb-!?))*\\s*\$') {
        return @{ kind = 'msi'; code = \$Matches[1] }
    }
    if (\$s.ToLowerInvariant().Contains('msiexec')) { return \$null }
    if (\$s -match '[%&|<>^]' -or \$s.Contains([string][char]96)) { return \$null }
    \$exe = ''; \$rest = ''
    if (\$s.StartsWith('"')) {
        \$e = \$s.IndexOf('"', 1)
        if (\$e -lt 0) { return \$null }
        \$exe = \$s.Substring(1, \$e - 1); \$rest = \$s.Substring(\$e + 1)
        if (\$rest -and -not \$rest.StartsWith(' ')) { return \$null }
    } else {
        \$i = \$s.IndexOf(' ')
        if (\$i -ge 0) { \$exe = \$s.Substring(0, \$i); \$rest = \$s.Substring(\$i) } else { \$exe = \$s }
    }
    \$rest = \$rest.Trim()
    if (\$exe -cnotmatch '^[A-Za-z]:\\\\[^"*?<>|/:]+\\.[Ee][Xx][Ee]\$') { return \$null }
    foreach (\$seg in \$exe.Split([char]92)) {
        if (-not \$seg -or \$seg -eq '.' -or \$seg -eq '..' -or \$seg.EndsWith(' ') -or \$seg.EndsWith('.')) { return \$null }
    }
    \$at = \$exe.LastIndexOf([char]92)
    \$base = \$exe.Substring(\$at + 1).ToLowerInvariant()
    \$never = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'powershell_ise.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe',
        'regsvr32.exe', 'msiexec.exe', 'bash.exe', 'wsl.exe', 'conhost.exe', 'explorer.exe', 'schtasks.exe', 'sc.exe', 'reg.exe', 'regedit.exe',
        'certutil.exe', 'bitsadmin.exe', 'msbuild.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'wmic.exe', 'forfiles.exe', 'taskkill.exe', 'net.exe', 'net1.exe')
    if (\$never -contains \$base) { return \$null }
    return @{ kind = 'quiet'; exe = \$exe; args = \$rest; base = \$base; dir = \$exe.Substring(0, \$at).ToLowerInvariant() }
}
function Test-Rem0teNsis([string]\$path) {
    try {
        \$it = Get-Item -LiteralPath \$path -Force -ErrorAction Stop
        if (\$it.PSIsContainer -or (\$it.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return \$false }
        \$fs = [IO.File]::OpenRead(\$path)
        try {
            \$buf = New-Object byte[] 1048576
            \$n = 0
            while (\$n -lt \$buf.Length) { \$r = \$fs.Read(\$buf, \$n, \$buf.Length - \$n); if (\$r -le 0) { break }; \$n += \$r }
        } finally { \$fs.Dispose() }
        \$text = [Text.Encoding]::GetEncoding(28591).GetString(\$buf, 0, \$n)
        return \$text.Contains([string][char]0xEF + [char]0xBE + [char]0xAD + [char]0xDE + 'NullsoftInst')
    } catch { return \$false }
}
function Get-Rem0teRemovalKind([string]\$key, \$ue) {
    \$guid = '^\\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\}\$'
    if (\$ue.WindowsInstaller -eq 1 -and \$key -match \$guid) { return 'msi' }
    \$q = [string]\$ue.QuietUninstallString
    if (\$q.Trim()) {
        \$c = Split-Rem0teUninstall \$q
        if (-not \$c) { return 'none' }
        if (\$c.kind -eq 'msi') { if (\$c.code -eq \$key) { return 'msi' }; return 'none' }
        return 'quiet'
    }
    \$u = ([string]\$ue.UninstallString).Trim()
    if (-not \$u) { return 'none' }
    if (\$key -cmatch '^[0-9A-Fa-f]{40}\$' -or ([string]\$ue.DisplayName).Trim().ToLowerInvariant().StartsWith('windows driver package')) { return 'driver' }
    \$c = Split-Rem0teUninstall \$u
    if (\$c -and \$c.kind -eq 'msi') { if (\$c.code -eq \$key) { return 'msi' }; return 'none' }
    if (\$u.ToLowerInvariant().Contains('\\officeclicktorun.exe')) { return 'office' }
    if (-not \$c) { return 'none' }
    if (\$key -match '_is1\$' -and \$c.base -match '^unins[0-9]{3}\\.exe\$' -and -not \$c.args) { return 'inno' }
    if (\$c.base -eq 'setup.exe' -and \$c.dir.EndsWith('\\installer')) {
        \$toks = @(\$c.args.Split([char]32) | Where-Object { \$_ })
        if (\$toks.Count -gt 8) { return 'none' }
        \$un = \$false; \$sys = \$false
        foreach (\$t in \$toks) {
            if (\$t -cnotmatch '^--[a-z][a-z0-9-]{0,40}(?:=[A-Za-z0-9._-]{1,40})?\$' -or \$t -ceq '--force-uninstall') { return 'none' }
            if (\$t -ceq '--uninstall') { \$un = \$true }
            if (\$t -ceq '--system-level') { \$sys = \$true }
        }
        if (\$un -and \$sys) { return 'chromium' }
        return 'none'
    }
    if ((\$c.base.Contains('unins') -or (\$c.base -eq 'helper.exe' -and \$c.dir.EndsWith('\\uninstall'))) -and (@('', '/allusers', '/currentuser') -contains \$c.args.ToLowerInvariant())) {
        if (Test-Rem0teNsis \$c.exe) { return 'nsis' }
    }
    return 'none'
}
# ---- Program signers (0.311, §315): installed programs' main executables, read only
# sec.application-control-inventory-rules. For each program in the uninstall
# keys whose DisplayIcon names an .exe under Program Files: the Authenticode
# signature's status and signer subject, the file's SHA-256, and (where the
# AppLocker module is present) the publisher, product, binary and version
# AppLocker matches with the file's Authenticode hash. Nothing is run, opened
# for writing or changed. Bounded: 30 files, each a regular file of at most
# 100 MB (no link or junction), 25 seconds in all, checked before each file.
# A guard of its own (assertProgramSignersBlockSafe) refuses anything else.
function Get-Rem0teSignerText(\$v, [int]\$max) {
    if (\$null -eq \$v) { return \$null }
    \$t = ((([string]\$v) -replace '\\p{Cc}', ' ').Trim())
    if (\$t.Length -gt \$max) { \$t = \$t.Substring(0, \$max) }
    if (-not \$t) { return \$null }
    return \$t
}
function Get-Rem0teSignerMatch(\$v, [string]\$re) {
    if (\$null -eq \$v) { return \$null }
    \$t = [string]\$v
    if (\$t -cnotmatch \$re) { return \$null }
    return \$t
}
function Get-Rem0teProgramSigners(\$cands) {
    \$out = @()
    \$roots = @()
    foreach (\$sf in @('ProgramFiles', 'ProgramFilesX86')) {
        \$r = [Environment]::GetFolderPath(\$sf)
        if (\$r) { \$roots += (\$r.TrimEnd('\\') + '\\').ToLowerInvariant() }
    }
    \$clock = [Diagnostics.Stopwatch]::StartNew()
    \$seen = @{}
    foreach (\$c in @(\$cands)) {
        if (\$out.Count -ge 30 -or \$clock.Elapsed.TotalSeconds -ge 25) { break }
        \$p = ([string]\$c.icon).Trim().Trim('"')
        \$at = \$p.LastIndexOf(',')
        if (\$at -gt 0 -and \$p.Substring(\$at + 1).Trim() -match '^-?[0-9]{1,6}\$') { \$p = \$p.Substring(0, \$at).Trim().Trim('"') }
        if (\$p -notmatch '^[A-Za-z]:\\\\[^<>"|?*\\x00-\\x1f]{1,240}[.][Ee][Xx][Ee]\$' -or \$p.Contains('\\..\\')) { continue }
        \$lp = \$p.ToLowerInvariant()
        if (\$seen.ContainsKey(\$lp)) { continue }
        \$under = \$false
        foreach (\$r in \$roots) { if (\$lp.StartsWith(\$r)) { \$under = \$true } }
        if (-not \$under) { continue }
        \$seen[\$lp] = \$true
        try {
            \$it = Get-Item -LiteralPath \$p -Force -ErrorAction Stop
            if (\$it.PSIsContainer -or (\$it.Attributes -band [IO.FileAttributes]::ReparsePoint) -or \$it.Length -gt 104857600) { continue }
            \$sig = Get-AuthenticodeSignature -LiteralPath \$p -ErrorAction Stop
            \$sha = (Get-FileHash -LiteralPath \$p -Algorithm SHA256 -ErrorAction Stop).Hash
            \$fqbn = \$null
            \$ah = \$null
            try {
                \$fi = Get-AppLockerFileInformation -Path \$p -ErrorAction Stop
                if (\$fi.Publisher) { \$fqbn = [string]\$fi.Publisher.PublisherName + '\\' + [string]\$fi.Publisher.ProductName + '\\' + [string]\$fi.Publisher.BinaryName + '\\' + [string]\$fi.Publisher.BinaryVersion }
                if (\$fi.Hash) { \$ah = [string]\$fi.Hash.HashDataString }
            } catch { \$fqbn = \$null }
            \$prog = Get-Rem0teSignerText \$c.name 200
            \$file = Get-Rem0teSignerText \$it.Name 128
            \$status = Get-Rem0teSignerMatch ([string]\$sig.Status) '^[A-Za-z]{1,40}\$'
            \$subject = Get-Rem0teSignerText \$sig.SignerCertificate.Subject 512
            \$hash = Get-Rem0teSignerMatch \$sha '^[0-9A-F]{64}\$'
            \$pub = Get-Rem0teSignerText \$fqbn 700
            \$auth = Get-Rem0teSignerMatch \$ah '^0x[0-9A-F]{64}\$'
            \$out += @{ program = \$prog; file = \$file; size = [double]\$it.Length; status = \$status; subject = \$subject; sha256 = \$hash; appLockerPublisher = \$pub; authenticodeSha256 = \$auth }
        } catch { \$seen[\$lp] = \$true }
    }
    return \$out
}
# ---- End of program signers
# ---- Per-user printers (0.311, §236): each loaded account's printer connections, configuration only
# dm.printer-inventory-per-user. The inventory runs as SYSTEM, so a network
# printer a person connected for themselves is under their own hive. For each
# signed-in account (a loaded HKEY_USERS hive of a local or domain user SID):
# the account name, the names of its printer connections (the key names under
# Printers\\Connections, never their values) and the printer its Device value
# names as default. Nothing is written, no other key or value is read, and
# no job, document, credential or password is ever asked for. Bounded: 20
# accounts, 32 connections each. A guard of its own refuses anything else
# (assertUserPrintersBlockSafe).
function Get-Rem0teUPText(\$v, [int]\$max) {
    if (\$null -eq \$v) { return \$null }
    \$t = ((([string]\$v) -replace '[\\p{Cc}]', ' ').Trim())
    if (\$t.Length -gt \$max) { \$t = \$t.Substring(0, \$max) }
    if (-not \$t) { return \$null }
    return \$t
}
function Get-Rem0teUserPrinters {
    \$out = @()
    foreach (\$hk in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop)) {
        if (\$out.Count -ge 20) { break }
        \$sid = [string]\$hk.PSChildName
        if (\$sid -cnotmatch '^S-1-5-21(-[0-9]{1,10}){4}\$') { continue }
        \$acct = \$null
        try { \$acct = ([System.Security.Principal.SecurityIdentifier]\$sid).Translate([System.Security.Principal.NTAccount]).Value } catch { \$acct = \$null }
        \$conns = @()
        foreach (\$ck in @(Get-ChildItem -LiteralPath ('Registry::HKEY_USERS\\' + \$sid + '\\Printers\\Connections') -ErrorAction SilentlyContinue | Select-Object -First 32)) {
            \$parts = ([string]\$ck.PSChildName).Split(',')
            if (\$parts.Count -ne 4) { continue }
            \$srv = Get-Rem0teUPText \$parts[2] 128
            \$pn = Get-Rem0teUPText \$parts[3] 128
            if (\$srv -and \$pn) { \$conns += @{ server = \$srv; name = \$pn } }
        }
        \$dev = \$null
        try { \$dev = [string](Get-ItemProperty -LiteralPath ('Registry::HKEY_USERS\\' + \$sid + '\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows') -Name Device -ErrorAction Stop).Device } catch { \$dev = \$null }
        if (\$dev) { \$dev = \$dev.Split(',')[0] }
        \$account = Get-Rem0teUPText \$acct 256
        \$defaultPrinter = Get-Rem0teUPText \$dev 256
        \$out += @{ sid = \$sid; account = \$account; connections = \$conns; defaultPrinter = \$defaultPrinter }
    }
    return \$out
}
# ---- End of per-user printers
function Get-Rem0teInventory {
    \$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    \$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    \$bi = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
    \$cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
    \$enc = Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue | Select-Object -First 1
    # Only the values worth telling a technician apart. Anything else reports
    # its raw SMBIOS number, which is still more use than "Other".
    \$chassisNames = @{ 3 = 'Desktop'; 4 = 'Low Profile Desktop'; 5 = 'Pizza Box'; 6 = 'Mini Tower'; 7 = 'Tower'; 8 = 'Portable'; 9 = 'Laptop'; 10 = 'Notebook'; 11 = 'Handheld'; 12 = 'Docking Station'; 13 = 'All In One'; 14 = 'Sub Notebook'; 15 = 'Space Saving'; 17 = 'Server'; 23 = 'Rack Mount'; 30 = 'Tablet'; 31 = 'Convertible'; 32 = 'Detachable' }
    \$chassis = ''
    foreach (\$c in @(\$enc.ChassisTypes)) {
        if (\$c) {
            \$ct = [int]\$c
            if (\$chassisNames[\$ct]) { \$chassis = [string]\$chassisNames[\$ct] } else { \$chassis = 'Type ' + [string]\$ct }
            break
        }
    }
    \$disks = @()
    foreach (\$d in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)) {
        \$disks += @{ drive = [string]\$d.DeviceID; label = [string]\$d.VolumeName; fsType = [string]\$d.FileSystem; totalBytes = [double]\$d.Size; freeBytes = [double]\$d.FreeSpace }
    }
    \$gpus = @()
    foreach (\$g in (Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)) {
        \$res = ''
        if (\$g.CurrentHorizontalResolution) { \$res = [string]\$g.CurrentHorizontalResolution + 'x' + [string]\$g.CurrentVerticalResolution }
        \$gpus += @{ name = [string]\$g.Name; driverVersion = [string]\$g.DriverVersion; resolution = \$res }
    }
    \$nets = @()
    foreach (\$n in (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue)) {
        # First IPv4 only. The IPAddress property is an array that mixes v4 and
        # v6, and a colon is the cheapest way to tell them apart without a
        # regex escape that a template literal would eat.
        # 0.313 (dm.network-facts-prefix): and that address's prefix length,
        # from IPSubnet (an array parallel to IPAddress; a v4 entry is a dotted
        # mask). Only a contiguous mask of 1-32 bits counts; anything else is
        # null, unknown, never guessed from an address class.
        \$v4 = ''
        \$pl = \$null
        \$ips = @(\$n.IPAddress)
        \$masks = @(\$n.IPSubnet)
        for (\$i = 0; \$i -lt \$ips.Count; \$i++) {
            \$a = \$ips[\$i]
            if (\$a -and -not ([string]\$a).Contains(':')) {
                \$v4 = [string]\$a
                if (\$i -lt \$masks.Count) {
                    \$mo = @(([string]\$masks[\$i]).Split('.'))
                    if (\$mo.Count -eq 4) {
                        \$bits = ''
                        foreach (\$o in \$mo) {
                            \$ov = -1
                            if ([int]::TryParse([string]\$o, [ref]\$ov) -and \$ov -ge 0 -and \$ov -le 255) { \$bits += [Convert]::ToString(\$ov, 2).PadLeft(8, '0') } else { \$bits = 'x'; break }
                        }
                        if (\$bits.Length -eq 32 -and \$bits -match '^1+0*\$') { \$pl = \$bits.TrimEnd('0').Length }
                    }
                }
                break
            }
        }
        \$gw = ''
        foreach (\$a in @(\$n.DefaultIPGateway)) { if (\$a) { \$gw = [string]\$a; break } }
        \$nets += @{ name = [string]\$n.Description; mac = [string]\$n.MACAddress; ipv4 = \$v4; prefixLength = \$pl; gateway = \$gw; dhcp = [bool]\$n.DHCPEnabled }
    }
    # Installed software (0.29), from the uninstall keys - the list Settings
    # and Programs and Features show. Read-only registry reads; system
    # components and update entries are skipped, and the server keeps 500.
    # 0.41: with each entry's key name and registry view, and whether it
    # registers a silent uninstall or is a Windows Installer product, so the
    # console can offer Uninstall (windows.software.remove reads the key
    # again on the computer and decides there; nothing here runs).
    # 0.42: and the removal kind Get-Rem0teRemovalKind recognises (msi, quiet,
    # inno, nsis, chromium; office, driver or none when there is no silent
    # form), so the console offers Uninstall exactly where the agent acts.
    \$sw = @()
    \$cands = @()
    foreach (\$rk in @(@{ p = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; v = '64' }, @{ p = 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; v = '32' })) {
        foreach (\$ue in @(Get-ItemProperty -Path \$rk.p -ErrorAction SilentlyContinue)) {
            if (-not \$ue.DisplayName) { continue }
            if (\$ue.SystemComponent -eq 1 -or \$ue.ParentKeyName -or \$ue.ReleaseType) { continue }
            if (\$ue.DisplayIcon -and \$cands.Count -lt 200) { \$cands += @{ name = [string]\$ue.DisplayName; icon = [string]\$ue.DisplayIcon } }
            \$sw += @{ name = [string]\$ue.DisplayName; version = [string]\$ue.DisplayVersion; publisher = [string]\$ue.Publisher; installedOn = [string]\$ue.InstallDate; key = [string]\$ue.PSChildName; view = \$rk.v; quiet = [bool]\$ue.QuietUninstallString; msi = (\$ue.WindowsInstaller -eq 1); kind = (Get-Rem0teRemovalKind ([string]\$ue.PSChildName) \$ue) }
            if (\$sw.Count -ge 600) { break }
        }
    }
    # Printers (0.240, dm.printer-inventory): the print queues Windows lists,
    # from Win32_Printer. Configuration only: name, driver, port, shared,
    # default, network or local, and the queue's status and offline flag.
    # Win32_PrintJob is never asked, so no document name, job name or owner
    # leaves this computer. A query that fails (the Print Spooler stopped)
    # sends nothing, which the server keeps as "unknown", never "no printers".
    # 0.311 (§236): each signed-in account's own printer connections (the guarded block above). Null when the hives cannot be listed.
    \$userPrinters = \$null
    try { \$userPrinters = @(Get-Rem0teUserPrinters) } catch { \$userPrinters = \$null }
    # 0.311 (§315): the signer and hashes of the programs' main executables (bounded; the guarded block above).
    \$signers = \$null
    try { \$signers = @(Get-Rem0teProgramSigners \$cands) } catch { \$signers = \$null }
    \$printers = \$null
    try {
        \$pq = @()
        foreach (\$p in @(Get-CimInstance Win32_Printer -ErrorAction Stop)) {
            if (\$pq.Count -ge 64) { break }
            \$pq += @{ name = [string]\$p.Name; driver = [string]\$p.DriverName; port = [string]\$p.PortName; shared = [bool]\$p.Shared; isDefault = [bool]\$p.Default; network = [bool]\$p.Network; status = [int]\$p.PrinterStatus; offline = [bool]\$p.WorkOffline }
        }
        \$printers = \$pq
    } catch { \$printers = \$null }
    \$tz = ''
    try { \$tz = (Get-TimeZone -ErrorAction Stop).Id } catch {}
    # 0.143 (sec.vuln-msrc-builds): the Windows revision (UBR), the number
    # after the build (10.0.22631.<UBR>), so the portal can match the build
    # against the Security Update Guide's fixed builds. One registry value,
    # read only; nothing when it cannot be read.
    \$ubr = \$null
    try { \$ubr = [int](Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' -Name UBR -ErrorAction Stop).UBR } catch {}
    \$biosDate = \$null
    if (\$bi -and \$bi.ReleaseDate) { \$biosDate = \$bi.ReleaseDate.ToUniversalTime().ToString('o') }
    \$installed = \$null
    if (\$os -and \$os.InstallDate) { \$installed = \$os.InstallDate.ToUniversalTime().ToString('o') }
    return @{
        manufacturer = [string]\$cs.Manufacturer
        model = [string]\$cs.Model
        serialNumber = [string]\$bi.SerialNumber
        chassisType = \$chassis
        biosVersion = [string]\$bi.SMBIOSBIOSVersion
        biosDate = \$biosDate
        osCaption = [string]\$os.Caption
        osBuild = [string]\$os.BuildNumber
        osRevision = \$ubr
        osArch = [string]\$os.OSArchitecture
        osInstalledAt = \$installed
        domain = [string]\$cs.Domain
        timezone = \$tz
        cpuModel = [string]\$cpu.Name
        cpuCores = [int]\$cpu.NumberOfCores
        cpuThreads = [int]\$cpu.NumberOfLogicalProcessors
        cpuMhz = [int]\$cpu.MaxClockSpeed
        memoryTotalMb = [int]([math]::Round(([double]\$cs.TotalPhysicalMemory) / 1048576))
        memoryFreeMb = [int]([math]::Round(([double]\$os.FreePhysicalMemory) / 1024))
        disks = \$disks
        gpus = \$gpus
        networks = \$nets
        software = \$sw
        printers = \$printers
        programSigners = \$signers
        userPrinters = \$userPrinters
    }
}
function Get-Rem0tePendingUpdates {
    # Asking the Windows Update agent takes tens of seconds and goes to the
    # network, which is why this is its own command on a slow cadence rather
    # than part of the inventory pass.
    \$pending = @()
    \$session = New-Object -ComObject Microsoft.Update.Session
    \$searcher = \$session.CreateUpdateSearcher()
    \$found = \$searcher.Search('IsInstalled=0 and IsHidden=0')
    foreach (\$u in \$found.Updates) {
        if (\$pending.Count -ge 100) { break }
        \$kb = ''
        foreach (\$k in @(\$u.KBArticleIDs)) { if (\$k) { \$kb = 'KB' + [string]\$k; break } }
        # 0.118: the CVE ids Microsoft attaches, a reference only; the server checks them again.
        \$cves = @()
        try { foreach (\$c in @(\$u.CveIDs)) { if (\$cves.Count -ge 20) { break }; if ([string]\$c -cmatch '^CVE-[0-9]{4}-[0-9]{4,7}\$') { \$cves += [string]\$c } } } catch {}
        \$pending += @{ title = [string]\$u.Title; kb = \$kb; severity = [string]\$u.MsrcSeverity; sizeBytes = [double]\$u.MaxDownloadSize; cves = [string[]]\$cves }
    }
    \$reboot = \$false
    try { \$reboot = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch {}
    return @{ pending = \$pending; rebootRequired = \$reboot }
}
# 0.321 (mon.event-log-redaction-monitor-fetch, §337; the owner's decision of
# 2026-12-29): Security log text is redacted here, with event log
# collection's table, before the Event logs tab's fetch or the event monitor
# sends it; the server redacts it again.
${EVENT_REDACT_FUNCTION}
function Get-Rem0teEventLog(\$p) {
    # The server validates these too. Checking again here is not redundant:
    # this is the process that actually reads the log, and it should not be
    # able to be talked into reading one nobody authorised.
    \$allowed = @('Application','System','Security','Setup','Windows PowerShell')
    if (-not \$p) { throw 'No query supplied' }
    \$logName = [string]\$p.logName
    if (-not (\$allowed -contains \$logName)) { throw ('Log not permitted: ' + \$logName) }
    \$hours = [int]\$p.sinceHours; if (\$hours -lt 1) { \$hours = 24 }; if (\$hours -gt 336) { \$hours = 336 }
    \$max = [int]\$p.maxEvents; if (\$max -lt 1) { \$max = 50 }; if (\$max -gt 200) { \$max = 200 }
    \$filter = @{ LogName = \$logName; StartTime = (Get-Date).AddHours(-1 * \$hours) }
    # \`if (\$l)\` would silently drop level 0, which is what nearly every
    # Security log entry is - and dropping it turns "show me the Security log"
    # into an empty table.
    \$levels = @()
    foreach (\$l in @(\$p.levels)) { if (\$null -ne \$l) { \$levels += [int]\$l } }
    if (\$levels.Count -gt 0) { \$filter['Level'] = \$levels }
    if (\$p.providerName) { \$filter['ProviderName'] = [string]\$p.providerName }
    \$raw = @()
    # A filter that matches nothing is an error to Get-WinEvent, not an empty
    # result - and "show me Critical events from the last hour" matches nothing
    # on a healthy machine most of the time. Keyed on the error id rather than
    # the message, which is localised.
    try { \$raw = @(Get-WinEvent -FilterHashtable \$filter -MaxEvents \$max -ErrorAction Stop) }
    catch { if (\$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    \$out = @()
    foreach (\$e in \$raw) {
        \$m = [string]\$e.Message
        if (\$logName -eq 'Security') { \$m = Protect-Rem0teEventText \$m }
        elseif (\$m.Length -gt 2000) { \$m = \$m.Substring(0, 2000) }
        \$out += @{ timeCreated = \$e.TimeCreated.ToUniversalTime().ToString('o'); eventId = [int]\$e.Id; level = [int]\$e.Level; provider = [string]\$e.ProviderName; message = \$m }
    }
    return \$out
}
# Nothing is collected for a heartbeat that could not identify itself: without
# the device secret the result POST would be refused anyway, and the server
# hands out no commands in the first place.
if (\$state.agentSecret) {
    foreach (\$cmd in @(\$resp.data.commands)) {
        if (-not \$cmd -or -not \$cmd.id) { continue }
        try {
            switch ([string]\$cmd.type) {
                'INVENTORY_REFRESH' { Send-Rem0teResult \$cmd.id \$true @{ inventory = (Get-Rem0teInventory) } \$null }
                'UPDATE_SCAN' { Send-Rem0teResult \$cmd.id \$true @{ updates = (Get-Rem0tePendingUpdates) } \$null }
                'EVENT_LOG_QUERY' { Send-Rem0teResult \$cmd.id \$true @{ events = @(Get-Rem0teEventLog \$cmd.params) } \$null }
                default { Send-Rem0teResult \$cmd.id \$false \$null ('Unknown command type: ' + [string]\$cmd.type) }
            }
        } catch {
            # Reported rather than swallowed. A command that fails silently is
            # indistinguishable from an agent too old to understand it, and the
            # console would keep showing "waiting" for something already dead.
            Send-Rem0teResult \$cmd.id \$false \$null ([string]\$_.Exception.Message)
        }
    }
}
# ---- Diagnostics catalog (0.31) ---------------------------------------------
# One-click read-only diagnostics. The server sends a run id and a catalog KEY
# - never script text, and a parameter only for the two keys that have a
# closed schema (0.76: dns_lookup, tcp_port), checked again by the function
# that uses it - and the switch below maps each key to one fixed function in
# this block. A key that is not in the list is
# refused and reported as failed. Every function only reads: CIM queries,
# Get-Service, Get-WinEvent, Get-Process, registry presence checks, a DNS
# lookup and one TCP connect to this agent's own server. Results are capped
# here and again on the server, and nothing goes out without the device
# secret.
function Send-Rem0teDiag(\$runId, \$key, \$st, \$res, \$err) {
    \$p = @{ rustdeskId = \$id; agentSecret = \$state.agentSecret; runId = [string]\$runId; key = [string]\$key; state = [string]\$st }
    if (\$null -ne \$res) { \$p['result'] = \$res }
    if (\$err) { \$e = [string]\$err; if (\$e.Length -gt 500) { \$e = \$e.Substring(0, 500) }; \$p['error'] = \$e }
    \$j = \$p | ConvertTo-Json -Depth 8 -Compress
    # The size cap. refresh_inventory carries the whole inventory; nothing
    # else comes close. Over the cap, the result is dropped and the run fails.
    if (\$j.Length -gt 600000) {
        \$p.Remove('result'); \$p['state'] = 'failed'; \$p['error'] = 'The result exceeded the agent size limit (600000 characters).'
        \$j = \$p | ConvertTo-Json -Depth 8 -Compress
    }
    try { Invoke-RestMethod -Uri ('https://' + \$state.host + '/api/v1/enrollment/diagnostic-result') -Method Post -Body \$j -ContentType 'application/json' -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop | Out-Null } catch {}
}
function Get-Rem0teDiagErrText(\$er) {
    \$m = [string]\$er.Exception.Message
    if (\$er.Exception.InnerException) { \$m = [string]\$er.Exception.InnerException.Message }
    if (\$m.Length -gt 200) { \$m = \$m.Substring(0, 200) }
    return \$m
}
function Get-Rem0teDiagDisks {
    \$out = @()
    foreach (\$d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop | Select-Object -First 32)) {
        \$out += @{ drive = [string]\$d.DeviceID; label = [string]\$d.VolumeName; fsType = [string]\$d.FileSystem; totalBytes = [double]\$d.Size; freeBytes = [double]\$d.FreeSpace }
    }
    return @{ disks = \$out }
}
function Get-Rem0teDiagServices(\$mon) {
    # Names, display names and states only - never the binary path or the
    # account a service runs as.
    \$all = @(Get-Service -ErrorAction SilentlyContinue)
    \$stopped = @()
    foreach (\$s in \$all) {
        \$stt = [string]\$s.StartType
        if ((\$stt -eq 'Automatic' -or \$stt -eq 'AutomaticDelayedStart') -and [string]\$s.Status -ne 'Running') {
            \$stopped += @{ name = [string]\$s.Name; displayName = [string]\$s.DisplayName; status = [string]\$s.Status; startType = \$stt }
            if (\$stopped.Count -ge 100) { break }
        }
    }
    # The services this computer's monitors watch, from the same heartbeat
    # response, checked against the same charset the monitor block uses.
    \$watched = @()
    if (\$mon) {
        foreach (\$sn in @(\$mon.services | Select-Object -First 32)) {
            \$n = [string]\$sn
            if (\$n -notmatch '^[A-Za-z0-9_.-]{1,64}\$') { continue }
            \$sv = Get-Service -Name \$n -ErrorAction SilentlyContinue
            if (\$sv) { \$watched += @{ name = \$n; displayName = [string]\$sv.DisplayName; status = [string]\$sv.Status; startType = [string]\$sv.StartType } }
            else { \$watched += @{ name = \$n; status = 'Missing'; startType = 'Unknown' } }
        }
    }
    return @{ totalServices = [int]\$all.Count; stoppedAutomatic = \$stopped; monitored = \$watched }
}
function Get-Rem0teDiagErrors {
    # Critical and Error from System and Application, last 24 hours, grouped
    # by log + source + event id. One shortened message per group, with
    # user-profile paths replaced; the server redacts again.
    \$since = (Get-Date).AddHours(-24)
    \$groups = @{}
    \$scanned = 0
    \$capped = \$false
    foreach (\$ln in @('System', 'Application')) {
        \$ev = @()
        # No match is an error to Get-WinEvent, not an empty result.
        try { \$ev = @(Get-WinEvent -FilterHashtable @{ LogName = \$ln; Level = @(1, 2); StartTime = \$since } -MaxEvents 2000 -ErrorAction Stop) }
        catch { if (\$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
        if (\$ev.Count -ge 2000) { \$capped = \$true }
        foreach (\$e in \$ev) {
            \$scanned++
            \$k = \$ln + '|' + [string]\$e.ProviderName + '|' + [string]\$e.Id
            \$t = \$e.TimeCreated.ToUniversalTime()
            \$g = \$groups[\$k]
            if (-not \$g) {
                \$m = ([string]\$e.Message -replace '\\s+', ' ').Trim()
                \$m = \$m -replace '[A-Za-z]:\\\\(Users|Documents and Settings)\\\\[^\\\\\\s]+', '%USERPROFILE%'
                if (\$m.Length -gt 300) { \$m = \$m.Substring(0, 300) }
                \$groups[\$k] = @{ log = \$ln; provider = [string]\$e.ProviderName; eventId = [int]\$e.Id; level = [int]\$e.Level; n = 1; firstAt = \$t; lastAt = \$t; message = \$m }
            }
            else {
                \$g['n'] = [int]\$g['n'] + 1
                if (\$t -lt \$g['firstAt']) { \$g['firstAt'] = \$t }
                if (\$t -gt \$g['lastAt']) { \$g['lastAt'] = \$t }
            }
        }
    }
    \$out = @()
    foreach (\$g in @(\$groups.Values | Sort-Object -Property @{ Expression = { [int]\$_['n'] }; Descending = \$true } | Select-Object -First 50)) {
        \$out += @{ log = \$g['log']; provider = \$g['provider']; eventId = \$g['eventId']; level = \$g['level']; count = \$g['n']; firstAt = \$g['firstAt'].ToString('o'); lastAt = \$g['lastAt'].ToString('o'); message = \$g['message'] }
    }
    return @{ scanned = \$scanned; capped = \$capped; groups = \$out }
}
function Get-Rem0teDiagProcRow(\$pr) {
    # ProcessName has no path. No command line, no owner, no module list.
    return @{ name = [string]\$pr.ProcessName; pid = [int]\$pr.Id; cpuSeconds = [math]::Round([double]\$pr.CPU, 1); workingSetBytes = [double]\$pr.WorkingSet64 }
}
function Get-Rem0teDiagProcesses {
    \$all = @(Get-Process -ErrorAction SilentlyContinue)
    \$byCpu = @()
    foreach (\$pr in @(\$all | Sort-Object -Property CPU -Descending | Select-Object -First 10)) { \$byCpu += (Get-Rem0teDiagProcRow \$pr) }
    \$byMem = @()
    foreach (\$pr in @(\$all | Sort-Object -Property WorkingSet64 -Descending | Select-Object -First 10)) { \$byMem += (Get-Rem0teDiagProcRow \$pr) }
    return @{ processCount = [int]\$all.Count; byCpu = \$byCpu; byMemory = \$byMem }
}
function Get-Rem0teDiagNetwork {
    # Reach: one TCP connect to the server this agent already reports to, on
    # the port it already uses. Not configurable from the server.
    \$h = [string]\$state.host
    \$port = 443
    \$target = @{ host = \$h; port = \$port; reachable = \$false; latencyMs = \$null; error = \$null }
    if (\$h -match '^[A-Za-z0-9.-]{1,253}\$') {
        \$tc = New-Object System.Net.Sockets.TcpClient
        \$sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            \$ar = \$tc.BeginConnect(\$h, \$port, \$null, \$null)
            if (\$ar.AsyncWaitHandle.WaitOne(5000)) { \$tc.EndConnect(\$ar); \$target['reachable'] = \$true; \$target['latencyMs'] = [int]\$sw.ElapsedMilliseconds }
            else { \$target['error'] = 'No answer within 5 seconds' }
        }
        catch { \$target['error'] = (Get-Rem0teDiagErrText \$_) }
        finally { \$tc.Close() }
    }
    else { \$target['error'] = 'The server name in this agent state is not usable' }
    \$cfg = @{}
    foreach (\$c in @(Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction SilentlyContinue)) { \$cfg[[string]\$c.Index] = \$c }
    \$names = @{ 0 = 'Disconnected'; 1 = 'Connecting'; 2 = 'Connected'; 3 = 'Disconnecting'; 4 = 'Hardware not present'; 5 = 'Hardware disabled'; 6 = 'Hardware malfunction'; 7 = 'Media disconnected'; 8 = 'Authenticating'; 9 = 'Authentication succeeded'; 10 = 'Authentication failed'; 11 = 'Invalid address'; 12 = 'Credentials required' }
    \$ads = @()
    foreach (\$a in @(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' -ErrorAction SilentlyContinue | Select-Object -First 16)) {
        \$st = [int]\$a.NetConnectionStatus
        \$c = \$cfg[[string]\$a.Index]
        \$v4 = @(); \$v6 = @(); \$gw = @()
        if (\$c) {
            foreach (\$ip in @(\$c.IPAddress)) { if (\$ip) { if (([string]\$ip).Contains(':')) { \$v6 += [string]\$ip } else { \$v4 += [string]\$ip } } }
            foreach (\$g in @(\$c.DefaultIPGateway)) { if (\$g) { \$gw += [string]\$g } }
        }
        \$ads += @{ name = [string]\$a.Name; connectionId = [string]\$a.NetConnectionID; up = (\$st -eq 2); status = [string]\$names[\$st]; mac = [string]\$a.MACAddress; ipv4 = \$v4; ipv6 = \$v6; gateway = \$gw }
    }
    return @{ target = \$target; adapters = \$ads }
}
function Get-Rem0teDiagDns {
    # Two fixed names: this agent's server and dns.msftncsi.com (what Windows
    # itself uses to decide it is online). The system resolver answers, so a
    # cached answer is possible and the latency says so.
    \$res = @()
    foreach (\$c in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue)) {
        foreach (\$s in @(\$c.DNSServerSearchOrder)) { if (\$s -and -not (\$res -contains [string]\$s)) { \$res += [string]\$s } }
    }
    \$look = @()
    foreach (\$n in @([string]\$state.host, 'dns.msftncsi.com')) {
        \$item = @{ name = \$n; ok = \$false; addresses = @(); latencyMs = \$null; error = \$null }
        if (\$n -match '^[A-Za-z0-9.-]{1,253}\$') {
            \$sw = [Diagnostics.Stopwatch]::StartNew()
            try {
                \$addrs = @([System.Net.Dns]::GetHostAddresses(\$n) | Select-Object -First 8 | ForEach-Object { [string]\$_.IPAddressToString })
                \$item['ok'] = (\$addrs.Count -gt 0); \$item['addresses'] = \$addrs
            }
            catch { \$item['error'] = (Get-Rem0teDiagErrText \$_) }
            \$item['latencyMs'] = [int]\$sw.ElapsedMilliseconds
        }
        else { \$item['error'] = 'Name not usable' }
        \$look += \$item
    }
    return @{ resolvers = @(\$res | Select-Object -First 8); lookups = \$look }
}
function Get-Rem0teDiagReboot {
    # The same four signals the signed agent's patch scan reads. Presence
    # only: the pending-rename value lists file paths and is never read.
    \$src = @()
    if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') { \$src += 'component_servicing' }
    if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') { \$src += 'windows_update' }
    try { \$sm = Get-Item -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -ErrorAction Stop; if (@(\$sm.GetValueNames()) -contains 'PendingFileRenameOperations') { \$src += 'pending_file_rename' } } catch {}
    try { if ([bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired) { \$src += 'update_agent' } } catch {}
    \$boot = \$null; \$up = \$null
    try { \$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop; if (\$os.LastBootUpTime) { \$boot = \$os.LastBootUpTime.ToUniversalTime().ToString('o'); \$up = [int]((Get-Date) - \$os.LastBootUpTime).TotalSeconds } } catch {}
    return @{ pending = (\$src.Count -gt 0); sources = \$src; lastBootAt = \$boot; uptimeSeconds = \$up }
}
# ---- Read-only palette (0.76): security, networking, maintenance ----------
# Thirteen more catalog keys. The same rules as the block above, and a
# build-time guard of their own (assertPaletteBlockSafe): Get-* cmdlets, CIM
# reads and two .NET network calls only; nothing is set, enabled, disabled,
# removed, started, stopped or restarted; no expression, script block or
# download. One process is run, w32tm.exe from System32 with the fixed
# arguments /query /status. Two keys take parameters (dns_lookup: a host
# name; tcp_port: a host, a port and a timeout), and both check them here
# against the same closed rules the portal and the database use before
# anything is resolved or dialled. Never read: BitLocker recovery passwords
# or protector ids, product keys, scheduled-task actions, command lines.
function Get-Rem0tePalText(\$v, [int]\$max) {
    if (\$null -eq \$v) { return \$null }
    \$x = (([string]\$v) -replace '[\\x00-\\x1F\\x7F]', ' ').Trim()
    if (\$x.Length -gt \$max) { \$x = \$x.Substring(0, \$max) }
    if (\$x.Length -eq 0) { return \$null }
    return \$x
}
function Get-Rem0tePalMatch(\$v, [string]\$re, [int]\$max) {
    \$x = Get-Rem0tePalText \$v \$max
    if (\$null -eq \$x -or \$x -notmatch \$re) { return \$null }
    return \$x
}
function Get-Rem0tePalIso(\$d) {
    if (\$null -eq \$d) { return \$null }
    try { return ([datetime]\$d).ToUniversalTime().ToString('o') } catch { return \$null }
}
function Get-Rem0tePalInt(\$v) {
    if (\$null -eq \$v) { return \$null }
    try { return [int64]\$v } catch { return \$null }
}
function Get-Rem0tePalBool(\$v) {
    if (\$null -eq \$v) { return \$null }
    if (\$v -is [bool]) { return \$v }
    \$s = [string]\$v
    if (\$s -eq 'True') { return \$true }
    if (\$s -eq 'False') { return \$false }
    return \$null
}
# The host-name rule, the same regular expression as the portal's
# HOSTNAME_RE_SOURCE and migration 0092's CHECK. A line break is refused
# separately: .NET's \$ also matches before a final newline.
function Test-Rem0tePalHost(\$v) {
    if (-not (\$v -is [string])) { return \$false }
    if (\$v.Length -lt 1 -or \$v.Length -gt 253) { return \$false }
    if (\$v -match '[\\r\\n]') { return \$false }
    return (\$v -cmatch '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\$')
}
# Exactly these property names, nothing more, nothing less.
function Test-Rem0tePalKeys(\$p, [string[]]\$names) {
    if (\$null -eq \$p) { return \$false }
    \$have = @()
    foreach (\$pp in @(\$p.PSObject.Properties)) { \$have += [string]\$pp.Name }
    if (\$have.Count -ne \$names.Count) { return \$false }
    foreach (\$n in \$names) { if (-not (\$have -ccontains \$n)) { return \$false } }
    return \$true
}
# 0.254 (sec.edr-integrations, §256): the products Windows Security Center
# lists, by display name and productState only. root/SecurityCenter2 exists
# on client Windows only (Microsoft's Security Center API supports no server
# edition), so a Windows Server, or a computer without the namespace, is
# 'not_available' on this edition, never "none installed". productState is
# sent as the number; the API decodes it, and says the decoding is unofficial.
function Get-Rem0tePalWscList([string]\$class) {
    \$rows = @()
    foreach (\$p in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName \$class -ErrorAction Stop | Select-Object -First 8)) {
        \$n = Get-Rem0tePalText \$p.displayName 128
        if (\$n) { \$rows += @{ name = \$n; productState = (Get-Rem0tePalInt \$p.productState) } }
    }
    return ,\$rows
}
function Get-Rem0tePalSecurityCenter {
    \$sc = @{ state = 'unreadable'; error = \$null; antivirus = @(); antispyware = @(); firewall = @() }
    \$pt = \$null
    try { \$pt = Get-Rem0tePalInt (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).ProductType }
    catch { \$sc['error'] = (Get-Rem0teDiagErrText \$_) }
    if (\$null -ne \$pt -and \$pt -ne 1) { \$sc['state'] = 'not_available'; \$sc['error'] = \$null; return \$sc }
    try {
        \$sc['antivirus'] = Get-Rem0tePalWscList 'AntiVirusProduct'
        \$sc['antispyware'] = Get-Rem0tePalWscList 'AntiSpywareProduct'
        \$sc['firewall'] = Get-Rem0tePalWscList 'FirewallProduct'
        \$sc['state'] = 'read'
        \$sc['error'] = \$null
    }
    catch {
        \$e = Get-Rem0teDiagErrText \$_
        if (\$e -match 'Invalid namespace|0x8004100E') { \$sc['state'] = 'not_available'; \$sc['error'] = \$null }
        else { \$sc['state'] = 'unreadable'; \$sc['error'] = \$e }
    }
    return \$sc
}
# 0.302 (sec.third-party-av-server): Windows Server has no Security Center, so there the services of a closed list of
# antivirus products are read instead (a name and its status, nothing else). The list is catalog.ts SERVER_AV_SERVICES.
function Get-Rem0tePalAvServices {
    \$rows = @()
    foreach (\$n in @('CSFalconService', 'SentinelAgent', 'SepMasterService', 'ekrn', 'EPSecurityService', 'ntrtscan', 'ds_agent', 'SAVService', 'SEDService', 'mfemms', 'WRSVC', 'MBAMService', 'CylanceSvc', 'CbDefense', 'cyserver')) {
        \$s = Get-Service -Name \$n -ErrorAction SilentlyContinue
        if (\$s) { \$rows += @{ service = \$n; status = (Get-Rem0tePalMatch \$s.Status '^[A-Za-z]{1,32}\$' 32) } }
    }
    return ,\$rows
}
function Get-Rem0tePalDefender {
    \$sc = Get-Rem0tePalSecurityCenter
    \$wsc = @{ securityCenter = \$sc; securityCenterRead = (\$sc['state'] -eq 'read'); registeredAntivirus = @(\$sc['antivirus']) }
    if (\$sc['state'] -eq 'not_available') { \$wsc['avServices'] = @(Get-Rem0tePalAvServices) }
    if (-not (Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue)) { return (@{ supported = \$false; reason = 'not_installed' } + \$wsc) }
    \$out = @{ supported = \$true } + \$wsc
    try { \$s = Get-MpComputerStatus -ErrorAction Stop }
    catch { return (@{ supported = \$false; reason = 'not_running'; error = (Get-Rem0teDiagErrText \$_) } + \$wsc) }
    \$out['amServiceEnabled'] = Get-Rem0tePalBool \$s.AMServiceEnabled
    \$out['antivirusEnabled'] = Get-Rem0tePalBool \$s.AntivirusEnabled
    \$out['realTimeProtectionEnabled'] = Get-Rem0tePalBool \$s.RealTimeProtectionEnabled
    \$out['behaviorMonitorEnabled'] = Get-Rem0tePalBool \$s.BehaviorMonitorEnabled
    \$out['isTamperProtected'] = Get-Rem0tePalBool \$s.IsTamperProtected
    \$out['runningMode'] = Get-Rem0tePalMatch \$s.AMRunningMode '^[A-Za-z ]{1,32}\$' 32
    \$out['signatureVersion'] = Get-Rem0tePalMatch \$s.AntivirusSignatureVersion '^[0-9.]{1,32}\$' 32
    \$out['signatureLastUpdated'] = Get-Rem0tePalIso \$s.AntivirusSignatureLastUpdated
    \$out['signatureAgeDays'] = Get-Rem0tePalInt \$s.AntivirusSignatureAge
    \$out['quickScanEndAt'] = Get-Rem0tePalIso \$s.QuickScanEndTime
    \$out['fullScanEndAt'] = Get-Rem0tePalIso \$s.FullScanEndTime
    return \$out
}
function Get-Rem0tePalFirewall {
    \$profiles = @()
    foreach (\$p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Select-Object -First 3)) {
        \$profiles += @{
            name = (Get-Rem0tePalMatch \$p.Name '^[A-Za-z]{1,16}\$' 16)
            enabled = (Get-Rem0tePalBool \$p.Enabled)
            defaultInbound = (Get-Rem0tePalMatch \$p.DefaultInboundAction '^[A-Za-z]{1,16}\$' 16)
            defaultOutbound = (Get-Rem0tePalMatch \$p.DefaultOutboundAction '^[A-Za-z]{1,16}\$' 16)
        }
    }
    \$cats = @()
    foreach (\$c in @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | Select-Object -First 16)) {
        \$n = Get-Rem0tePalMatch \$c.NetworkCategory '^[A-Za-z]{1,32}\$' 32
        if (\$n -and -not (\$cats -contains \$n)) { \$cats += \$n }
    }
    \$svc = Get-Service -Name 'mpssvc' -ErrorAction SilentlyContinue
    \$st = \$null
    if (\$svc) { \$st = Get-Rem0tePalMatch \$svc.Status '^[A-Za-z]{1,32}\$' 32 }
    # 0.302 (sec.third-party-firewall-judgement): the firewalls Security Center lists, as defender_status reads them.
    \$sc = Get-Rem0tePalSecurityCenter
    return @{ profiles = \$profiles; activeCategories = \$cats; serviceState = \$st; securityCenter = @{ state = \$sc['state']; error = \$sc['error']; firewall = @(\$sc['firewall']) } }
}
function Get-Rem0tePalBitLocker {
    if (-not (Get-Command -Name Get-BitLockerVolume -ErrorAction SilentlyContinue)) { return @{ supported = \$false; reason = 'not_installed' } }
    \$rows = @()
    try { \$rows = @(Get-BitLockerVolume -ErrorAction Stop | Select-Object -First 26) }
    catch { return @{ supported = \$false; reason = 'not_available'; error = (Get-Rem0teDiagErrText \$_) } }
    \$vols = @()
    foreach (\$v in \$rows) {
        # The protector TYPE only (Tpm, RecoveryPassword, ...). The protector
        # objects also carry the recovery password itself; nothing else of
        # them is read.
        \$types = @()
        foreach (\$kp in @(\$v.KeyProtector | Select-Object -First 16)) {
            \$t = Get-Rem0tePalMatch \$kp.KeyProtectorType '^[A-Za-z]{1,32}\$' 32
            if (\$t -and -not (\$types -contains \$t)) { \$types += \$t }
        }
        \$vols += @{
            mountPoint = (Get-Rem0tePalMatch \$v.MountPoint '^([A-Za-z]:|\\\\\\\\\\?\\\\Volume\\{[0-9A-Fa-f-]{36}\\}\\\\)\$' 64)
            volumeType = (Get-Rem0tePalMatch \$v.VolumeType '^[A-Za-z]{1,32}\$' 32)
            protectionStatus = (Get-Rem0tePalMatch \$v.ProtectionStatus '^[A-Za-z]{1,32}\$' 32)
            volumeStatus = (Get-Rem0tePalMatch \$v.VolumeStatus '^[A-Za-z]{1,32}\$' 32)
            lockStatus = (Get-Rem0tePalMatch \$v.LockStatus '^[A-Za-z]{1,32}\$' 32)
            encryptionMethod = (Get-Rem0tePalMatch \$v.EncryptionMethod '^[A-Za-z0-9]{1,32}\$' 32)
            encryptionPercentage = (Get-Rem0tePalInt \$v.EncryptionPercentage)
            protectorTypes = \$types
        }
    }
    return @{ supported = \$true; volumes = \$vols }
}
function Get-Rem0tePalBoot {
    \$sb = 'unknown'
    \$sbError = \$null
    try {
        if (Confirm-SecureBootUEFI -ErrorAction Stop) { \$sb = 'on' } else { \$sb = 'off' }
    }
    catch {
        if (\$_.Exception -is [System.PlatformNotSupportedException] -or [string]\$_.FullyQualifiedErrorId -like '*NotSupported*') { \$sb = 'unsupported' }
        \$sbError = Get-Rem0teDiagErrText \$_
    }
    \$tpm = @{ read = \$false; present = \$null; ready = \$null; enabled = \$null; activated = \$null; manufacturer = \$null; specVersion = \$null; error = \$null }
    try {
        \$t = Get-Tpm -ErrorAction Stop
        \$tpm['read'] = \$true
        \$tpm['present'] = Get-Rem0tePalBool \$t.TpmPresent
        \$tpm['ready'] = Get-Rem0tePalBool \$t.TpmReady
        \$tpm['enabled'] = Get-Rem0tePalBool \$t.TpmEnabled
        \$tpm['activated'] = Get-Rem0tePalBool \$t.TpmActivated
        \$tpm['manufacturer'] = Get-Rem0tePalMatch \$t.ManufacturerIdTxt '^[A-Za-z0-9 ._-]{1,32}\$' 32
    }
    catch { \$tpm['error'] = Get-Rem0teDiagErrText \$_ }
    try {
        \$w = Get-CimInstance -Namespace 'root/cimv2/Security/MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction Stop | Select-Object -First 1
        if (\$w) { \$tpm['specVersion'] = Get-Rem0tePalMatch \$w.SpecVersion '^[0-9., ]{1,32}\$' 32 }
    }
    catch {}
    return @{ secureBoot = \$sb; secureBootError = \$sbError; tpm = \$tpm }
}
function Get-Rem0tePalAdmins {
    # The local Administrators group by its well-known SID, so a translated
    # group name does not matter. Names, kind and source only; no SID leaves
    # the computer, only whether it is the built-in Administrator (-500).
    \$rows = @()
    \$how = 'localaccounts'
    \$err = \$null
    try {
        foreach (\$m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object -First 100)) {
            \$sid = [string]\$m.SID
            \$rows += @{
                name = (Get-Rem0tePalMatch \$m.Name '^[A-Za-z0-9 _.\$@\\\\-]{1,128}\$' 128)
                kind = (Get-Rem0tePalMatch \$m.ObjectClass '^[A-Za-z]{1,16}\$' 16)
                source = (Get-Rem0tePalMatch \$m.PrincipalSource '^[A-Za-z]{1,32}\$' 32)
                builtinAdministrator = (\$sid -like 'S-1-5-21-*-500')
            }
        }
    }
    catch {
        # Get-LocalGroupMember fails outright on one member it cannot resolve
        # (an orphaned or Entra ID SID); the CIM association does not.
        \$err = Get-Rem0teDiagErrText \$_
        \$how = 'cim'
        \$rows = @()
        try {
            \$g = Get-CimInstance -ClassName Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'" -ErrorAction Stop | Select-Object -First 1
            foreach (\$a in @(Get-CimAssociatedInstance -InputObject \$g -Association Win32_GroupUser -ErrorAction Stop | Select-Object -First 100)) {
                \$sid = [string]\$a.SID
                \$kind = 'User'
                if ([string]\$a.CimClass.CimClassName -eq 'Win32_Group') { \$kind = 'Group' }
                \$rows += @{
                    name = (Get-Rem0tePalMatch ([string]\$a.Domain + '\\' + [string]\$a.Name) '^[A-Za-z0-9 _.\$@\\\\-]{1,128}\$' 128)
                    kind = \$kind
                    source = \$null
                    builtinAdministrator = (\$sid -like 'S-1-5-21-*-500')
                }
            }
        }
        catch { \$how = 'none'; \$err = Get-Rem0teDiagErrText \$_ }
    }
    return @{ method = \$how; members = \$rows; error = \$err }
}
function Get-Rem0tePalDns(\$p) {
    if (-not (Test-Rem0tePalKeys \$p @('name'))) { throw 'The lookup takes exactly one parameter, name' }
    \$n = \$p.name
    if (-not (Test-Rem0tePalHost \$n)) { throw 'The name is not a valid host name' }
    \$res = @()
    foreach (\$c in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue)) {
        foreach (\$s in @(\$c.DNSServerSearchOrder)) {
            \$v = Get-Rem0tePalMatch \$s '^[0-9a-fA-F:.%]{2,64}\$' 64
            if (\$v -and -not (\$res -contains \$v)) { \$res += \$v }
        }
    }
    \$item = @{ name = \$n; ok = \$false; addresses = @(); latencyMs = \$null; error = \$null; timedOut = \$false }
    \$sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        # The system resolver (hosts file, cache, then DNS), as applications
        # see it, bounded at ten seconds.
        \$ar = [System.Net.Dns]::BeginGetHostAddresses(\$n, \$null, \$null)
        if (\$ar.AsyncWaitHandle.WaitOne(10000)) {
            \$addrs = @()
            foreach (\$a in @([System.Net.Dns]::EndGetHostAddresses(\$ar) | Select-Object -First 16)) {
                \$v = Get-Rem0tePalMatch \$a.IPAddressToString '^[0-9a-fA-F:.%]{2,64}\$' 64
                if (\$v) { \$addrs += \$v }
            }
            \$item['addresses'] = \$addrs
            \$item['ok'] = (\$addrs.Count -gt 0)
        }
        else { \$item['timedOut'] = \$true; \$item['error'] = 'No answer within 10 seconds' }
    }
    catch { \$item['error'] = (Get-Rem0teDiagErrText \$_) }
    \$item['latencyMs'] = [int]\$sw.ElapsedMilliseconds
    return @{ resolvers = @(\$res | Select-Object -First 8); lookup = \$item }
}
function Get-Rem0tePalTcp(\$p) {
    if (-not (Test-Rem0tePalKeys \$p @('host', 'port', 'timeoutSeconds'))) { throw 'The test takes exactly three parameters: host, port, timeoutSeconds' }
    \$h = \$p.host
    if (-not (Test-Rem0tePalHost \$h)) { throw 'The host is not a valid host name' }
    \$port = \$p.port
    if (-not (\$port -is [int] -or \$port -is [long]) -or \$port -lt 1 -or \$port -gt 65535) { throw 'The port must be a whole number from 1 to 65535' }
    \$to = \$p.timeoutSeconds
    if (-not (\$to -is [int] -or \$to -is [long]) -or -not (@(1, 2, 3, 5, 10) -contains [int]\$to)) { throw 'The timeout must be 1, 2, 3, 5 or 10 seconds' }
    # A connect and a close: no byte is sent or read.
    \$r = @{ host = \$h; port = [int]\$port; timeoutSeconds = [int]\$to; outcome = 'error'; latencyMs = \$null; remoteAddress = \$null; socketError = \$null; error = \$null }
    \$tc = New-Object System.Net.Sockets.TcpClient
    \$sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        \$ar = \$tc.BeginConnect(\$h, [int]\$port, \$null, \$null)
        if (\$ar.AsyncWaitHandle.WaitOne([int]\$to * 1000)) {
            \$tc.EndConnect(\$ar)
            \$r['outcome'] = 'open'
            \$r['latencyMs'] = [int]\$sw.ElapsedMilliseconds
            try { \$r['remoteAddress'] = Get-Rem0tePalMatch \$tc.Client.RemoteEndPoint.Address.IPAddressToString '^[0-9a-fA-F:.%]{2,64}\$' 64 } catch {}
        }
        else { \$r['outcome'] = 'timeout'; \$r['error'] = ('No answer within ' + [int]\$to + ' seconds') }
    }
    catch {
        \$e = \$_.Exception
        while (\$e.InnerException) { \$e = \$e.InnerException }
        if (\$e -is [System.Net.Sockets.SocketException]) {
            \$code = [int]\$e.ErrorCode
            \$r['socketError'] = \$code
            if (\$code -eq 10061) { \$r['outcome'] = 'refused' }
            elseif (\$code -eq 11001 -or \$code -eq 11004) { \$r['outcome'] = 'not_resolved' }
            elseif (\$code -eq 10060) { \$r['outcome'] = 'timeout' }
            elseif (\$code -eq 10065 -or \$code -eq 10051) { \$r['outcome'] = 'unreachable' }
        }
        \$r['error'] = (Get-Rem0teDiagErrText \$_)
        \$r['latencyMs'] = [int]\$sw.ElapsedMilliseconds
    }
    finally { \$tc.Close() }
    return \$r
}
function Get-Rem0tePalRoutes {
    \$all = @(Get-NetRoute -ErrorAction Stop)
    \$out = @()
    foreach (\$r in @(\$all | Sort-Object -Property RouteMetric | Select-Object -First 400)) {
        \$d = Get-Rem0tePalMatch \$r.DestinationPrefix '^[0-9a-fA-F:.%]{2,64}/[0-9]{1,3}\$' 70
        if (\$null -eq \$d) { continue }
        # Multicast and broadcast routes are the same on every computer.
        if (\$d -like 'ff00::/8' -or \$d -like '224.0.0.0/4' -or \$d -like '255.255.255.255/32') { continue }
        if (\$out.Count -ge 200) { break }
        \$out += @{
            destination = \$d
            nextHop = (Get-Rem0tePalMatch \$r.NextHop '^[0-9a-fA-F:.%]{2,64}\$' 64)
            interfaceAlias = (Get-Rem0tePalText \$r.InterfaceAlias 128)
            routeMetric = (Get-Rem0tePalInt \$r.RouteMetric)
            addressFamily = (Get-Rem0tePalMatch \$r.AddressFamily '^IPv[46]\$' 8)
        }
    }
    return @{ routeCount = [int]\$all.Count; routes = \$out }
}
# One w32tm /query /status field: by its English label, else by its line.
function Get-Rem0tePalW32(\$byLabel, \$vals, [string]\$label, [int]\$pos) {
    if (\$byLabel.ContainsKey(\$label)) { return [string]\$byLabel[\$label] }
    if (\$pos -lt \$vals.Count) { return [string]\$vals[\$pos].value }
    return ''
}
function Get-Rem0tePalTime {
    # w32tm.exe from System32 with fixed arguments: the time service's own
    # view of its last sync. Its labels are translated on non-English
    # Windows, so lines are matched by position as well as by label.
    \$par = \$null
    try { \$par = Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters' -ErrorAction Stop } catch {}
    \$type = \$null; \$ntp = \$null
    if (\$par) {
        \$type = Get-Rem0tePalMatch \$par.Type '^[A-Za-z0-9]{1,16}\$' 16
        \$ntp = Get-Rem0tePalMatch \$par.NtpServer '^[A-Za-z0-9.,: -]{1,256}\$' 256
    }
    \$svc = Get-Service -Name 'W32Time' -ErrorAction SilentlyContinue
    \$svcState = \$null; \$svcStart = \$null
    if (\$svc) { \$svcState = Get-Rem0tePalMatch \$svc.Status '^[A-Za-z]{1,32}\$' 32; \$svcStart = Get-Rem0tePalMatch \$svc.StartType '^[A-Za-z]{1,32}\$' 32 }
    \$q = @{ ran = \$false; exitCode = \$null; leapIndicator = \$null; stratum = \$null; lastSyncAt = \$null; source = \$null; pollSeconds = \$null }
    \$w32tm = Join-Path ([Environment]::SystemDirectory) 'w32tm.exe'
    if (Test-Path -LiteralPath \$w32tm -PathType Leaf) {
        \$lines = @(& \$w32tm '/query' '/status' | Select-Object -First 40)
        \$q['ran'] = \$true
        \$q['exitCode'] = [int]\$LASTEXITCODE
        \$vals = @()
        foreach (\$l in \$lines) { \$s = [string]\$l; \$i = \$s.IndexOf(':'); if (\$i -gt 0) { \$vals += @{ label = \$s.Substring(0, \$i).Trim(); value = \$s.Substring(\$i + 1).Trim() } } }
        if (\$q['exitCode'] -eq 0 -and \$vals.Count -ge 8) {
            \$byLabel = @{}
            foreach (\$v in \$vals) { \$byLabel[\$v.label] = \$v.value }
            \$li = Get-Rem0tePalW32 \$byLabel \$vals 'Leap Indicator' 0
            if (\$li -match '^\\s*([0-3])') { \$q['leapIndicator'] = [int]\$Matches[1] }
            \$stv = Get-Rem0tePalW32 \$byLabel \$vals 'Stratum' 1
            if (\$stv -match '^\\s*([0-9]{1,2})') { \$q['stratum'] = [int]\$Matches[1] }
            \$ls = Get-Rem0tePalW32 \$byLabel \$vals 'Last Successful Sync Time' 6
            try { \$q['lastSyncAt'] = ([datetime]::Parse(\$ls, [Globalization.CultureInfo]::CurrentCulture)).ToUniversalTime().ToString('o') } catch {}
            \$q['source'] = Get-Rem0tePalMatch (Get-Rem0tePalW32 \$byLabel \$vals 'Source' 7) '^[A-Za-z0-9 .,:()_-]{1,128}\$' 128
            \$pi = Get-Rem0tePalW32 \$byLabel \$vals 'Poll Interval' 8
            if (\$pi -match '\\(([0-9]{1,7})s\\)') { \$q['pollSeconds'] = [int]\$Matches[1] }
        }
    }
    return @{ type = \$type; ntpServer = \$ntp; serviceState = \$svcState; serviceStart = \$svcStart; status = \$q }
}
function Get-Rem0tePalActivation {
    # Windows' own licence rows (its application id), status and grace only.
    # The partial product key is in the filter and never in the result.
    \$rows = @()
    foreach (\$l in @(Get-CimInstance -ClassName SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -ErrorAction Stop | Select-Object -First 4)) {
        \$rows += @{
            name = (Get-Rem0tePalText \$l.Name 128)
            channel = (Get-Rem0tePalMatch \$l.ProductKeyChannel '^[A-Za-z0-9_:. -]{1,32}\$' 32)
            licenseStatus = (Get-Rem0tePalInt \$l.LicenseStatus)
            graceMinutes = (Get-Rem0tePalInt \$l.GracePeriodRemaining)
        }
    }
    return @{ products = \$rows }
}
function Get-Rem0tePalShutdowns {
    # Last 30 days of the System log: Kernel-Power 41 (rebooted without a
    # clean shutdown), EventLog 6008 (the previous shutdown was unexpected)
    # and WER 1001 (rebooted from a bugcheck). Times, kinds and the bugcheck
    # code only; no message text, so View computers is enough.
    \$since = (Get-Date).AddDays(-30)
    \$ev = @()
    try { \$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = @(41, 6008, 1001); StartTime = \$since } -MaxEvents 200 -ErrorAction Stop) }
    catch { if (\$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    \$out = @()
    foreach (\$e in \$ev) {
        \$prov = [string]\$e.ProviderName
        \$kind = \$null
        if (\$e.Id -eq 41 -and \$prov -eq 'Microsoft-Windows-Kernel-Power') { \$kind = 'kernel_power' }
        elseif (\$e.Id -eq 6008 -and \$prov -eq 'EventLog') { \$kind = 'unexpected_shutdown' }
        elseif (\$e.Id -eq 1001 -and (\$prov -eq 'Microsoft-Windows-WER-SystemErrorReporting' -or \$prov -eq 'BugCheck')) { \$kind = 'bugcheck' }
        if (\$null -eq \$kind) { continue }
        \$code = \$null
        try {
            \$first = \$e.Properties[0].Value
            if (\$kind -eq 'kernel_power' -and \$null -ne \$first -and [int64]\$first -gt 0) { \$code = ('0x{0:X8}' -f [int64]\$first) }
            if (\$kind -eq 'bugcheck' -and ([string]\$first) -match '^(0x[0-9A-Fa-f]{8})') { \$code = \$Matches[1].ToUpper().Replace('0X', '0x') }
        }
        catch {}
        \$out += @{ at = (Get-Rem0tePalIso \$e.TimeCreated); kind = \$kind; eventId = [int]\$e.Id; bugcheckCode = \$code }
        if (\$out.Count -ge 50) { break }
    }
    return @{ windowDays = 30; events = \$out }
}
function Get-Rem0tePalTasks {
    # Names, folder, state, author, run-as account and last and next run.
    # A task's actions (what it runs, with its arguments) are never read.
    \$all = @(Get-ScheduledTask -ErrorAction Stop)
    \$ms = 0
    \$out = @()
    foreach (\$t in \$all) {
        \$path = [string]\$t.TaskPath
        if (\$path -like '\\Microsoft\\*') { \$ms++; continue }
        if (\$out.Count -ge 300) { continue }
        \$info = \$null
        try { \$info = Get-ScheduledTaskInfo -InputObject \$t -ErrorAction Stop } catch {}
        \$last = \$null; \$next = \$null; \$res = \$null
        if (\$info) { \$last = Get-Rem0tePalIso \$info.LastRunTime; \$next = Get-Rem0tePalIso \$info.NextRunTime; \$res = Get-Rem0tePalInt \$info.LastTaskResult }
        \$runAs = \$null
        if (\$t.Principal) { \$runAs = Get-Rem0tePalMatch \$t.Principal.UserId '^[A-Za-z0-9 _.\$@\\\\-]{1,128}\$' 128 }
        \$out += @{
            path = (Get-Rem0tePalText \$path 256)
            name = (Get-Rem0tePalText \$t.TaskName 256)
            state = (Get-Rem0tePalMatch \$t.State '^[A-Za-z]{1,16}\$' 16)
            author = (Get-Rem0tePalText \$t.Author 128)
            runAs = \$runAs
            lastRunAt = \$last
            lastResult = \$res
            nextRunAt = \$next
        }
    }
    return @{ taskCount = [int]\$all.Count; microsoftTasks = \$ms; tasks = \$out }
}
function Get-Rem0tePalSessions {
    # Who is signed in: the owner of each session's Explorer. A session with
    # another shell, or none, is not seen; the result says how it was read.
    \$namesRead = \$true
    \$ps = @()
    try { \$ps = @(Get-Process -Name 'explorer' -IncludeUserName -ErrorAction Stop) }
    catch { \$namesRead = \$false; \$ps = @(Get-Process -Name 'explorer' -ErrorAction SilentlyContinue) }
    \$seen = @{}
    \$out = @()
    foreach (\$pr in @(\$ps | Select-Object -First 64)) {
        \$sid = [int]\$pr.SessionId
        if (\$seen.ContainsKey(\$sid)) { continue }
        \$seen[\$sid] = \$true
        \$u = \$null
        if (\$namesRead) { \$u = Get-Rem0tePalMatch \$pr.UserName '^[A-Za-z0-9 _.\$@\\\\-]{1,128}\$' 128 }
        \$since = \$null
        try { \$since = Get-Rem0tePalIso \$pr.StartTime } catch {}
        \$out += @{ sessionId = \$sid; user = \$u; since = \$since }
    }
    return @{ method = 'explorer'; userNamesRead = \$namesRead; sessions = \$out }
}
# 0.120: security_baseline (sec.assessment-windows). Registry values, the SMB
# server's configuration, Device Guard, the Guest account, Defender's
# preferences and the listening TCP ports - all read, nothing set. Each
# registry value comes back as set (with its number), absent (the key exists,
# the value does not), nokey or unreadable, so the server never mistakes an
# unread value for a default. Exclusion lists are only counted: no path,
# extension or process name of an exclusion leaves the device. Listening
# ports carry the owning process's name only, never its path or command line.
function Get-Rem0tePalReg([string]\$path, [string]\$name) {
    if (-not (Test-Path -LiteralPath \$path)) { return @{ state = 'nokey'; value = \$null } }
    \$p = \$null
    try { \$p = Get-ItemProperty -LiteralPath \$path -ErrorAction Stop }
    catch { return @{ state = 'unreadable'; value = \$null } }
    \$prop = \$p.PSObject.Properties[\$name]
    if (\$null -eq \$prop) { return @{ state = 'absent'; value = \$null } }
    return @{ state = 'set'; value = (Get-Rem0tePalInt \$prop.Value) }
}
# 0.313 (sec.device-control-sources, §239): a Removable Storage Access
# Custom Classes list - each value's data only when it is a class GUID, at
# most 32; no other value, name or data leaves the device.
function Get-Rem0tePalGuidList([string]\$path) {
    if (-not (Test-Path -LiteralPath \$path)) { return @{ state = 'nokey'; guids = @() } }
    \$p = \$null
    try { \$p = Get-ItemProperty -LiteralPath \$path -ErrorAction Stop }
    catch { return @{ state = 'unreadable'; guids = @() } }
    \$g = @()
    foreach (\$pr in @(\$p.PSObject.Properties)) {
        if ([string]\$pr.Name -like 'PS*') { continue }
        if (\$g.Count -ge 32) { break }
        \$v = Get-Rem0tePalMatch \$pr.Value '^\\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\}\$' 38
        if (\$null -ne \$v) { \$g += \$v.ToUpper() }
    }
    return @{ state = 'set'; guids = \$g }
}
# How many items a Defender list holds. The items are never returned; a list
# Windows hides from this account ("N/A: Must be an administrator...") is no count.
function Get-Rem0tePalCount(\$v) {
    if (\$null -eq \$v) { return 0 }
    \$a = @(\$v)
    if (\$a.Count -eq 1 -and ([string]\$a[0]) -like 'N/A*') { return \$null }
    return [int]\$a.Count
}
# 0.128 (§121): whether a value exists, for who-manages-it. Presence only:
# the value's content is never read, so nothing it holds leaves the device.
function Get-Rem0tePalPresent([string]\$path, [string]\$name) {
    if (-not (Test-Path -LiteralPath \$path)) { return 'nokey' }
    \$p = \$null
    try { \$p = Get-ItemProperty -LiteralPath \$path -ErrorAction Stop }
    catch { return 'unreadable' }
    if (\$null -eq \$p.PSObject.Properties[\$name]) { return 'absent' }
    return 'set'
}
# 0.147 (§139): whether the device is enrolled in an MDM, as one more
# authority signal. Presence only: each enrolment under Enrollments whose
# name is a GUID (at most 64) is asked, through the presence read above, whether
# it has a discovery service address, the mark of an MDM enrolment. The
# address, the UPN, the provider and every id are never read, and no key
# name leaves the device: the answer is one closed word (set when one
# enrolment has it, absent when none does, nokey, unreadable).
function Get-Rem0tePalEnrolment {
    \$root = 'HKLM:\\SOFTWARE\\Microsoft\\Enrollments'
    if (-not (Test-Path -LiteralPath \$root)) { return 'nokey' }
    \$kids = \$null
    try { \$kids = @(Get-ChildItem -LiteralPath \$root -ErrorAction Stop) }
    catch { return 'unreadable' }
    \$seen = 0
    \$unread = \$false
    foreach (\$k in \$kids) {
        if (\$k.PSChildName -notmatch '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\$') { continue }
        if (\$seen -ge 64) { break }
        \$seen++
        \$st = Get-Rem0tePalPresent (\$root + '\\' + \$k.PSChildName) 'DiscoveryServiceFullURL'
        if (\$st -eq 'set') { return 'set' }
        if (\$st -eq 'unreadable') { \$unread = \$true }
    }
    if (\$unread) { return 'unreadable' }
    return 'absent'
}
# 0.282 (mdm.endpoint-correlation, §289): who this computer is to Entra and
# to its MDM, read here so that nothing ever has to ask Microsoft Graph or
# Intune. dsregcmd.exe from System32, with the one fixed argument /status:
# of its output only four fields are kept, each by its exact label and a
# closed shape (AzureAdJoined, DomainJoined and WorkplaceJoined as YES or NO,
# DeviceId as a GUID); the tenant, the user, the certificate and every other
# line stay on the device. Then the enrolments under Enrollments (GUID
# names only, at most 64): an enrolment whose ProviderID (a closed charset)
# has an EntDMID under DMClient\\<ProviderID> (the MDM's own id for this
# computer, a GUID) is an MDM's, and for the first one its key name (the
# enrolment id), ProviderID and EntDMID are kept. Two values read by name;
# never the discovery address, the UPN or any other value.
function Get-Rem0tePalIdentity {
    \$ds = @{ ran = \$false; exitCode = \$null; azureAdJoined = \$null; domainJoined = \$null; workplaceJoined = \$null; deviceId = \$null }
    # A failure here (no System32, a dsregcmd that cannot start) leaves dsreg
    # unread, which the server reads as unknown, and never costs the baseline.
    \$dsreg = \$null
    try { \$dsreg = Join-Path ([Environment]::SystemDirectory) 'dsregcmd.exe' } catch { \$dsreg = \$null }
    if (\$dsreg -and (Test-Path -LiteralPath \$dsreg -PathType Leaf)) {
        \$dsLines = @()
        try {
        \$dsLines = @(& \$dsreg '/status' | Select-Object -First 200)
        \$ds['ran'] = \$true
        \$ds['exitCode'] = [int]\$LASTEXITCODE
        } catch { \$dsLines = @(); \$ds['ran'] = \$false; \$ds['exitCode'] = \$null }
        foreach (\$l in \$dsLines) {
            \$s = [string]\$l
            if (\$s -match '^\\s*(AzureAdJoined|DomainJoined|WorkplaceJoined)\\s*:\\s*(YES|NO)\\s*\$') {
                \$yes = (\$Matches[2] -eq 'YES')
                if (\$Matches[1] -eq 'AzureAdJoined') { \$ds['azureAdJoined'] = \$yes }
                elseif (\$Matches[1] -eq 'DomainJoined') { \$ds['domainJoined'] = \$yes }
                else { \$ds['workplaceJoined'] = \$yes }
            }
            elseif (\$null -eq \$ds['deviceId'] -and \$s -match '^\\s*DeviceId\\s*:\\s*([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\\s*\$') {
                \$ds['deviceId'] = \$Matches[1]
            }
        }
    }
    \$md = @{ state = 'nokey'; enrollmentId = \$null; provider = \$null; deviceId = \$null; count = 0 }
    \$root = 'HKLM:\\SOFTWARE\\Microsoft\\Enrollments'
    if (Test-Path -LiteralPath \$root) {
        \$kids = \$null
        try { \$kids = @(Get-ChildItem -LiteralPath \$root -ErrorAction Stop) }
        catch { \$md['state'] = 'unreadable' }
        if (\$null -ne \$kids) {
            \$md['state'] = 'absent'
            \$seen = 0
            foreach (\$k in \$kids) {
                if (\$k.PSChildName -notmatch '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\$') { continue }
                if (\$seen -ge 64) { break }
                \$seen++
                \$key = \$root + '\\' + \$k.PSChildName
                \$pv = \$null
                try { \$pv = Get-ItemProperty -LiteralPath \$key -Name 'ProviderID' -ErrorAction Stop } catch { continue }
                if (\$null -eq \$pv) { continue }
                \$prov = Get-Rem0tePalMatch \$pv.ProviderID '^[A-Za-z0-9 ._-]{1,64}\$' 64
                if (\$null -eq \$prov) { continue }
                \$dm = \$null
                try { \$dm = Get-ItemProperty -LiteralPath (\$key + '\\DMClient\\' + \$prov) -Name 'EntDMID' -ErrorAction Stop } catch { continue }
                if (\$null -eq \$dm) { continue }
                \$dmid = Get-Rem0tePalMatch \$dm.EntDMID '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\$' 36
                if (\$null -eq \$dmid) { continue }
                \$md['count'] = \$md['count'] + 1
                if (\$md['count'] -gt 1) { continue }
                \$md['state'] = 'set'
                \$md['enrollmentId'] = [string]\$k.PSChildName
                \$md['provider'] = \$prov
                \$md['deviceId'] = \$dmid
            }
        }
    }
    return @{ read = \$true; dsreg = \$ds; mdm = \$md }
}
# 0.243 (sec.device-control, §239): removable-storage policy and application
# control, reported only - nothing here sets, adds or removes anything. Each
# registry value (id, path, value) is read through Get-Rem0tePalReg, so it
# comes back set, absent, nokey or unreadable and is never a default.
# AppLocker's effective policy is read as XML and only each rule
# collection's type, enforcement mode and rule count leave the device: never
# a rule, a path, a publisher, a hash or a user. The Application Identity
# service is read for its state (AppLocker enforces nothing without it), and
# App Control for Business (WDAC) for its two code integrity enforcement
# states, from Device Guard. A read that fails says so with its error; the
# server reads it as unknown, never as allowed or blocked.
function Get-Rem0tePalDeviceControl {
    \$rs = @{}
    foreach (\$s in @(
    ,@('denyAll', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices', 'Deny_All')
    ,@('removableDisksRead', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Read')
    ,@('removableDisksWrite', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Write')
    ,@('removableDisksExecute', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Execute')
    ,@('cdDvdRead', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f56308-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Read')
    ,@('cdDvdWrite', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f56308-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Write')
    ,@('cdDvdExecute', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f56308-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Execute')
    ,@('wpdRead', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{6AC27878-A6FA-4155-BA85-F98F491D4F33}', 'Deny_Read')
    ,@('wpdWrite', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{6AC27878-A6FA-4155-BA85-F98F491D4F33}', 'Deny_Write')
    ,@('tapeRead', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f5630b-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Read')
    ,@('tapeWrite', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f5630b-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Write')
    ,@('tapeExecute', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f5630b-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Execute')
    ,@('floppyRead', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f56311-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Read')
    ,@('floppyWrite', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f56311-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Write')
    ,@('floppyExecute', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f56311-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Execute')
    ,@('mdmRemovableDiskDenyWrite', 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\Storage', 'RemovableDiskDenyWriteAccess')
    ,@('usbstorStart', 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR', 'Start')
    )) {
        \$rs[\$s[0]] = Get-Rem0tePalReg \$s[1] \$s[2]
    }
    \$al = @{ read = \$false; collections = @(); error = \$null }
    if (Get-Command -Name Get-AppLockerPolicy -ErrorAction SilentlyContinue) {
        try {
            [xml]\$doc = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop
            \$cols = @()
            foreach (\$rc in @(\$doc.AppLockerPolicy.RuleCollection)) {
                if (\$null -eq \$rc) { continue }
                \$n = 0
                foreach (\$k in @(\$rc.ChildNodes)) { if ([string]\$k.LocalName -like '*Rule') { \$n++ } }
                \$cols += @{ type = (Get-Rem0tePalMatch \$rc.Type '^[A-Za-z]{1,16}\$' 16); mode = (Get-Rem0tePalMatch \$rc.EnforcementMode '^[A-Za-z]{1,16}\$' 16); rules = \$n }
            }
            \$al = @{ read = \$true; collections = \$cols; error = \$null }
        }
        catch { \$al['error'] = Get-Rem0teDiagErrText \$_ }
    }
    else { \$al['error'] = 'Get-AppLockerPolicy is not available on this computer.' }
    \$svc = @{ read = \$false; status = \$null; startType = \$null; error = \$null }
    try {
        \$g = Get-Service -Name 'AppIDSvc' -ErrorAction Stop
        \$svc = @{ read = \$true; status = (Get-Rem0tePalMatch \$g.Status '^[A-Za-z]{1,24}\$' 24); startType = (Get-Rem0tePalMatch \$g.StartType '^[A-Za-z]{1,24}\$' 24); error = \$null }
    }
    catch { \$svc['error'] = Get-Rem0teDiagErrText \$_ }
    \$ci = @{ read = \$false; kernel = \$null; usermode = \$null; error = \$null }
    try {
        \$d = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop | Select-Object -First 1
        if (\$d) { \$ci = @{ read = \$true; kernel = (Get-Rem0tePalInt \$d.CodeIntegrityPolicyEnforcementStatus); usermode = (Get-Rem0tePalInt \$d.UsermodeCodeIntegrityPolicyEnforcementStatus); error = \$null } }
        else { \$ci['error'] = 'Win32_DeviceGuard returned nothing.' }
    }
    catch { \$ci['error'] = Get-Rem0teDiagErrText \$_ }
    # 0.313 (sec.device-control-sources, §239): the sources 0.243 did not
    # read, each still only read. The second WPD class key; the Custom
    # Classes switches and their lists (class GUIDs only); Defender for
    # Endpoint device control's two policy values (on, and the default
    # enforcement; its rules are not read); and, for each signed-in account's
    # loaded hive (at most 20), the per-user Deny_All and Removable Disks
    # Deny write - counted, never named.
    \$more = @{}
    foreach (\$s in @(
    ,@('wpdSecondRead', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}', 'Deny_Read')
    ,@('wpdSecondWrite', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}', 'Deny_Write')
    ,@('customDenyRead', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\Custom\\Deny_Read', 'Deny_Read')
    ,@('customDenyWrite', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\Custom\\Deny_Write', 'Deny_Write')
    ,@('defenderDcEnabled', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Policy Manager', 'DeviceControlEnabled')
    ,@('defenderDcDefault', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Policy Manager', 'DefaultEnforcement')
    )) {
        \$more[\$s[0]] = Get-Rem0tePalReg \$s[1] \$s[2]
    }
    \$lists = @{
        denyRead = (Get-Rem0tePalGuidList 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\Custom\\Deny_Read\\List')
        denyWrite = (Get-Rem0tePalGuidList 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\Custom\\Deny_Write\\List')
    }
    \$pu = @{ read = \$false; accounts = 0; unreadable = 0; denyAll = 0; diskWrite = 0; denied = 0; error = \$null }
    try {
        \$hives = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop)
        \$pu['read'] = \$true
        foreach (\$hk in \$hives) {
            \$sid = [string]\$hk.PSChildName
            if (\$sid -cnotmatch '^S-1-5-21(-[0-9]{1,10}){4}\$') { continue }
            if (\$pu['accounts'] -ge 20) { break }
            \$pu['accounts'] = \$pu['accounts'] + 1
            \$ur = 'Registry::HKEY_USERS\\' + \$sid + '\\Software\\Policies\\Microsoft\\Windows\\RemovableStorageDevices'
            \$ua = Get-Rem0tePalReg \$ur 'Deny_All'
            \$uw = Get-Rem0tePalReg (\$ur + '\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}') 'Deny_Write'
            if (\$ua['state'] -eq 'unreadable' -or \$uw['state'] -eq 'unreadable') { \$pu['unreadable'] = \$pu['unreadable'] + 1 }
            if (\$ua['state'] -eq 'set' -and \$ua['value'] -eq 1) { \$pu['denyAll'] = \$pu['denyAll'] + 1 }
            if (\$uw['state'] -eq 'set' -and \$uw['value'] -eq 1) { \$pu['diskWrite'] = \$pu['diskWrite'] + 1 }
            if ((\$ua['state'] -eq 'set' -and \$ua['value'] -eq 1) -or (\$uw['state'] -eq 'set' -and \$uw['value'] -eq 1)) { \$pu['denied'] = \$pu['denied'] + 1 }
        }
    }
    catch { \$pu['error'] = Get-Rem0teDiagErrText \$_ }
    return @{ removableStorage = \$rs; appLocker = \$al; appIdService = \$svc; codeIntegrity = \$ci; sources = @{ values = \$more; customLists = \$lists; perUser = \$pu } }
}
# 0.321 (sec.device-control-citool, §86; the owner's decision of 2026-12-29):
# App Control for Business (WDAC) policies from CiTool's own list. System32's
# CiTool.exe with the one fixed argument line -lp -json (list the policies;
# it reads, never changes one), started once without a shell, read for at
# most 15 seconds (then stopped) and 256 KB. Of each policy only its id, its
# base policy's id, whether it is signed, a system policy, on disk and in
# effect, and from its options whether it is in audit mode and covers user
# mode, leave the device: never its name, version or any other option, and
# at most 64 policies. No CiTool (before Windows 11 22H2), a CiTool that did
# not finish, exited non-zero or answered something else leaves the list
# unread, which the server reads as unknown.
function Get-Rem0tePalCiBool([string]\$seg, [string]\$name) {
    if (\$seg -match ('"' + \$name + '"\\s*:\\s*(true|false)')) { return (\$Matches[1] -eq 'true') }
    return \$null
}
function Get-Rem0tePalCiPolicies {
    \$out = @{ read = \$false; ran = \$false; exitCode = \$null; total = 0; policies = @(); error = \$null }
    \$citool = \$null
    try { \$citool = Join-Path ([Environment]::SystemDirectory) 'CiTool.exe' } catch { \$citool = \$null }
    if (-not \$citool -or -not (Test-Path -LiteralPath \$citool -PathType Leaf)) { \$out['error'] = 'CiTool is not on this computer (Windows 11 22H2 and later have it).'; return \$out }
    \$txt = \$null
    try {
        \$ciPsi = [Diagnostics.ProcessStartInfo]@{ FileName = \$citool; Arguments = '-lp -json'; UseShellExecute = \$false; RedirectStandardOutput = \$true; CreateNoWindow = \$true }
        \$ciProc = [Diagnostics.Process]::Start(\$ciPsi)
        \$out['ran'] = \$true
        \$ciRead = \$ciProc.StandardOutput.ReadToEndAsync()
        if (-not \$ciProc.WaitForExit(15000)) {
            try { \$ciProc.Kill() } catch { \$null = \$_ }
            \$out['error'] = 'CiTool did not finish within 15 seconds and was stopped.'
        }
        elseif (-not \$ciRead.Wait(5000)) { \$out['error'] = 'The output of CiTool could not be read.' }
        else {
            \$out['exitCode'] = [int]\$ciProc.ExitCode
            \$txt = [string]\$ciRead.Result
        }
    }
    catch { \$out['error'] = Get-Rem0teDiagErrText \$_ }
    if (\$null -eq \$txt) { return \$out }
    if (\$out['exitCode'] -ne 0) { \$out['error'] = ('CiTool exited with code ' + [string]\$out['exitCode'] + '.'); return \$out }
    if (\$txt.Length -gt 262144) { \$out['error'] = 'CiTool answered more than 256 KB.'; return \$out }
    if (\$txt -notmatch '"Policies"\\s*:\\s*\\[') { \$out['error'] = 'CiTool did not answer with its list of policies.'; return \$out }
    # A name is free text and may hold a brace: blanked before the list is
    # cut into one piece per policy; a braced GUID is unbraced.
    \$body = \$txt -replace '"FriendlyName"\\s*:\\s*"(?:[^"\\\\]|\\\\.)*"', '"FriendlyName":""'
    \$body = \$body -replace '"\\{([0-9A-Fa-f-]{36})\\}"', '"\$1"'
    \$guid = '([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})'
    \$pols = @()
    \$n = 0
    foreach (\$seg in @(\$body -split '\\}')) {
        if (\$seg -notmatch ('"PolicyID"\\s*:\\s*"' + \$guid + '"')) { continue }
        \$n++
        if (\$pols.Count -ge 64) { continue }
        \$cpId = ([string]\$Matches[1]).ToUpper()
        \$cpBase = \$null
        if (\$seg -match ('"BasePolicyID"\\s*:\\s*"' + \$guid + '"')) { \$cpBase = ([string]\$Matches[1]).ToUpper() }
        \$audit = \$null; \$umci = \$null
        if (\$seg -match '"PolicyOptions"\\s*:\\s*[\\["]') { \$audit = (\$seg -match '"Enabled:Audit Mode"'); \$umci = (\$seg -match '"Enabled:UMCI"') }
        \$pols += @{ id = \$cpId; baseId = \$cpBase; signed = (Get-Rem0tePalCiBool \$seg 'IsSignedPolicy'); system = (Get-Rem0tePalCiBool \$seg 'IsSystemPolicy'); onDisk = (Get-Rem0tePalCiBool \$seg 'IsOnDisk'); enforced = (Get-Rem0tePalCiBool \$seg 'IsEnforced'); authorized = (Get-Rem0tePalCiBool \$seg 'IsAuthorized'); audit = \$audit; umci = \$umci }
    }
    \$out['read'] = \$true
    \$out['total'] = \$n
    \$out['policies'] = \$pols
    return \$out
}
# 0.268 (sec.local-admin-passwords, §271): whether Windows LAPS or legacy
# Microsoft LAPS manages local administrator passwords here. Each Windows LAPS
# policy root's BackupDirectory (CSP, Group Policy, local configuration) and
# legacy LAPS's AdmPwdEnabled, nothing else: no password, account or
# attribute. A read that fails says so; the server reads it as unknown.
function Get-Rem0tePalLapsPolicy {
    \$l = @{}
    foreach (\$s in @(
    ,@('cspBackupDirectory', 'HKLM:\\SOFTWARE\\Microsoft\\Policies\\LAPS', 'BackupDirectory')
    ,@('gpoBackupDirectory', 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS', 'BackupDirectory')
    ,@('localBackupDirectory', 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\LAPS\\Config', 'BackupDirectory')
    ,@('legacyAdmPwdEnabled', 'HKLM:\\SOFTWARE\\Policies\\Microsoft Services\\AdmPwd', 'AdmPwdEnabled')
    )) {
        \$l[\$s[0]] = Get-Rem0tePalReg \$s[1] \$s[2]
    }
    return \$l
}
# 0.269 (sec.application-control, §272): app_control_audit. Who sets
# AppLocker here and what it would have blocked - read only, nothing set,
# started or removed. The local and the effective policy are read as XML and
# only each collection's type, mode, rule count and how many of its rules
# carry Rem0te's description leave the device; whether an MDM (the AppLocker
# CSP's folder) or a domain Group Policy (the AppLocker extension's history,
# an LDAP path) sets it; the Application Identity service. Then the AppLocker
# event logs' audit and block events (8003/8004 programs and DLLs, 8006/8007
# Windows Installer files and scripts, 8021/8022 packaged apps) of the last
# 30 days, grouped by event, collection, file, signer and hash, with a count.
# A user's folder name in a path is replaced; the user is never read. A read
# that fails says so; the server reads it as unknown.
function Get-Rem0tePalAlPolicy([string]\$which) {
    \$out = @{ read = \$false; collections = @(); error = \$null }
    try {
        if (\$which -eq 'local') { [xml]\$doc = Get-AppLockerPolicy -Local -Xml -ErrorAction Stop }
        else { [xml]\$doc = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop }
        \$cols = @()
        foreach (\$rc in @(\$doc.AppLockerPolicy.RuleCollection)) {
            if (\$null -eq \$rc) { continue }
            \$n = 0; \$mine = 0
            foreach (\$k in @(\$rc.ChildNodes)) {
                if ([string]\$k.LocalName -like '*Rule') { \$n++; if ([string]\$k.Description -ceq 'Managed by Rem0te') { \$mine++ } }
            }
            \$cols += @{ type = (Get-Rem0tePalMatch \$rc.Type '^[A-Za-z]{1,16}\$' 16); mode = (Get-Rem0tePalMatch \$rc.EnforcementMode '^[A-Za-z]{1,16}\$' 16); rules = \$n; rem0teRules = \$mine }
        }
        \$out = @{ read = \$true; collections = \$cols; error = \$null }
    }
    catch { \$out['error'] = Get-Rem0teDiagErrText \$_ }
    return \$out
}
function Get-Rem0tePalAppControl {
    \$avail = [bool](Get-Command -Name Get-AppLockerPolicy -ErrorAction SilentlyContinue)
    \$local = @{ read = \$false; collections = @(); error = 'Get-AppLockerPolicy is not available on this computer.' }
    \$eff = \$local
    if (\$avail) { \$local = Get-Rem0tePalAlPolicy 'local'; \$eff = Get-Rem0tePalAlPolicy 'effective' }
    \$svc = @{ read = \$false; status = \$null; startType = \$null; error = \$null }
    try {
        \$g = Get-Service -Name 'AppIDSvc' -ErrorAction Stop
        \$svc = @{ read = \$true; status = (Get-Rem0tePalMatch \$g.Status '^[A-Za-z]{1,24}\$' 24); startType = (Get-Rem0tePalMatch \$g.StartType '^[A-Za-z]{1,24}\$' 24); error = \$null }
    }
    catch { \$svc['error'] = Get-Rem0teDiagErrText \$_ }
    \$mdm = @{ read = \$false; groupings = \$null; error = \$null }
    try {
        \$mp = Join-Path ([Environment]::SystemDirectory) 'AppLocker\\MDM'
        \$n = 0
        if (Test-Path -LiteralPath \$mp) { \$n = @(Get-ChildItem -LiteralPath \$mp -Directory -ErrorAction Stop | Select-Object -First 64).Count }
        \$mdm = @{ read = \$true; groupings = \$n; error = \$null }
    }
    catch { \$mdm['error'] = Get-Rem0teDiagErrText \$_ }
    \$gpo = @{ read = \$false; domain = \$null; error = \$null }
    try {
        \$hp = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\History\\{F312195E-3D9D-447A-A3F5-08DFFA24735E}'
        \$n = 0
        if (Test-Path -LiteralPath \$hp) {
            foreach (\$k in @(Get-ChildItem -LiteralPath \$hp -ErrorAction Stop | Select-Object -First 64)) {
                \$ip = Get-ItemProperty -LiteralPath \$k.PSPath -ErrorAction Stop
                if ([string]\$ip.DSPath -like 'LDAP:*') { \$n++ }
            }
        }
        \$gpo = @{ read = \$true; domain = \$n; error = \$null }
    }
    catch { \$gpo['error'] = Get-Rem0teDiagErrText \$_ }
    \$since = (Get-Date).AddDays(-30)
    \$groups = @{}
    \$scanned = 0; \$capped = \$false; \$evRead = \$true; \$evErr = \$null
    foreach (\$q in @(
    ,@('Microsoft-Windows-AppLocker/EXE and DLL', @(8003, 8004))
    ,@('Microsoft-Windows-AppLocker/MSI and Script', @(8006, 8007))
    ,@('Microsoft-Windows-AppLocker/Packaged app-Execution', @(8021, 8022))
    )) {
        \$ev = @()
        # No match (or a log that is not there yet) is an error to Get-WinEvent, not an empty result.
        try { \$ev = @(Get-WinEvent -FilterHashtable @{ LogName = \$q[0]; Id = \$q[1]; StartTime = \$since } -MaxEvents 2000 -ErrorAction Stop) }
        catch { if (\$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*' -and \$_.FullyQualifiedErrorId -notlike '*NoMatchingLogsFound*') { \$evRead = \$false; \$evErr = Get-Rem0teDiagErrText \$_ } }
        if (\$ev.Count -ge 2000) { \$capped = \$true }
        foreach (\$e in \$ev) {
            \$scanned++
            \$d = \$null
            try {
                [xml]\$x = \$e.ToXml()
                foreach (\$c in @(\$x.Event.UserData.ChildNodes)) { \$d = \$c; break }
            } catch {
                \$evRead = \$false
                \$evErr = 'AppLocker event XML could not be read.'
                continue
            }
            \$fp = \$null; \$fh = \$null; \$fq = \$null; \$pol = \$null
            if (\$d) {
                \$fp = Get-Rem0tePalText \$d.FilePath 400
                if (\$fp) { \$fp = \$fp -replace '(?i)\\\\(USERS|DOCUMENTS AND SETTINGS)\\\\[^\\\\]+\\\\', '\\USERS\\%USERNAME%\\' }
                \$fh = Get-Rem0tePalMatch \$d.FileHash '^(0x)?[0-9A-Fa-f]{64}\$' 66
                \$fq = Get-Rem0tePalText \$d.Fqbn 600
                if (-not \$fq) { \$fq = Get-Rem0tePalText \$d.Package 600 }
                \$pol = Get-Rem0tePalMatch \$d.PolicyName '^[A-Za-z]{1,16}\$' 16
            }
            \$id = [int]\$e.Id
            if (-not \$pol -and (\$id -eq 8021 -or \$id -eq 8022)) { \$pol = 'APPX' }
            \$k = [string]\$id + '|' + [string]\$pol + '|' + [string]\$fp + '|' + [string]\$fq + '|' + [string]\$fh
            \$t = \$e.TimeCreated.ToUniversalTime()
            \$g = \$groups[\$k]
            if (-not \$g) { \$groups[\$k] = @{ eventId = \$id; collection = \$pol; filePath = \$fp; fqbn = \$fq; fileHash = \$fh; n = 1; firstAt = \$t; lastAt = \$t } }
            else {
                \$g['n'] = [int]\$g['n'] + 1
                if (\$t -lt \$g['firstAt']) { \$g['firstAt'] = \$t }
                if (\$t -gt \$g['lastAt']) { \$g['lastAt'] = \$t }
            }
        }
    }
    \$out = @()
    foreach (\$g in @(\$groups.Values | Sort-Object -Property @{ Expression = { [int]\$_['n'] }; Descending = \$true } | Select-Object -First 100)) {
        \$out += @{ eventId = \$g['eventId']; collection = \$g['collection']; filePath = \$g['filePath']; fqbn = \$g['fqbn']; fileHash = \$g['fileHash']; count = \$g['n']; firstAt = \$g['firstAt'].ToString('o'); lastAt = \$g['lastAt'].ToString('o') }
    }
    return @{ appLockerAvailable = \$avail; local = \$local; effective = \$eff; appIdService = \$svc; mdm = \$mdm; domainGpo = \$gpo; events = @{ read = \$evRead; error = \$evErr; sinceDays = 30; scanned = \$scanned; capped = \$capped; groups = \$out } }
}
# 0.140 (sec.certificates, §132): the computer's own certificates. Only the
# LocalMachine stores, by fixed path, never a current user's. Personal (My)
# is reported: per certificate its thumbprint, expiry and issuer, whether a
# private key is attached (a flag: the key is never opened), how its issuer
# chain ends, and whether a later certificate for the same subject and issuer
# replaces it. Trusted Root, Third-Party Root and Intermediate are read only
# to trace issuers by name, and only their counts leave the device. A
# subject is compared here and never sent (nor a self-signed certificate's
# issuer, which is its subject). No signature, revocation list or
# download is checked: a missing issuer is issuer_not_found, never trusted.
function Get-Rem0tePalCerts {
    \$out = @{ read = \$false; anchorsRead = \$false; count = \$null; items = @(); anchors = @{ root = \$null; authRoot = \$null; ca = \$null }; error = \$null }
    \$rootTp = @{}
    \$rootSubj = @{}
    \$caIssuer = @{}
    try {
        \$n = 0
        foreach (\$c in @(Get-ChildItem -LiteralPath 'Cert:\\LocalMachine\\Root' -ErrorAction Stop)) { \$rootTp[[string]\$c.Thumbprint] = \$true; \$rootSubj[[string]\$c.Subject] = \$true; \$n++ }
        \$out.anchors['root'] = \$n
        \$n = 0
        foreach (\$c in @(Get-ChildItem -LiteralPath 'Cert:\\LocalMachine\\AuthRoot' -ErrorAction Stop)) { \$rootTp[[string]\$c.Thumbprint] = \$true; \$rootSubj[[string]\$c.Subject] = \$true; \$n++ }
        \$out.anchors['authRoot'] = \$n
        \$n = 0
        foreach (\$c in @(Get-ChildItem -LiteralPath 'Cert:\\LocalMachine\\CA' -ErrorAction Stop)) { \$s = [string]\$c.Subject; if (\$s -and -not \$caIssuer.ContainsKey(\$s)) { \$caIssuer[\$s] = [string]\$c.Issuer }; \$n++ }
        \$out.anchors['ca'] = \$n
        \$out['anchorsRead'] = \$true
    }
    catch { \$out['error'] = Get-Rem0teDiagErrText \$_ }
    \$mine = @()
    try { \$mine = @(Get-ChildItem -LiteralPath 'Cert:\\LocalMachine\\My' -ErrorAction Stop) }
    catch { \$out['error'] = Get-Rem0teDiagErrText \$_; return \$out }
    \$out['read'] = \$true
    \$out['count'] = [int]\$mine.Count
    # The latest expiry per subject and issuer: an earlier one has been renewed.
    \$latest = @{}
    foreach (\$c in \$mine) {
        \$k = [string]\$c.Subject + '|' + [string]\$c.Issuer
        if (-not \$latest.ContainsKey(\$k) -or \$latest[\$k] -lt \$c.NotAfter) { \$latest[\$k] = \$c.NotAfter }
    }
    \$rows = @()
    foreach (\$c in \$mine) {
        \$subj = [string]\$c.Subject
        \$iss = [string]\$c.Issuer
        \$chain = \$null
        if (\$out['anchorsRead']) {
            if (\$rootTp.ContainsKey([string]\$c.Thumbprint)) { \$chain = 'root' }
            elseif (\$subj -eq \$iss) { \$chain = 'self_signed' }
            else {
                \$chain = 'too_deep'
                \$at = \$iss
                for (\$d = 0; \$d -lt 8; \$d++) {
                    if (\$rootSubj.ContainsKey(\$at)) { \$chain = 'root'; break }
                    if (-not \$caIssuer.ContainsKey(\$at)) { \$chain = 'issuer_not_found'; break }
                    \$nx = \$caIssuer[\$at]
                    if (\$nx -eq \$at) { \$chain = 'untrusted_root'; break }
                    \$at = \$nx
                }
            }
        }
        \$renewed = [bool](\$latest[\$subj + '|' + \$iss] -gt \$c.NotAfter)
        \$rank = '1'
        if (\$renewed) { \$rank = '2' } elseif (\$chain -eq 'self_signed' -or \$chain -eq 'untrusted_root') { \$rank = '0' }
        \$na = Get-Rem0tePalIso \$c.NotAfter
        # A self-signed certificate's issuer is its subject, which never leaves the device.
        \$issOut = \$null
        if (\$subj -ne \$iss) { \$issOut = Get-Rem0tePalText \$iss 160 }
        \$rows += [pscustomobject]@{ order = (\$rank + '|' + [string]\$na); thumbprint = (Get-Rem0tePalMatch \$c.Thumbprint '^[0-9A-Fa-f]{40}\$' 40); notAfter = \$na; issuer = \$issOut; hasPrivateKey = (Get-Rem0tePalBool \$c.HasPrivateKey); chain = \$chain; renewed = \$renewed }
    }
    \$out['items'] = @(\$rows | Sort-Object -Property order | Select-Object -First 50 | Select-Object -Property thumbprint, notAfter, issuer, hasPrivateKey, chain, renewed)
    return \$out
}
function Get-Rem0tePalBaseline {
    \$mdmRoot = 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device'
    # id, path, value, Group Policy path, Group Policy value, MDM area, MDM value
    \$specs = @(
    ,@('uacEnableLua', 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 'EnableLUA', '', '', 'LocalPoliciesSecurityOptions', 'UserAccountControl_RunAllAdministratorsInAdminApprovalMode')
    ,@('uacConsentPromptBehaviorAdmin', 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 'ConsentPromptBehaviorAdmin', '', '', 'LocalPoliciesSecurityOptions', 'UserAccountControl_BehaviorOfTheElevationPromptForAdministrators')
    ,@('uacPromptOnSecureDesktop', 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 'PromptOnSecureDesktop', '', '', 'LocalPoliciesSecurityOptions', 'UserAccountControl_SwitchToTheSecureDesktopWhenPromptingForElevation')
    ,@('smb1ClientStart', 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10', 'Start', '', '', '', '')
    ,@('lmCompatibilityLevel', 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa', 'LmCompatibilityLevel', '', '', 'LocalPoliciesSecurityOptions', 'NetworkSecurity_LANManagerAuthenticationLevel')
    ,@('restrictSendingNtlm', 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0', 'RestrictSendingNTLMTraffic', '', '', 'LocalPoliciesSecurityOptions', 'NetworkSecurity_RestrictNTLM_OutgoingNTLMTrafficToRemoteServers')
    ,@('rdpDenyConnections', 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server', 'fDenyTSConnections', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services', 'fDenyTSConnections', '', '')
    ,@('rdpUserAuthentication', 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp', 'UserAuthentication', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services', 'UserAuthentication', '', '')
    ,@('lsaRunAsPpl', 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa', 'RunAsPPL', '', '', 'LocalSecurityAuthority', 'ConfigureLsaProtectedProcess')
    ,@('psScriptBlockLogging', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging', 'EnableScriptBlockLogging', '', '', '', '')
    ,@('psModuleLogging', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging', 'EnableModuleLogging', '', '', '', '')
    ,@('noDriveTypeAutoRun', 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer', 'NoDriveTypeAutoRun', '', '', 'Autoplay', 'SetDefaultAutoRunBehavior')
    ,@('restrictAnonymous', 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa', 'RestrictAnonymous', '', '', 'LocalPoliciesSecurityOptions', 'NetworkAccess_DoNotAllowAnonymousEnumerationOfSamAccountsAndShares')
    ,@('restrictAnonymousSam', 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa', 'RestrictAnonymousSAM', '', '', 'LocalPoliciesSecurityOptions', 'NetworkAccess_DoNotAllowAnonymousEnumerationOfSAMAccounts')
    )
    \$reg = @{}
    foreach (\$s in \$specs) {
        \$r = Get-Rem0tePalReg \$s[1] \$s[2]
        if (\$s[3]) { \$pr = Get-Rem0tePalReg \$s[3] \$s[4]; \$r['policyState'] = \$pr.state; \$r['policyValue'] = \$pr.value }
        if (\$s[5]) { \$r['mdmState'] = (Get-Rem0tePalReg (\$mdmRoot + '\\' + \$s[5]) \$s[6]).state }
        \$reg[\$s[0]] = \$r
    }
    \$smb = @{ read = \$false; enabled = \$null; error = \$null }
    try { \$c = Get-SmbServerConfiguration -ErrorAction Stop; \$smb['read'] = \$true; \$smb['enabled'] = Get-Rem0tePalBool \$c.EnableSMB1Protocol }
    catch { \$smb['error'] = Get-Rem0teDiagErrText \$_ }
    \$dg = @{ read = \$false; vbsStatus = \$null; servicesRunning = @(); servicesConfigured = @(); error = \$null }
    try {
        \$g = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop | Select-Object -First 1
        if (\$g) {
            \$dg['read'] = \$true
            \$dg['vbsStatus'] = Get-Rem0tePalInt \$g.VirtualizationBasedSecurityStatus
            \$run = @(); foreach (\$x in @(\$g.SecurityServicesRunning)) { \$n = Get-Rem0tePalInt \$x; if (\$null -ne \$n) { \$run += \$n } }
            \$cfg = @(); foreach (\$x in @(\$g.SecurityServicesConfigured)) { \$n = Get-Rem0tePalInt \$x; if (\$null -ne \$n) { \$cfg += \$n } }
            \$dg['servicesRunning'] = \$run; \$dg['servicesConfigured'] = \$cfg
        }
    }
    catch { \$dg['error'] = Get-Rem0teDiagErrText \$_ }
    # The Guest account by its well-known RID (-501), so a renamed one is still found.
    \$guest = @{ read = \$false; found = \$false; enabled = \$null; error = \$null }
    try {
        foreach (\$u in @(Get-LocalUser -ErrorAction Stop)) {
            if ([string]\$u.SID -like 'S-1-5-21-*-501') { \$guest['found'] = \$true; \$guest['enabled'] = Get-Rem0tePalBool \$u.Enabled }
        }
        \$guest['read'] = \$true
    }
    catch { \$guest['error'] = Get-Rem0teDiagErrText \$_ }
    \$def = @{ read = \$false; supported = \$false; error = \$null }
    if (Get-Command -Name Get-MpPreference -ErrorAction SilentlyContinue) {
        try {
            \$m = Get-MpPreference -ErrorAction Stop
            \$ids = @(\$m.AttackSurfaceReductionRules_Ids)
            \$acts = @(\$m.AttackSurfaceReductionRules_Actions)
            \$asr = @()
            for (\$i = 0; \$i -lt \$ids.Count -and \$i -lt 32; \$i++) {
                \$rid = Get-Rem0tePalMatch \$ids[\$i] '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\$' 36
                \$act = \$null
                if (\$i -lt \$acts.Count) { \$act = Get-Rem0tePalInt \$acts[\$i] }
                if (\$rid) { \$asr += @{ id = \$rid; action = \$act } }
            }
            \$hints = @{}
            foreach (\$h in @(
    ,@('asr', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR', 'ExploitGuard_ASR_Rules', 'Defender', 'AttackSurfaceReductionRules')
    ,@('pua', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender', 'PUAProtection', 'Defender', 'PUAProtection')
    ,@('cloud', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet', 'SpynetReporting', 'Defender', 'AllowCloudProtection')
    ,@('networkProtection', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\Network Protection', 'EnableNetworkProtection', 'Defender', 'EnableNetworkProtection')
    ,@('controlledFolderAccess', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\Controlled Folder Access', 'EnableControlledFolderAccess', 'Defender', 'EnableControlledFolderAccess')
            )) {
                \$hints[\$h[0]] = @{ policyState = (Get-Rem0tePalReg \$h[1] \$h[2]).state; mdmState = (Get-Rem0tePalReg (\$mdmRoot + '\\' + \$h[3]) \$h[4]).state }
            }
            \$def = @{
                read = \$true; supported = \$true; asrRules = \$asr
                puaProtection = (Get-Rem0tePalInt \$m.PUAProtection)
                mapsReporting = (Get-Rem0tePalInt \$m.MAPSReporting)
                networkProtection = (Get-Rem0tePalInt \$m.EnableNetworkProtection)
                controlledFolderAccess = (Get-Rem0tePalInt \$m.EnableControlledFolderAccess)
                exclusionCounts = @{ path = (Get-Rem0tePalCount \$m.ExclusionPath); extension = (Get-Rem0tePalCount \$m.ExclusionExtension); process = (Get-Rem0tePalCount \$m.ExclusionProcess) }
                hints = \$hints
                error = \$null
            }
        }
        catch { \$def = @{ read = \$false; supported = \$false; error = (Get-Rem0teDiagErrText \$_) } }
    }
    else { \$def = @{ read = \$true; supported = \$false; error = \$null } }
    \$ls = @{ read = \$false; count = \$null; ports = @(); error = \$null }
    try {
        \$names = @{}
        foreach (\$pr in @(Get-Process -ErrorAction SilentlyContinue)) { \$names[[int]\$pr.Id] = [string]\$pr.ProcessName }
        \$seen = @{}
        \$rows = @()
        foreach (\$t in @(Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
            \$k = [string]\$t.LocalAddress + '|' + [string]\$t.LocalPort
            if (\$seen.ContainsKey(\$k)) { continue }
            \$seen[\$k] = \$true
            if (\$rows.Count -ge 100) { continue }
            \$pn = \$null
            \$op = [int]\$t.OwningProcess
            if (\$names.ContainsKey(\$op)) { \$pn = Get-Rem0tePalMatch \$names[\$op] '^[A-Za-z0-9 ._()+-]{1,64}\$' 64 }
            \$rows += @{ address = (Get-Rem0tePalMatch \$t.LocalAddress '^[0-9a-fA-F:.%]{2,64}\$' 64); port = (Get-Rem0tePalInt \$t.LocalPort); process = \$pn }
        }
        \$ls = @{ read = \$true; count = [int]\$seen.Count; ports = \$rows; error = \$null }
    }
    catch { \$ls['error'] = Get-Rem0teDiagErrText \$_ }
    # 0.128 (§121): who else manages a setting. Presence of the Group Policy
    # and MDM values only (id, Group Policy path, value, MDM path, value), and
    # where Defender says its tamper protection was set, as a short word.
    \$au = @{}
    foreach (\$a in @(
    ,@('defenderRealtime', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection', 'DisableRealtimeMonitoring', 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\Defender', 'AllowRealtimeMonitoring')
    ,@('firewallDomain', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile', 'EnableFirewall', 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\Mdm\\DomainProfile', 'EnableFirewall')
    ,@('firewallPrivate', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile', 'EnableFirewall', 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\Mdm\\PrivateProfile', 'EnableFirewall')
    ,@('firewallPublic', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile', 'EnableFirewall', 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\Mdm\\PublicProfile', 'EnableFirewall')
    ,@('bitlockerOs', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\FVE', 'EncryptionMethodWithXtsOs', 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\BitLocker', 'RequireDeviceEncryption')
    ,@('credentialGuard', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard', 'LsaCfgFlags', 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\DeviceGuard', 'LsaCfgFlags')
    ,@('vbs', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard', 'EnableVirtualizationBasedSecurity', 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\DeviceGuard', 'EnableVirtualizationBasedSecurity')
    ,@('psScriptBlockLogging', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging', 'EnableScriptBlockLogging', 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\WindowsPowerShell', 'TurnOnPowerShellScriptBlockLogging')
    ,@('psModuleLogging', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging', 'EnableModuleLogging', 'HKLM:\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\ADMX_PowerShellExecutionPolicy', 'EnableModuleLogging')
    )) {
        \$au[\$a[0]] = @{ policyState = (Get-Rem0tePalPresent \$a[1] \$a[2]); mdmState = (Get-Rem0tePalPresent \$a[3] \$a[4]) }
    }
    \$tps = \$null
    if (Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try { \$tps = Get-Rem0tePalMatch (Get-MpComputerStatus -ErrorAction Stop).TamperProtectionSource '^[A-Za-z0-9 ]{1,32}\$' 32 }
        catch {}
    }
    return @{ identity = (Get-Rem0tePalIdentity); laps = (Get-Rem0tePalLapsPolicy); appControlPolicies = (Get-Rem0tePalCiPolicies); authority = @{ read = \$true; hints = \$au; tamperSource = \$tps; mdmEnrollment = (Get-Rem0tePalEnrolment) }; registry = \$reg; smb1Server = \$smb; deviceGuard = \$dg; guest = \$guest; defender = \$def; listeners = \$ls; deviceControl = (Get-Rem0tePalDeviceControl); certificates = (Get-Rem0tePalCerts) }
}
# ---- Snapshots (0.33): processes, services, network adapters --------------
# Three more catalog keys, each a full list for the device workspace's
# Processes, Services and Network tabs. Same rules as above: Get-* cmdlets
# and CIM reads only, nothing the server sends but the key, and every string
# that goes into a result is checked against a charset here (and again on
# the server). Never collected: command lines, executable or service binary
# paths, modules, environment variables.
function Get-Rem0teSnapText(\$v, [int]\$max) {
    if (\$null -eq \$v) { return \$null }
    \$t = (([string]\$v) -replace '[\\x00-\\x1f\\x7f]', ' ').Trim()
    if (\$t.Length -gt \$max) { \$t = \$t.Substring(0, \$max) }
    if (\$t.Length -eq 0) { return \$null }
    return \$t
}
function Get-Rem0teSnapMatch(\$v, [string]\$re, [int]\$max) {
    \$t = Get-Rem0teSnapText \$v \$max
    if (\$null -eq \$t -or \$t -notmatch \$re) { return \$null }
    return \$t
}
function Get-Rem0teSnapIso(\$d) {
    if (\$null -eq \$d) { return \$null }
    try { return ([datetime]\$d).ToUniversalTime().ToString('o') } catch { return \$null }
}
function Get-Rem0teSnapProcesses {
    # -IncludeUserName needs the elevation the SYSTEM task has. Without it
    # the list is still taken, and says the users were not read.
    \$withUser = \$true
    \$all = @()
    try { \$all = @(Get-Process -IncludeUserName -ErrorAction Stop) }
    catch { \$withUser = \$false; \$all = @(Get-Process -ErrorAction SilentlyContinue) }
    \$out = @()
    foreach (\$pr in @(\$all | Sort-Object -Property WorkingSet64 -Descending | Select-Object -First 1000)) {
        # A name, never a path: no separator, colon or wildcard.
        \$n = Get-Rem0teSnapMatch \$pr.ProcessName '^[^\\\\/:*?"<>|]{1,128}\$' 128
        if (\$null -eq \$n) { continue }
        \$u = \$null
        if (\$withUser) { \$u = Get-Rem0teSnapMatch \$pr.UserName '^[A-Za-z0-9 _.\$@\\\\-]{1,128}\$' 128 }
        \$cpu = \$null
        if (\$null -ne \$pr.CPU) { \$cpu = [math]::Round([double]\$pr.CPU, 1) }
        # StartTime throws for a protected process (System, Idle, csrss).
        \$st = \$null
        try { \$st = Get-Rem0teSnapIso \$pr.StartTime } catch {}
        \$out += @{ name = \$n; pid = [int]\$pr.Id; cpuSeconds = \$cpu; workingSetBytes = [double]\$pr.WorkingSet64; user = \$u; startedAt = \$st }
    }
    return @{ processCount = [int]\$all.Count; userNamesRead = \$withUser; processes = \$out }
}
function Get-Rem0teSnapServices {
    # Win32_Service through CIM: Get-Service does not carry the run-as
    # account. Name, display name, state, start mode and account only.
    \$modes = @{ 'Auto' = 'Automatic'; 'Manual' = 'Manual'; 'Disabled' = 'Disabled'; 'Boot' = 'Boot'; 'System' = 'System' }
    \$all = @(Get-CimInstance Win32_Service -ErrorAction Stop)
    \$out = @()
    foreach (\$s in @(\$all | Sort-Object -Property Name | Select-Object -First 1000)) {
        \$n = Get-Rem0teSnapMatch \$s.Name '^[A-Za-z0-9_.\$ -]{1,128}\$' 128
        if (\$null -eq \$n) { continue }
        \$mode = [string]\$modes[[string]\$s.StartMode]
        if (-not \$mode) { \$mode = 'Unknown' }
        if (\$mode -eq 'Automatic' -and \$s.DelayedAutoStart -eq \$true) { \$mode = 'AutomaticDelayedStart' }
        \$state = Get-Rem0teSnapMatch (([string]\$s.State) -replace ' ', '') '^[A-Za-z]{1,32}\$' 32
        \$acct = Get-Rem0teSnapMatch \$s.StartName '^[A-Za-z0-9 _.\$@\\\\-]{1,128}\$' 128
        \$out += @{ name = \$n; displayName = (Get-Rem0teSnapText \$s.DisplayName 256); state = \$state; startMode = \$mode; account = \$acct }
    }
    return @{ serviceCount = [int]\$all.Count; services = \$out }
}
function Get-Rem0teSnapNetwork {
    # Every connection Windows lists under Network Connections (an adapter
    # with a connection name), joined to its IP configuration by index.
    \$ipRe = '^[0-9a-fA-F:.%]{2,64}\$'
    \$cfg = @{}
    foreach (\$c in @(Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction SilentlyContinue)) { \$cfg[[string]\$c.Index] = \$c }
    \$names = @{ 0 = 'Disconnected'; 1 = 'Connecting'; 2 = 'Connected'; 3 = 'Disconnecting'; 4 = 'Hardware not present'; 5 = 'Hardware disabled'; 6 = 'Hardware malfunction'; 7 = 'Media disconnected'; 8 = 'Authenticating'; 9 = 'Authentication succeeded'; 10 = 'Authentication failed'; 11 = 'Invalid address'; 12 = 'Credentials required' }
    \$ads = @()
    foreach (\$a in @(Get-CimInstance Win32_NetworkAdapter -ErrorAction Stop)) {
        if (-not \$a.NetConnectionID) { continue }
        if (\$ads.Count -ge 32) { break }
        \$st = -1
        if (\$null -ne \$a.NetConnectionStatus) { \$st = [int]\$a.NetConnectionStatus }
        \$c = \$cfg[[string]\$a.Index]
        \$v4 = @(); \$v6 = @(); \$gw = @(); \$dns = @()
        \$dhcp = \$null; \$dhcpSrv = \$null; \$leaseFrom = \$null; \$leaseTo = \$null; \$suffix = \$null
        if (\$c) {
            foreach (\$ip in @(\$c.IPAddress | Select-Object -First 32)) { \$v = Get-Rem0teSnapMatch \$ip \$ipRe 64; if (\$v) { if (\$v.Contains(':')) { \$v6 += \$v } else { \$v4 += \$v } } }
            foreach (\$g in @(\$c.DefaultIPGateway | Select-Object -First 8)) { \$v = Get-Rem0teSnapMatch \$g \$ipRe 64; if (\$v) { \$gw += \$v } }
            foreach (\$d in @(\$c.DNSServerSearchOrder | Select-Object -First 8)) { \$v = Get-Rem0teSnapMatch \$d \$ipRe 64; if (\$v) { \$dns += \$v } }
            \$dhcp = [bool]\$c.DHCPEnabled
            if (\$dhcp) {
                \$dhcpSrv = Get-Rem0teSnapMatch \$c.DHCPServer \$ipRe 64
                \$leaseFrom = Get-Rem0teSnapIso \$c.DHCPLeaseObtained
                \$leaseTo = Get-Rem0teSnapIso \$c.DHCPLeaseExpires
            }
            \$suffix = Get-Rem0teSnapMatch \$c.DNSDomain '^[A-Za-z0-9.-]{1,253}\$' 253
        }
        \$speed = \$null
        if (\$null -ne \$a.Speed) { \$speed = [double]\$a.Speed }
        \$mac = Get-Rem0teSnapMatch \$a.MACAddress '^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5,7}\$' 32
        \$ads += @{
            name = (Get-Rem0teSnapText \$a.Name 128); connectionId = (Get-Rem0teSnapText \$a.NetConnectionID 128)
            status = [string]\$names[\$st]; up = (\$st -eq 2); speedBps = \$speed
            mac = \$mac
            ipv4 = \$v4; ipv6 = \$v6; gateway = \$gw; dnsServers = \$dns; dnsSuffix = \$suffix
            dhcpEnabled = \$dhcp; dhcpServer = \$dhcpSrv; dhcpLeaseObtainedAt = \$leaseFrom; dhcpLeaseExpiresAt = \$leaseTo
        }
    }
    return @{ adapters = \$ads }
}
if (\$state.agentSecret -and \$resp -and \$resp.data -and \$resp.data.diagnostics) {
    \$diagKeys = @('refresh_inventory', 'disk_space', 'service_health', 'recent_system_errors', 'top_processes', 'network_connectivity', 'dns_resolution', 'pending_updates', 'reboot_status', 'process_list', 'service_list', 'network_adapters', 'defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins', 'dns_lookup', 'tcp_port', 'route_table', 'time_sync', 'windows_activation', 'unexpected_shutdowns', 'scheduled_tasks', 'signed_in_sessions', 'security_baseline', 'app_control_audit')
    foreach (\$dr in @(\$resp.data.diagnostics | Select-Object -First 3)) {
        if (-not \$dr) { continue }
        \$rid = [string]\$dr.id
        \$dk = [string]\$dr.key
        if (\$rid -notmatch '^[A-Za-z0-9_-]{1,64}\$') { continue }
        if (-not (\$diagKeys -contains \$dk)) { Send-Rem0teDiag \$rid 'unknown' 'failed' \$null 'Not a catalog diagnostic'; continue }
        Send-Rem0teDiag \$rid \$dk 'running' \$null \$null
        try {
            \$out = \$null
            switch -Exact (\$dk) {
                'refresh_inventory' { \$out = @{ inventory = (Get-Rem0teInventory) } }
                'disk_space' { \$out = Get-Rem0teDiagDisks }
                'service_health' { \$out = Get-Rem0teDiagServices \$resp.data.monitor }
                'recent_system_errors' { \$out = Get-Rem0teDiagErrors }
                'top_processes' { \$out = Get-Rem0teDiagProcesses }
                'network_connectivity' { \$out = Get-Rem0teDiagNetwork }
                'dns_resolution' { \$out = Get-Rem0teDiagDns }
                'pending_updates' { \$out = @{ updates = (Get-Rem0tePendingUpdates) } }
                'reboot_status' { \$out = Get-Rem0teDiagReboot }
                'process_list' { \$out = Get-Rem0teSnapProcesses }
                'service_list' { \$out = Get-Rem0teSnapServices }
                'network_adapters' { \$out = Get-Rem0teSnapNetwork }
                'defender_status' { \$out = Get-Rem0tePalDefender }
                'firewall_status' { \$out = Get-Rem0tePalFirewall }
                'bitlocker_status' { \$out = Get-Rem0tePalBitLocker }
                'secure_boot_tpm' { \$out = Get-Rem0tePalBoot }
                'local_admins' { \$out = Get-Rem0tePalAdmins }
                'dns_lookup' { \$out = Get-Rem0tePalDns \$dr.params }
                'tcp_port' { \$out = Get-Rem0tePalTcp \$dr.params }
                'route_table' { \$out = Get-Rem0tePalRoutes }
                'time_sync' { \$out = Get-Rem0tePalTime }
                'windows_activation' { \$out = Get-Rem0tePalActivation }
                'unexpected_shutdowns' { \$out = Get-Rem0tePalShutdowns }
                'scheduled_tasks' { \$out = Get-Rem0tePalTasks }
                'signed_in_sessions' { \$out = Get-Rem0tePalSessions }
                'security_baseline' { \$out = Get-Rem0tePalBaseline }
                'app_control_audit' { \$out = Get-Rem0tePalAppControl }
                default { throw 'Not a catalog diagnostic' }
            }
            Send-Rem0teDiag \$rid \$dk 'completed' \$out \$null
        }
        catch {
            Send-Rem0teDiag \$rid \$dk 'failed' \$null ([string]\$_.Exception.Message)
        }
    }
}
# ---- Monitoring (0.29) ------------------------------------------------------
# The server names the services to read and the event queries to count. Every
# name and log is checked against fixed rules here before it is used - this
# is the process that does the reading - and nothing is changed: a service is
# read with Get-Service, events are counted with Get-WinEvent. One report per
# beat, only when the server asked for one, only with the device secret.
if (\$state.agentSecret -and \$resp -and \$resp.data -and \$resp.data.monitor) {
    try {
        \$mon = \$resp.data.monitor
        \$svcOut = @()
        foreach (\$sn in @(\$mon.services | Select-Object -First 32)) {
            \$n = [string]\$sn
            if (\$n -notmatch '^[A-Za-z0-9_.-]{1,64}\$') { continue }
            \$sv = Get-Service -Name \$n -ErrorAction SilentlyContinue
            if (\$sv) { \$svcOut += @{ name = \$n; status = [string]\$sv.Status; startType = [string]\$sv.StartType } }
            else { \$svcOut += @{ name = \$n; status = 'Missing'; startType = 'Unknown' } }
        }
        \$allowedLogs = @('Application','System','Security','Setup','Windows PowerShell')
        \$evOut = @()
        \$nowUtc = (Get-Date).ToUniversalTime()
        foreach (\$q in @(\$mon.events | Select-Object -First 8)) {
            \$k = [string]\$q.key
            if (\$k -notmatch '^[a-z0-9][a-z0-9._-]{0,63}\$') { continue }
            \$ln = [string]\$q.log
            if (-not (\$allowedLogs -contains \$ln)) { continue }
            # 'since' is this script's own clock from its last report, echoed
            # back by the server - so a skewed clock cannot open a gap. Never
            # more than a day back; the first query looks back 15 minutes.
            \$start = \$nowUtc.AddMinutes(-15)
            if (\$q.since) { try { \$s0 = ([DateTime]::Parse([string]\$q.since)).ToUniversalTime(); if (\$s0 -gt \$nowUtc.AddDays(-1) -and \$s0 -lt \$nowUtc) { \$start = \$s0 } } catch {} }
            \$f = @{ LogName = \$ln; StartTime = \$start.ToLocalTime() }
            \$ids = @(); foreach (\$i in @(\$q.ids)) { if (\$null -ne \$i) { \$ids += [int]\$i } }
            if (\$ids.Count -gt 0) { \$f['Id'] = \$ids }
            \$lv = @(); foreach (\$l in @(\$q.levels)) { if (\$null -ne \$l) { \$lv += [int]\$l } }
            if (\$lv.Count -gt 0) { \$f['Level'] = \$lv }
            if (\$q.provider -and ([string]\$q.provider -match '^[A-Za-z0-9 _./-]{1,128}\$')) { \$f['ProviderName'] = [string]\$q.provider }
            \$hits = @()
            \$qok = \$true
            # No match is an error to Get-WinEvent, not an empty result.
            try { \$hits = @(Get-WinEvent -FilterHashtable \$f -MaxEvents 100 -ErrorAction Stop) } catch { if (\$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { \$qok = \$false } }
            if (-not \$qok) { continue }
            \$item = @{ key = \$k; checkedAt = \$nowUtc.ToString('o'); count = [int]\$hits.Count }
            if (\$hits.Count -gt 0) {
                \$h = \$hits[0]
                \$m = [string]\$h.Message
                if (\$ln -eq 'Security') { \$m = Protect-Rem0teEventText \$m }
                if (\$m.Length -gt 300) { \$m = \$m.Substring(0, 300) }
                \$item['newestAt'] = \$h.TimeCreated.ToUniversalTime().ToString('o')
                \$item['sample'] = @{ eventId = [int]\$h.Id; level = [int]\$h.Level; provider = [string]\$h.ProviderName; message = \$m }
                # 0.66: the five newest, so the server can judge each one
                # (classify.ts). One sample let a harmless event stand for the rest.
                \$five = @()
                foreach (\$h5 in @(\$hits | Select-Object -First 5)) {
                    \$m5 = [string]\$h5.Message
                    if (\$ln -eq 'Security') { \$m5 = Protect-Rem0teEventText \$m5 }
                    if (\$m5.Length -gt 300) { \$m5 = \$m5.Substring(0, 300) }
                    \$five += @{ eventId = [int]\$h5.Id; level = [int]\$h5.Level; provider = [string]\$h5.ProviderName; message = \$m5; at = \$h5.TimeCreated.ToUniversalTime().ToString('o') }
                }
                \$item['samples'] = \$five
            }
            \$evOut += \$item
        }
        \$mr = @{ rustdeskId = \$id; agentSecret = \$state.agentSecret; services = \$svcOut; events = \$evOut } | ConvertTo-Json -Compress -Depth 6
        Invoke-RestMethod -Uri ('https://' + \$state.host + '/api/v1/enrollment/monitor-report') -Method Post -Body \$mr -ContentType 'application/json' -UseBasicParsing -TimeoutSec 20 -ErrorAction Stop | Out-Null
    } catch {}
}
# Apply a staged RustDesk upgrade. The server keeps sending
# { updateRustdesk: { targetVersion } } until the endpoint reports that
# version back, so a failed install retries rather than being lost. Re-running
# the installer IS the mechanism: it is idempotent, pins the version this
# server serves, and its only Read-Host is guarded by IsInteractive so it
# cannot block a SYSTEM task. It also rewrites this script, which is how an
# endpoint picks up a newer agent.
#
# The 30-minute floor matters. Without it, any install that does not land on
# exactly the target version becomes a reinstall - and a ~40 MB download -
# every three minutes, indefinitely.
try {
    # Two reasons to re-run the installer, one mechanism:
    #   updateRustdesk  - the server staged a newer RustDesk client
    #   reinstallAgent  - an operator asked for the agent itself to be
    #                     refreshed, which a version comparison cannot ask for
    #                     because the client may already be current
    # Re-running is idempotent: it keeps this machine's server config, its
    # permanent password and its enrolment, and rewrites this script.
    \$upd = \$resp.data.updateRustdesk
    if (-not (\$upd -and \$upd.targetVersion)) { \$upd = \$resp.data.reinstallAgent }
    if (\$upd -and \$upd.targetVersion) {
        \$last = \$null
        try { if (\$state.lastUpdateAttempt) { \$last = [DateTime]\$state.lastUpdateAttempt } } catch {}
        if (-not \$last -or ((Get-Date) - \$last).TotalMinutes -ge 30) {
            try {
                \$state | Add-Member -NotePropertyName lastUpdateAttempt -NotePropertyValue ((Get-Date).ToString('o')) -Force
                \$state | ConvertTo-Json -Compress | Set-Content \$STATE_FILE -Encoding UTF8
            } catch {}
            \$iu = 'https://' + \$state.host + '/api/v1/public/install/windows.ps1'
            # A staged rollout names its job with a nonce. The server serves
            # the exact approved version (and digest) for that nonce and no
            # other, and the installer writes the nonce into heartbeat.dat so
            # the next heartbeats prove which install ran.
            if (\$upd.nonce -and ([string]\$upd.nonce -match '^[A-Za-z0-9_-]{16,64}\$')) { \$iu = \$iu + '?updateNonce=' + [string]\$upd.nonce }
            ${v.updateHook}
        }
    }
} catch {}
${v.selfCheckHook}
${v.retireHook}
${v.actionHook}${v.metricBufferAck}
${EVENT_COLLECT_BLOCK}
# ---- The tray (0.36) ---------------------------------------------------------
# Whether a chat is open, for the tray: it asks the portal often only while one
# is. A flag and a time, readable by the signed-in users; nothing else.
try {
    \$tOpen = [bool](\$resp.data.chat -and \$resp.data.chat.open -eq \$true)
    (@{ chat = \$tOpen; at = (Get-Date).ToUniversalTime().ToString('o') } | ConvertTo-Json -Compress) | Set-Content -LiteralPath 'C:\\ProgramData\\Rem0te\\tray\\signal.json' -Encoding ASCII
} catch {}
${v.trayHook}
'@
Set-Content -Path $hbScript -Value $hbBody -Encoding UTF8
schtasks /Create /F /TN 'Rem0teHeartbeat' /SC MINUTE /MO 3 /RU SYSTEM /RL HIGHEST /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \`"$hbScript\`"" *>$null
Log "  Heartbeat task installed: 'Rem0teHeartbeat' (every 3 minutes, persistent)."

# ── The tray (0.36) ─────────────────────────────────────────────────────────
# A tray icon in each signed-in session: chat, a support request, self-help.
# Its state directory: SYSTEM and Administrators write, signed-in users read
# (the tray runs as them; it reads the chat signal). On the standard agent each
# account's own tray key is in its users\\ subfolder, readable by that
# account only (0.185). The tray program has its own directory, which signed-in
# users may read and run but not write: the agent's own directory is SYSTEM
# and Administrators only (the signed agent's SecureDir), and a program the
# user's session starts must be readable by that user.
$TRAY_DIR = 'C:\\Program Files\\Rem0te\\tray'
$TRAY_EXE = "$TRAY_DIR\\rem0te-tray.exe"
$TRAY_STATE = "$STATEDIR\\tray"
$RUN_KEY = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'
try {
    New-Item -ItemType Directory -Force -Path $TRAY_STATE | Out-Null
    icacls $TRAY_STATE /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' '*S-1-5-32-545:(OI)(CI)(RX)' *>$null
} catch {}
${v.trayInstall}
# The task runs as SYSTEM and reads both of these on every beat. If either is
# unreadable the machine goes quiet with nothing on screen to say why, so say
# it here, where someone is watching.
foreach ($f in @($hbScript, $hbFile)) {
    if (-not (Test-Readable $f)) { Log "  $f cannot be read - the heartbeat will not run. Re-run this installer." 'ERROR' }
}

if (-not $rdId -or -not $registered) {
    # Schedule a retry task. Runs every 5 minutes for up to 24 hours, then self-deletes.
    Log "  Immediate registration incomplete; scheduling retry task." 'WARN'
    try { New-Item -ItemType Directory -Force -Path $STATEDIR | Out-Null } catch {}
    $secretFile = "$STATEDIR\\enroll.dat"
    $payload = [PSCustomObject]@{
        host = $REM0TE_HOST; token = $CLAIM_TOKEN; password = $PERM_PW
        agentSecret = $AGENT_SECRET; agentVersion = $AGENT_VERSION
        expiresAt = (Get-Date).AddDays(1).ToString('o')
    } | ConvertTo-Json -Compress
    try { Set-Content -Path $secretFile -Value $payload -Encoding UTF8; icacls $secretFile /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' *>$null } catch {}

    $retryScript = "$STATEDIR\\retry-enroll.ps1"
    $retryBody = @'
\$ErrorActionPreference = 'Continue'; \$ProgressPreference = 'SilentlyContinue'
\$state = Get-Content 'C:\\ProgramData\\Rem0te\\enroll.dat' -Raw | ConvertFrom-Json
if ((Get-Date) -gt [DateTime]\$state.expiresAt) { schtasks /Delete /TN 'Rem0teEnrollment' /F | Out-Null; Remove-Item 'C:\\ProgramData\\Rem0te\\enroll.dat' -Force -ErrorAction SilentlyContinue; exit 0 }
\$RDEXE = 'C:\\Program Files\\RustDesk\\rustdesk.exe'
\$id = ''
try { \$out = & \$RDEXE --get-id 2>\$null | Out-String; if (\$out -match '([0-9]{6,15})') { \$id = \$Matches[1] } } catch {}
if (-not \$id) { exit 0 }
\$body = @{ rustdeskId = \$id; hostname = \$env:COMPUTERNAME; platform = 'Windows'; password = \$state.password }
if (\$state.agentSecret) { \$body['agentSecret'] = \$state.agentSecret }
if (\$state.agentVersion) { \$body['agentVersion'] = [string]\$state.agentVersion }
if (\$state.token) { \$body['token'] = \$state.token }
\$json = \$body | ConvertTo-Json -Compress
\$endpoint = if (\$state.token) { 'enrollment/claim' } else { 'enrollment/heartbeat' }
try {
    Invoke-RestMethod -Uri ('https://' + \$state.host + '/api/v1/' + \$endpoint) -Method Post -Body \$json -ContentType 'application/json' -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop | Out-Null
    Remove-Item 'C:\\ProgramData\\Rem0te\\enroll.dat' -Force -ErrorAction SilentlyContinue
    schtasks /Delete /TN 'Rem0teEnrollment' /F | Out-Null
} catch {}
'@
    Set-Content -Path $retryScript -Value $retryBody -Encoding UTF8
    schtasks /Create /F /TN 'Rem0teEnrollment' /SC MINUTE /MO 5 /RU SYSTEM /RL HIGHEST /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \`"$retryScript\`"" *>$null
    Log "  Retry task installed: 'Rem0teEnrollment' (every 5 minutes for 24 hours)."
} else {
    # Success path: no secret spills to disk.
    Log "  Registered ($registered) as $rdId" 'OK'
}

# ── Local diagnostics ──────────────────────────────────────────────────────
# sc.exe start succeeds silently when a service is already stuck or is
# crash-looping, and rustdesk.exe --get-id reads the config file directly, so
# it answers even when the service is dead. Between them an install can look
# completely healthy while nothing is listening or dialling out. Capture the
# facts that actually discriminate, and print them on failure.
function Test-Port([int]$port) {
    try {
        $c = New-Object Net.Sockets.TcpClient
        $iar = $c.BeginConnect($REM0TE_HOST, $port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(5000, $false)
        $r = ($ok -and $c.Connected)
        $c.Close()
        return $r
    } catch { return $false }
}
function Get-RustdeskDiag {
    $out = @()
    try {
        $q = (& sc.exe query RustDesk 2>&1 | Out-String)
        if ($q -match 'STATE\\s+:\\s+\\d+\\s+(\\w+)') { $out += 'service state: ' + $Matches[1] }
        else { $out += 'service state: NOT INSTALLED (sc.exe query returned no STATE)' }
    } catch { $out += 'service state: query failed' }
    try { $out += 'rustdesk processes running: ' + @(Get-Process rustdesk -ErrorAction SilentlyContinue).Count } catch {}
    # Which account the service runs as decides which profile RustDesk reads its
    # config from. We write SYSTEM's profile (System32\\config\\systemprofile);
    # if the service runs as LOCAL SERVICE or a named account it is reading a
    # config we never wrote, which looks exactly like this: service RUNNING,
    # files on disk perfect, and nothing ever dialled out.
    try {
        $qc = (& sc.exe qc RustDesk 2>&1 | Out-String)
        foreach ($ln in ($qc -split '\\r?\\n')) {
            if ($ln -match 'SERVICE_START_NAME|BINARY_PATH_NAME') { $out += 'sc qc: ' + $ln.Trim() }
        }
    } catch {}
    # RustDesk's own log is the only place that says which rendezvous server the
    # RUNNING process actually picked up, and why a connection failed.
    $logDirs = @(
        'C:\\Windows\\System32\\config\\systemprofile\\AppData\\Roaming\\RustDesk\\log',
        'C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\RustDesk\\log',
        'C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Roaming\\RustDesk\\log',
        (Join-Path $env:APPDATA 'RustDesk\\log')
    )
    foreach ($ld in $logDirs) {
        try {
            if (-not (Test-Path $ld)) { continue }
            $f = Get-ChildItem $ld -Filter *.log -Recurse -ErrorAction SilentlyContinue |
                 Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($f) {
                $out += 'log ' + $f.FullName + ' (' + $f.LastWriteTime + '):'
                foreach ($l in (Get-Content $f.FullName -Tail 8 -ErrorAction SilentlyContinue)) { $out += '    ' + $l }
            }
        } catch {}
    }
    $out += 'tcp 443 (heartbeat/websocket): ' + $(if (Test-Port 443) { 'open' } else { 'BLOCKED' })
    $out += 'tcp 21116 (rendezvous): ' + $(if (Test-Port 21116) { 'open' } else { 'BLOCKED' })
    try {
        $ev = Get-EventLog -LogName Application -Source RustDesk -Newest 3 -ErrorAction SilentlyContinue
        foreach ($e in $ev) { $out += 'event: ' + $e.TimeGenerated + ' ' + ($e.Message -replace '\\s+',' ').Substring(0, [Math]::Min(160, $e.Message.Length)) }
    } catch {}
    return $out
}
$diag = Get-RustdeskDiag
foreach ($d in $diag) { Log ('  ' + $d) }

# ── Verify RustDesk actually reached the server ────────────────────────────
# Config-on-disk and a Rem0te heartbeat both prove nothing about the path that
# actually matters. RustDesk can be perfectly configured, heartbeat happily
# over 443, and still never reach hbbs - the machine then shows as "offline"
# forever and Connect cannot work, while this installer cheerfully reports
# success. Ask the server whether hbbs has genuinely seen this peer.
# $regState: $true registered, $false definitely not, $null unknown.
function Test-Registered([string]$id) {
    # 0.51: with the agent version, so the portal does not take this check-in
    # for a 0.13-0.14 agent (which reported none) and start an update for it.
    $b = @{ rustdeskId = $id; hostname = $env:COMPUTERNAME; platform = 'Windows'; agentSecret = $AGENT_SECRET; agentVersion = $AGENT_VERSION } | ConvertTo-Json -Compress
    try {
        $r = Invoke-RestMethod -Uri "https://$REM0TE_HOST/api/v1/enrollment/heartbeat" -Method Post -Body $b -ContentType 'application/json' -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
        return $r.data.rustdeskRegistered
    } catch { return $null }
}
$regState = $null
if ($rdId) {
    Log '  Waiting for RustDesk to reach the server...'
    $regDeadline = (Get-Date).AddSeconds(90)
    while ((Get-Date) -lt $regDeadline) {
        $regState = Test-Registered $rdId
        if ($regState -eq $true) { break }
        Start-Sleep -Seconds 5
    }
    if ($regState -eq $true) {
        Log "  Server confirms RustDesk registered as $rdId" 'OK'
    } elseif ($regState -eq $false) {
        Log '  Server has NEVER seen this device on its rendezvous port.' 'WARN'
    } else {
        Log '  Could not verify registration with the server (unknown).' 'WARN'
    }
}

# ── Summary ────────────────────────────────────────────────────────────────
Write-Host ''
Write-Host '  ─────────────────────────────────────────────' -ForegroundColor Green
if ($regState -eq $false) {
    Fail @"
ERROR: RustDesk never reached $REM0TE_HOST.

  Everything local is correct - the service is installed, all config files
  point at $REM0TE_HOST with the right key, and this machine can reach the
  Rem0te API over 443. But the server has never seen this device register,
  so remote control cannot work and Connect will fail.

  Local diagnostics:
$(($diag | ForEach-Object { '    ' + $_ }) -join [Environment]::NewLine)

  If the service state is not RUNNING, that is the cause - RustDesk is not
  dialling out at all. If it IS running and 21116 is BLOCKED while 443 is
  open, outbound filtering is the cause: the server can proxy RustDesk over
  443 (/ws/id and /ws/relay are already routed to hbbs/hbbr), but hbbs 1.1.15
  accepts the upgrade and drops the connection, so that path is not usable
  until the server is upgraded.

  Refusing to report success for a device nobody can connect to.
"@ 22
}
# The first heartbeat now, not when the task first fires (0.68). schtasks
# /SC MINUTE /MO 3 first runs three minutes after it is created, so the
# inventory, the update scan and the agent's version reached the console
# only then, and Add device sat on "Inventory - not received yet" for that
# long. /Run starts the same task, as SYSTEM, once; it changes nothing else.
try { schtasks /Run /TN 'Rem0teHeartbeat' *>$null; Log '  First heartbeat started.' } catch {}

if ($rdId -and $registered) {
    Write-Host '  Rem0te installed successfully' -ForegroundColor Green
} elseif ($rdId) {
    Write-Host '  Rem0te installed. Registration will retry in background.' -ForegroundColor Yellow
} else {
    Write-Host '  Rem0te installed. Device ID not yet assigned — retry task will finish enrollment.' -ForegroundColor Yellow
}
Write-Host '  ─────────────────────────────────────────────' -ForegroundColor Green
Write-Host ''
Write-Host "  Device:   $env:COMPUTERNAME"
Write-Host "  Server:   $REM0TE_HOST"
if ($rdId) { Write-Host "  Device ID: $rdId" }
Write-Host "  Log:      $LOG"
Write-Host ''

if (IsInteractive) { try { Read-Host 'Press Enter to close' | Out-Null } catch {} }
exit 0
`;
}
