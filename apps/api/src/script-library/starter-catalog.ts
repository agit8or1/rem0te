/**
 * The master catalog's starter set (0.111 Catalog).
 *
 * Pure data: no imports, no clock, no database. Rem0te ships these scripts in
 * the master catalog (global scope) so a new install's library is not empty,
 * and nothing in this file can make one run:
 *
 *   - each arrives as version 1, **In review**, written by the starter
 *     catalog (`STARTER_AUTHOR_ID`, not a person), so the MSP's own reviewer
 *     reads it and approves it, or rejects it, like any other script;
 *   - an approved version is still only *enabled* by someone at L3 and above
 *     (`scripts:enable`), which proposes it to the approval signer;
 *   - the signer's own approvers (two passkeys, or direct mode) decide its
 *     allowlist entry, and each run is a signed plan the agent verifies.
 *
 * Seeding (ScriptLibraryService.seedStarterCatalog) creates a script only when
 * no global script has its name, and never changes or re-creates one: an MSP
 * that rejected or renamed around a starter script keeps its decision.
 *
 * Every script is Windows PowerShell 5.1, runs as SYSTEM, and takes its
 * arguments as typed, splatted parameters (docs/script-library.md). None
 * downloads anything, restarts the computer, or touches security software.
 * unit-script-catalog.mjs checks each one against the library's own rules and,
 * with pwsh, parses it.
 */

export const STARTER_AUTHOR_ID = 'rem0te-starter-catalog';
export const STARTER_AUTHOR_NAME = 'Rem0te starter catalog';

export interface StarterScript {
  name: string;
  description: string;
  risk: 'low' | 'medium' | 'high';
  parameters: (
    | { name: string; type: 'integer'; description: string; required: boolean; min: number; max: number }
  )[];
  content: string;
}

const lines = (...l: string[]) => `${l.join('\n')}\n`;

export const STARTER_SCRIPTS: StarterScript[] = [
  {
    name: 'Flush the DNS resolver cache',
    description: 'Clears the computer\'s DNS resolver cache, so names are looked up again. Useful after a DNS record changed or a site resolves to an old address. Changes nothing else.',
    risk: 'low',
    parameters: [],
    content: lines(
      '# Rem0te starter catalog: flush the DNS resolver cache.',
      "$ErrorActionPreference = 'Stop'",
      'Clear-DnsClientCache',
      '$left = @(Get-DnsClientCache -ErrorAction SilentlyContinue).Count',
      'Write-Output "DNS resolver cache cleared. Entries cached now: $left"',
    ),
  },
  {
    name: 'Clear a stuck print queue',
    description: 'Stops the Print Spooler, deletes the job files left in the spool folder, and starts it again. Every queued print job on this computer is lost. Exit code 1 if the spooler is not running afterwards.',
    risk: 'medium',
    parameters: [],
    content: lines(
      '# Rem0te starter catalog: clear a stuck print queue.',
      "$ErrorActionPreference = 'Stop'",
      "$spool = Join-Path $env:SystemRoot 'System32\\spool\\PRINTERS'",
      'Stop-Service -Name Spooler -Force',
      '$files = @(Get-ChildItem -LiteralPath $spool -File -Force -ErrorAction SilentlyContinue)',
      'foreach ($f in $files) { Remove-Item -LiteralPath $f.FullName -Force }',
      'Start-Service -Name Spooler',
      '$state = (Get-Service -Name Spooler).Status',
      'Write-Output "Removed $($files.Count) job file(s). The Print Spooler is $state."',
      "if ($state -ne 'Running') { exit 1 }",
    ),
  },
  {
    name: 'Clear old temporary files',
    description: 'Deletes files not changed for the given number of days from the Windows temporary folder and each profile\'s temporary folder. Files in use are left in place. Never follows a junction or symbolic link out of a temporary folder.',
    risk: 'medium',
    parameters: [
      { name: 'Days', type: 'integer', description: 'Only delete files not changed for at least this many days', required: true, min: 1, max: 365 },
    ],
    content: lines(
      '# Rem0te starter catalog: clear old temporary files.',
      'param([Parameter(Mandatory = $true)][int]$Days)',
      "$ErrorActionPreference = 'Continue'",
      '$cutoff = (Get-Date).AddDays(-$Days)',
      "$roots = @(Join-Path $env:SystemRoot 'Temp')",
      "$users = Join-Path $env:SystemDrive 'Users'",
      'foreach ($p in @(Get-ChildItem -LiteralPath $users -Directory -Force -ErrorAction SilentlyContinue)) {',
      '  if ($p.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }',
      "  $t = Join-Path $p.FullName 'AppData\\Local\\Temp'",
      '  if (Test-Path -LiteralPath $t -PathType Container) { $roots += $t }',
      '}',
      "$queue = New-Object 'System.Collections.Generic.Queue[string]'",
      'foreach ($r in $roots) { $queue.Enqueue($r) }',
      '$removed = 0; $bytes = 0; $kept = 0',
      'while ($queue.Count -gt 0) {',
      '  $dir = $queue.Dequeue()',
      '  foreach ($item in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue)) {',
      '    # A junction or link is never followed and never deleted.',
      '    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }',
      '    if ($item.PSIsContainer) { $queue.Enqueue($item.FullName); continue }',
      '    if ($item.LastWriteTime -ge $cutoff) { continue }',
      '    try {',
      '      $len = $item.Length',
      '      Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop',
      '      $removed++; $bytes += $len',
      '    } catch { $kept++ }',
      '  }',
      '}',
      "Write-Output ('Removed {0} file(s), {1:N1} MB, not changed for {2} day(s). {3} in use or protected, left in place.' -f $removed, ($bytes / 1MB), $Days, $kept)",
    ),
  },
  {
    name: 'Refresh Group Policy for the computer',
    description: 'Runs gpupdate for the computer\'s policy (not a signed-in user\'s) and waits up to two minutes. It never logs anyone off or restarts the computer; a policy that needs a restart waits for the next one. Exit code is gpupdate\'s.',
    risk: 'low',
    parameters: [],
    content: lines(
      '# Rem0te starter catalog: refresh Group Policy for the computer.',
      "$gp = Join-Path $env:SystemRoot 'System32\\gpupdate.exe'",
      '& $gp /target:computer /force /wait:120',
      'exit $LASTEXITCODE',
    ),
  },
  {
    name: 'Resynchronise the clock',
    description: 'Asks the Windows Time service to resynchronise now, then shows its status. A clock that is minutes out breaks sign-in and certificate checks. Exit code 1 if the resynchronisation was refused (for example, the service is stopped).',
    risk: 'low',
    parameters: [],
    content: lines(
      '# Rem0te starter catalog: resynchronise the clock.',
      "$w32tm = Join-Path $env:SystemRoot 'System32\\w32tm.exe'",
      '& $w32tm /resync',
      '$code = $LASTEXITCODE',
      '& $w32tm /query /status',
      'if ($code -ne 0) { exit 1 }',
    ),
  },
  {
    name: 'Report disk health',
    description: 'Lists each physical disk\'s health and each lettered volume\'s free space. Read-only. Exit code 1 if any physical disk does not report Healthy.',
    risk: 'low',
    parameters: [],
    content: lines(
      '# Rem0te starter catalog: report disk health. Read-only.',
      "$ErrorActionPreference = 'Stop'",
      '$disks = @(Get-PhysicalDisk | Sort-Object DeviceId)',
      "$disks | Format-Table -AutoSize DeviceId, FriendlyName, MediaType, HealthStatus, OperationalStatus, @{ n = 'SizeGB'; e = { [math]::Round($_.Size / 1GB) } } | Out-String -Width 200",
      "Get-Volume | Where-Object { $_.DriveLetter } | Sort-Object DriveLetter | Format-Table -AutoSize DriveLetter, FileSystemLabel, FileSystem, HealthStatus, @{ n = 'FreeGB'; e = { [math]::Round($_.SizeRemaining / 1GB, 1) } }, @{ n = 'SizeGB'; e = { [math]::Round($_.Size / 1GB, 1) } } | Out-String -Width 200",
      "$bad = @($disks | Where-Object { $_.HealthStatus -ne 'Healthy' })",
      'if ($bad.Count -gt 0) { Write-Output "$($bad.Count) physical disk(s) do not report Healthy."; exit 1 }',
      "Write-Output 'Every physical disk reports Healthy.'",
    ),
  },
];
