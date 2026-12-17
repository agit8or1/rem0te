<#
  PSScriptAnalyzer over a list of files (0.232, security invariant 224; docs/security-scans.md).

    pwsh -NoProfile -NonInteractive -File scripts/psscriptanalyzer.ps1 `
      -ModulePath DIR/PSScriptAnalyzer.psd1 -List FILES.txt -Out REPORT.json

  Every file in -List (one path per line, as scripts/powershell-files.mjs
  prints them) is analysed with the default rule set and every severity. The
  report names each file as the list gave it, so the gate can check that
  every listed file was read. scripts/scan-gate.mjs --psscriptanalyzer
  decides what blocks. A file that cannot be read, or a module that cannot
  be loaded, stops the script with a non-zero exit: that is not a clean scan.
#>
param(
  [Parameter(Mandatory = $true)][string]$ModulePath,
  [Parameter(Mandatory = $true)][string]$List,
  [Parameter(Mandatory = $true)][string]$Out
)
$ErrorActionPreference = 'Stop'
Import-Module -Name $ModulePath -Force
$module = Get-Module -Name PSScriptAnalyzer
$files = @(Get-Content -LiteralPath $List | Where-Object { $_ -ne '' })
if ($files.Count -eq 0) { throw "no files listed in $List" }
$diagnostics = [System.Collections.Generic.List[object]]::new()
foreach ($f in $files) {
  if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "not a file: $f" }
  foreach ($d in @(Invoke-ScriptAnalyzer -Path $f)) {
    $diagnostics.Add([ordered]@{
      file = $f; line = $d.Line; column = $d.Column; rule = $d.RuleName
      severity = [string]$d.Severity; message = $d.Message
    })
  }
}
$report = [ordered]@{
  tool = 'PSScriptAnalyzer'; version = [string]$module.Version
  powershell = [string]$PSVersionTable.PSVersion
  files = $files; diagnostics = $diagnostics
}
$report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Out -Encoding utf8NoBOM
