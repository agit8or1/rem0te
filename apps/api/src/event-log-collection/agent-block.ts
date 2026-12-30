import { MESSAGE_MAX, psRedactFunction } from './redact';

/**
 * The heartbeat's event log collection block (0.316, §327,
 * mon.event-log-collection). Windows PowerShell 5.1, inserted as it is into
 * heartbeat.ps1 by public/windows-script.ts (signed and legacy installers
 * alike), between the action hooks and the tray block. windows-script.ts
 * imports nothing, so it holds this text as a literal (EVENT_COLLECT_BLOCK
 * there); this builder is the source of truth and
 * scripts/unit-event-log-collection.mjs fails unless the two are identical.
 *
 * It runs only when the heartbeat's answer carries `eventCollect`, which the
 * server sends only to an authenticated Windows device whose customer turned
 * collection on (EventCollectionService.forHeartbeat). It:
 *   - reads with Get-WinEvent and nothing else: no write, clear, export,
 *     process or download; every log name is checked against the fixed list
 *     here, where the reading happens, whatever the server said;
 *   - starts after the record the server says it already holds (or the last
 *     24 hours the first time), oldest first, at the policy's levels;
 *   - stops at the server's cap in events and bytes (the policy's bandwidth
 *     cap, clamped here to 16-512 KB and 500 events) or after 20 seconds,
 *     whichever comes first; the rest waits for the next beat, because the
 *     server's cursor only moves past what it received;
 *   - redacts Security log text with Protect-Rem0teEventText before it
 *     leaves (redact.ts; the server redacts it again) and cuts every message
 *     to 2,000 characters;
 *   - posts one batch, with the device secret, to /enrollment/event-collect,
 *     with a 20-second timeout; a failure is dropped silently like the other
 *     best-effort blocks, and the same records are read again next time.
 * Every statement that needs `else` or `catch` carries it inline, so the
 * block survives RustdeskService.joinPs's rule.
 */
export const EVENT_COLLECT_BLOCK_START = '# ---- Event log collection (0.316, §327) -------------------------------------';
export const EVENT_COLLECT_BLOCK_END = '# ---- End of event log collection';

/** Bounds the agent enforces whatever the server sends. */
export const AGENT_MAX_EVENTS = 500;
export const AGENT_MIN_BYTES = 16 * 1024;
export const AGENT_MAX_BYTES = 512 * 1024;
export const AGENT_SECONDS = 20;
export const AGENT_FIRST_LOOKBACK_MS = 24 * 3_600_000;

export const EVENT_COLLECT_BLOCK = [
  EVENT_COLLECT_BLOCK_START,
  '# Only when this device\'s customer turned collection on. Reads, never writes;',
  '# Security log text is redacted here and again on the server.',
  psRedactFunction(),
  'if ($state.agentSecret -and $resp -and $resp.data -and $resp.data.eventCollect) {',
  '    try {',
  '        $ec = $resp.data.eventCollect',
  "        $ecAllowed = @('Application','System','Security','Setup','Windows PowerShell')",
  `        try { $ecMaxBytes = [int]$ec.maxBytes } catch { $ecMaxBytes = ${AGENT_MIN_BYTES} }`,
  `        if ($ecMaxBytes -lt ${AGENT_MIN_BYTES}) { $ecMaxBytes = ${AGENT_MIN_BYTES} }; if ($ecMaxBytes -gt ${AGENT_MAX_BYTES}) { $ecMaxBytes = ${AGENT_MAX_BYTES} }`,
  '        try { $ecMaxEvents = [int]$ec.maxEvents } catch { $ecMaxEvents = 1 }',
  `        if ($ecMaxEvents -lt 1) { $ecMaxEvents = 1 }; if ($ecMaxEvents -gt ${AGENT_MAX_EVENTS}) { $ecMaxEvents = ${AGENT_MAX_EVENTS} }`,
  "        $ecLevels = @(); foreach ($ecL in @($ec.levels)) { if ($null -ne $ecL -and ([string]$ecL -match '^[0-5]$')) { $ecLevels += ('Level=' + [string]$ecL) } }",
  '        $ecOut = @(); $ecBytes = 0; $ecFull = $false',
  '        $ecClock = [Diagnostics.Stopwatch]::StartNew()',
  '        foreach ($ecQ in @($ec.logs | Select-Object -First 5)) {',
  `            if ($ecFull -or $ecClock.Elapsed.TotalSeconds -ge ${AGENT_SECONDS}) { break }`,
  '            $ecLn = [string]$ecQ.log',
  '            if (-not ($ecAllowed -contains $ecLn)) { continue }',
  '            $ecLeft = $ecMaxEvents - $ecOut.Count',
  '            if ($ecLeft -lt 1) { $ecFull = $true; break }',
  `            if ($ecQ.after -and ([string]$ecQ.after -match '^[0-9]{1,19}$')) { $ecCond = @('EventRecordID > ' + [string]$ecQ.after) } else { $ecCond = @('TimeCreated[timediff(@SystemTime) <= ${AGENT_FIRST_LOOKBACK_MS}]') }`,
  "            if ($ecLevels.Count -gt 0) { $ecCond += ('(' + ($ecLevels -join ' or ') + ')') }",
  "            $ecXp = '*[System[' + ($ecCond -join ' and ') + ']]'",
  '            $ecEvs = @()',
  '            # No match is an error to Get-WinEvent, not an empty result.',
  "            try { $ecEvs = @(Get-WinEvent -LogName $ecLn -FilterXPath $ecXp -Oldest -MaxEvents $ecLeft -ErrorAction Stop) } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { continue } }",
  '            foreach ($ce in $ecEvs) {',
  `                if ($ecClock.Elapsed.TotalSeconds -ge ${AGENT_SECONDS}) { $ecFull = $true; break }`,
  "                try { $ecMsg = [string]$ce.Message } catch { $ecMsg = '' }",
  `                if ($ecLn -eq 'Security') { $ecMsg = Protect-Rem0teEventText $ecMsg } elseif ($ecMsg.Length -gt ${MESSAGE_MAX}) { $ecMsg = $ecMsg.Substring(0, ${MESSAGE_MAX}) }`,
  '                $ecPv = [string]$ce.ProviderName; if ($ecPv.Length -gt 128) { $ecPv = $ecPv.Substring(0, 128) }',
  '                $ecSz = [Text.Encoding]::UTF8.GetByteCount($ecMsg) + [Text.Encoding]::UTF8.GetByteCount($ecPv) + 96',
  '                if (($ecBytes + $ecSz) -gt $ecMaxBytes) { $ecFull = $true; break }',
  "                $ecAt = $null; if ($ce.TimeCreated) { $ecAt = $ce.TimeCreated.ToUniversalTime().ToString('o') }",
  '                $ecOut += @{ log = $ecLn; recordId = [string]$ce.RecordId; eventId = [long]$ce.Id; level = [int]$ce.Level; provider = $ecPv; at = $ecAt; message = $ecMsg }',
  '                $ecBytes += $ecSz',
  '            }',
  '        }',
  '        if ($ecOut.Count -gt 0) {',
  '            $ecBody = @{ rustdeskId = $id; agentSecret = $state.agentSecret; events = $ecOut } | ConvertTo-Json -Compress -Depth 4',
  "            Invoke-RestMethod -Uri ('https://' + $state.host + '/api/v1/enrollment/event-collect') -Method Post -Body ([Text.Encoding]::UTF8.GetBytes($ecBody)) -ContentType 'application/json; charset=utf-8' -UseBasicParsing -TimeoutSec 20 -ErrorAction Stop | Out-Null",
  '        }',
  '    } catch { $ecBody = $null; $ecOut = @() }',
  '}',
  EVENT_COLLECT_BLOCK_END,
].join('\n');
