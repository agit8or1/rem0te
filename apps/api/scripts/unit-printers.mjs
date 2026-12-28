#!/usr/bin/env node
/**
 * Printer inventory (0.240, dm.printer-inventory), from the compiled API (no
 * database, no network):
 *
 *   - sanitizePrinters: the stored shape, Win32_Printer's status numbers and
 *     offline flag, the POSIX status words, clamping, duplicates, the cap,
 *     and that nothing but the seven configuration fields is ever kept (a
 *     job, document name, owner or count an agent sends is dropped);
 *   - "not sent" stays unknown (undefined), never an empty list;
 *   - diffInventory: added, removed, a new driver or port; status and the
 *     default printer are not history; a list the older pass lacked is a
 *     baseline;
 *   - the Windows collector, cut from the signed install script, never asks
 *     for print jobs (no Win32_PrintJob, Get-PrintJob or job/document field);
 *   - when PWSH (or pwsh on PATH) is there: Get-Rem0teInventory itself run
 *     under PowerShell over fixture CIM output (Win32_Printer as the CIM
 *     provider returns it, in scripts/fixtures/win32-printer.json), and over
 *     a Print Spooler that does not answer, through ConvertTo-Json as the
 *     agent sends it and then through the server's sanitizer.
 *
 *   cd apps/api && npx nest build && node scripts/unit-printers.mjs
 */
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const E = require(path.join(dist, 'monitoring/engine.js'));
const W = require(path.join(dist, 'public/windows-script.js'));

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const fixture = JSON.parse(readFileSync(path.join(here, 'fixtures', 'win32-printer.json'), 'utf8'));

// ── The sanitiser ──────────────────────────────────────────────────────────
{
  check('no list is unknown, not empty', E.sanitizePrinters(undefined) === undefined && E.sanitizePrinters(null) === undefined && E.sanitizePrinters({ name: 'x' }) === undefined && E.sanitizePrinters('[]') === undefined);
  check('an empty list is "no printers"', Array.isArray(E.sanitizePrinters([])) && E.sanitizePrinters([]).length === 0);
  const codes = { 1: 'other', 2: 'unknown', 3: 'idle', 4: 'printing', 5: 'warming_up', 6: 'stopped', 7: 'offline', 0: 'unknown', 8: 'unknown', 99: 'unknown' };
  for (const [n, w] of Object.entries(codes)) check(`Win32_Printer status ${n} is ${w}`, E.sanitizePrinters([{ name: 'P', status: Number(n) }])[0].status === w);
  check('a fractional status is unknown', E.sanitizePrinters([{ name: 'P', status: 3.5 }])[0].status === 'unknown');
  for (const w of E.PRINTER_STATUS) check(`the word ${w} is kept`, E.sanitizePrinters([{ name: 'P', status: w }])[0].status === w);
  for (const w of ['IDLE', 'exploded', '', ' idle']) check(`the word ${JSON.stringify(w)} is unknown`, E.sanitizePrinters([{ name: 'P', status: w }])[0].status === 'unknown');
  check('WorkOffline overrides an idle status', E.sanitizePrinters([{ name: 'P', status: 3, offline: true }])[0].status === 'offline');
  const hostile = { name: `Fin\u0007ance\r\nHP${'x'.repeat(300)}`, driver: 'D'.repeat(300), port: 'IP_10.0.0.5', shared: 'true', isDefault: 1, network: true, status: 3,
    jobs: [{ document: 'Q4 salaries.xlsx', owner: 'alice', pages: 12 }], documentName: 'secret.pdf', jobCount: 4, owner: 'bob', comment: 'Floor 2', location: 'Room 12', shareName: 'FIN' };
  const [h] = E.sanitizePrinters([hostile]);
  check('exactly the seven fields are kept', JSON.stringify(Object.keys(h).sort()) === JSON.stringify(['driver', 'isDefault', 'name', 'network', 'port', 'shared', 'status']), JSON.stringify(Object.keys(h)));
  check('names and drivers are clamped to 128, control characters gone', h.name.length === 128 && ![...h.name].some((ch) => ch.charCodeAt(0) < 32) && h.driver.length === 128);
  check('a boolean that is not a boolean is unknown (null)', h.shared === null && h.isDefault === null && h.network === true);
  check('nothing about a job leaves the sanitiser', !/salaries|alice|bob|secret|Floor|Room|FIN/.test(JSON.stringify(h)));
  const dup = E.sanitizePrinters([{ name: 'HP', driver: 'first' }, { name: 'hp', driver: 'second' }, { name: '' }, { name: '   ' }, null, 7, { driver: 'no name' }]);
  check('a nameless entry is dropped; duplicate names (any case) keep the first', dup.length === 1 && dup[0].driver === 'first', JSON.stringify(dup));
  const many = E.sanitizePrinters(Array.from({ length: 200 }, (_, i) => ({ name: `Q${String(i).padStart(3, '0')}` })));
  check(`at most ${E.PRINTERS_MAX} are kept, sorted by name`, many.length === E.PRINTERS_MAX && many[0].name === 'Q000' && many.at(-1).name === `Q${String(E.PRINTERS_MAX - 1).padStart(3, '0')}`);
}

// ── Change history ─────────────────────────────────────────────────────────
{
  const p = (name, driver = 'D', port = 'USB001') => ({ name, driver, port });
  const d = (before, after) => E.diffInventory({ printers: before }, { printers: after }).filter((c) => c.category === 'printer');
  check('the first list is a baseline (no earlier list)', d(null, [p('A')]).length === 0 && E.diffInventory(null, { printers: [p('A')] }).length === 0);
  check('a pass without a list compares nothing (no removals)', d([p('A')], null).length === 0);
  const c = d([p('A'), p('B'), p('C', 'old')], [p('a'), p('C', 'new'), p('D')]);
  const s = c.map((x) => `${x.change}:${x.subject}`).sort().join(',');
  check('added, removed and a new driver; a name in another case is the same queue', s === 'added:D,changed:C,removed:B', s);
  check('the change says driver and port', c.find((x) => x.change === 'changed')?.before === 'old on USB001' && c.find((x) => x.change === 'changed')?.after === 'new on USB001');
  check('a new port is a change', d([p('A', 'D', 'USB001')], [p('A', 'D', 'IP_10.0.0.9')]).length === 1);
  const st = E.diffInventory({ printers: [{ ...p('A'), status: 'idle', isDefault: true }] }, { printers: [{ ...p('A'), status: 'offline', isDefault: false }] });
  check('status and the default printer are not history', st.length === 0);
}

// ── The Windows collector, as served ───────────────────────────────────────
const script = W.buildSignedWindowsScript('0.240.0');
const a = script.indexOf('function Get-Rem0teInventory'), b = script.indexOf('function Get-Rem0tePendingUpdates');
check('the collector is in the signed install script', a > 0 && b > a && /Get-CimInstance Win32_Printer -ErrorAction Stop/.test(script.slice(a, b)));
const fn = script.slice(a, b);
const code = fn.replace(/^\s*#.*$/gm, '');
check('it never asks for print jobs or documents', !/Win32_PrintJob|Get-PrintJob|PrintJob|Document|JobCount|JobId|Get-Printer\b/i.test(code), (code.match(/Win32_PrintJob|Get-PrintJob|PrintJob|Document|JobCount|JobId/i) ?? [''])[0]);
check('it sends the seven fields and nothing else about a printer', /\$pq \+= @\{ name = \[string\]\$p\.Name; driver = \[string\]\$p\.DriverName; port = \[string\]\$p\.PortName; shared = \[bool\]\$p\.Shared; isDefault = \[bool\]\$p\.Default; network = \[bool\]\$p\.Network; status = \[int\]\$p\.PrinterStatus; offline = \[bool\]\$p\.WorkOffline \}/.test(fn));
{
  const pwsh = process.env.PWSH || 'pwsh';
  let have = true; try { execFileSync(pwsh, ['-NoProfile', '-Command', '1'], { stdio: 'ignore' }); } catch { have = false; }
  if (!have) console.log('  (pwsh not found: the collector fixture run is skipped; set PWSH)');
  else {
    const dir = mkdtempSync(path.join(tmpdir(), 'printers-'));
    try {
      writeFileSync(path.join(dir, 'fx.json'), JSON.stringify(fixture.printers));
      // Stand-ins for what the collector reads besides printers: CIM classes
      // answer nothing, the registry nothing. Win32_Printer answers the
      // fixture, or throws as a stopped Print Spooler does.
      const run = (mode) => {
        writeFileSync(path.join(dir, 'run.ps1'), `
$fx = Get-Content -Raw -LiteralPath '${path.join(dir, 'fx.json')}' | ConvertFrom-Json
function Get-CimInstance { $ClassName = [string]$args[0]
  if ($ClassName -eq 'Win32_PrintJob') { throw 'the collector asked for print jobs' }
  if ($ClassName -ne 'Win32_Printer') { return $null }
  if ('${mode}' -eq 'stopped') { throw 'The RPC server is unavailable.' }
  if ('${mode}' -eq 'one') { return $fx[0] }
  return @($fx | ForEach-Object { $_ })
}
function Get-ItemProperty { return @() }
function Get-TimeZone { return [pscustomobject]@{ Id = 'UTC' } }
function Get-Rem0teRemovalKind { return 'none' }
${fn}
$i = Get-Rem0teInventory
@{ inventory = $i } | ConvertTo-Json -Depth 8 -Compress
`);
        return JSON.parse(execFileSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', path.join(dir, 'run.ps1')], { encoding: 'utf8' })).inventory;
      };
      const inv = run('ok');
      check('collector: the fixture\'s printers are all sent', Array.isArray(inv.printers) && inv.printers.length === fixture.printers.length, JSON.stringify(inv.printers).slice(0, 200));
      const sent = Object.fromEntries(inv.printers.map((p) => [p.name, p]));
      for (const f of fixture.printers) {
        const s = sent[f.Name];
        check(`collector: ${f.Name}: name, driver, port, shared, default, network, status, offline as Win32_Printer says`,
          !!s && s.driver === f.DriverName && s.port === f.PortName && s.shared === f.Shared && s.isDefault === f.Default && s.network === f.Network && s.status === f.PrinterStatus && s.offline === f.WorkOffline,
          JSON.stringify(s));
        check(`collector: ${f.Name}: nothing else is sent`, !!s && Object.keys(s).sort().join() === 'driver,isDefault,name,network,offline,port,shared,status', Object.keys(s ?? {}).join());
      }
      const stored = E.sanitizePrinters(inv.printers);
      const want = Object.fromEntries(fixture.expected.map((x) => [x.name, x]));
      check('collector → server: the stored list is the fixture\'s expected one', JSON.stringify(stored) === JSON.stringify([...fixture.expected].sort((x, y) => x.name.localeCompare(y.name))), JSON.stringify(stored));
      check('collector → server: nothing in the fixture about jobs or comments is stored', !/Comment|Location|ShareName|JobCount|alice/i.test(JSON.stringify(stored)) && !!want);
      const one = run('one');
      check('collector: one printer is still a list', Array.isArray(one.printers) && one.printers.length === 1, JSON.stringify(one.printers));
      const down = run('stopped');
      check('collector: a Print Spooler that does not answer sends no list (null), never an empty one', down.printers === null && Array.isArray(down.gpus), JSON.stringify(down.printers));
      check('collector → server: and the server keeps that as unknown', E.sanitizePrinters(down.printers) === undefined);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }
}

// ── 0.311 (§236 changed, dm.printer-inventory-per-user): each signed-in account's own printers ──
{
  const UP = require(path.join(dist, 'endpoint-inventory/user-printers.js'));
  const sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001';
  const kept = UP.sanitizeUserPrinters([
    { sid, account: 'CONTOSO\\alice', connections: [{ server: 'print01', name: 'Floor 2', password: 'x' }, { server: 'print01', name: 'floor 2' }, { server: '', name: 'x' }], defaultPrinter: '\\\\print01\\Floor 2', jobs: ['payroll.xlsx'], credential: 'secret' },
    { sid: 'S-1-5-18', account: 'SYSTEM', connections: [] },
    { sid: `${sid}_Classes`, account: 'x', connections: [] },
    { sid, account: 'dup', connections: [] },
  ]);
  check('per-user printers: only user SIDs, once each; exactly sid, account, connections ({ server, name }) and default; nothing else kept',
    kept.length === 1 && JSON.stringify(Object.keys(kept[0])) === JSON.stringify(['sid', 'account', 'connections', 'defaultPrinter']) && kept[0].connections.length === 1
      && JSON.stringify(kept[0].connections[0]) === JSON.stringify({ server: 'print01', name: 'Floor 2' }) && !/payroll|secret|password/.test(JSON.stringify(kept)), JSON.stringify(kept));
  check('per-user printers: not sent stays unknown; the caps hold (20 accounts, 32 connections)',
    UP.sanitizeUserPrinters(null) === undefined
      && UP.sanitizeUserPrinters(Array.from({ length: 50 }, (_, i) => ({ sid: `S-1-5-21-1-2-3-${1000 + i}`, connections: Array.from({ length: 80 }, (_, j) => ({ server: 's', name: `p${j}` })) }))).every((a, _i, all) => all.length === 20 && a.connections.length === 32));
  const signed = W.buildSignedWindowsScript('0.311.0');
  const blk = signed.slice(signed.indexOf(W.USER_PRINTERS_BLOCK_START), signed.indexOf(W.USER_PRINTERS_BLOCK_END));
  check('per-user printers: the served script carries the block once, called from the inventory, and passes its guard',
    signed.split(W.USER_PRINTERS_BLOCK_START).length === 2 && /userPrinters = \$userPrinters/.test(signed) && W.assertUserPrintersBlockSafe(signed) === signed && blk.length > 800);
  const refused = (mut) => { const m = mut(blk); if (m === blk) return false; try { W.assertUserPrintersBlockSafe(signed.replace(blk, m)); return false; } catch { return true; } };
  check('per-user printers: the guard refuses a connection value read, another key, a write, a credential, a print job, a lost bound or the SID filter dropped',
    refused((b) => b.replace("$parts = ([string]$ck.PSChildName).Split(',')", "$parts = ([string]$ck.PSChildName).Split(','); $v = Get-ItemProperty -LiteralPath $ck.PSPath"))
      && refused((b) => b.replace("'\\Printers\\Connections'", "'\\Network'")) && refused((b) => b.replace('return $out', "Set-ItemProperty -Path 'x' -Name y -Value 1\n    return $out"))
      && refused((b) => b.replace('return $out', '$c = Get-StoredCredential\n    return $out')) && refused((b) => b.replace('return $out', '$j = Get-PrintJob\n    return $out'))
      && refused((b) => b.replace('-ge 20', '-ge 200')) && refused((b) => b.replace('-First 32', '-First 3200'))
      && refused((b) => b.replace("if ($sid -cnotmatch '^S-1-5-21(-[0-9]{1,10}){4}$') { continue }", ''))
      && refused((b) => b.replace('defaultPrinter = $defaultPrinter', 'defaultPrinter = $dev')));
}

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) { console.log(failures.map((f) => `  - ${f}`).join('\n')); process.exit(1); }
console.log('ALL PASSED');
