#!/usr/bin/env node
/**
 * 0.242 (§238, sec.app-lifecycle): installed-application end of support from
 * a bundled, sourced table, matched against the stored software inventory.
 *
 *   - the table: every product and line has an https source and a checked
 *     date, every date parses, nothing is checked after the table's review;
 *   - matching: names and versions as Windows reports them, each product's
 *     look-alikes left out (Microsoft 365 Apps, Python Launcher, SQL Server
 *     client components, .NET SDKs and the .NET Framework);
 *   - edges: the last day of support is still supported, the day after is
 *     ended; 90 days before is ending, 91 is supported; a month-precision
 *     date is ending through its month and ended only after it;
 *   - unknown: a program not in the table gets no state (never "supported");
 *     a recognised product on a line the table does not list is Unknown; a
 *     table more than a year old makes everything Unknown;
 *   - devices: Unknown first (not Windows, no inventory, stale inventory,
 *     stale table), then ended, ending, and none_found only last; the fleet
 *     tally counts only devices whose state is decided.
 *
 * Pure: no database, no API. Needs a built dist (`npx nest build`).
 */
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const dist = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const L = require(path.join(dist, 'security-center/app-lifecycle.js'));
const {
  LIFECYCLE_CATALOG, LIFECYCLE_TABLE_REVIEWED, LIFECYCLE_SOON_DAYS, LIFECYCLE_INVENTORY_STALE_MS,
  catalogProblems, dateSpan, matchProgram, deviceLifecycle, tallyLifecycle, summariseLifecycle, tableStale, lineOf,
} = L;

let pass = 0, fail = 0; const failures = [];
const check = (c, m, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${m}`); } else { fail++; failures.push(m); console.log(`  \x1b[31m✗\x1b[0m ${m}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x);
const DAY = 86_400_000;
const at = (iso) => Date.parse(iso);
const NOW = at('2026-12-20T12:00:00Z');
const m = (name, version = null, now = NOW) => matchProgram({ name, version }, now);

section('The table: sourced, dated, checked');
{
  check(catalogProblems().length === 0, 'catalogProblems() finds nothing in the bundled table', J(catalogProblems()));
  check(LIFECYCLE_CATALOG.length >= 6, `${LIFECYCLE_CATALOG.length} products`);
  const all = LIFECYCLE_CATALOG.flatMap((p) => [p.source, ...p.lines.map((l) => l.source ?? p.source)]);
  check(all.every((u) => u.startsWith('https://')), 'every product and line source is https');
  check(LIFECYCLE_CATALOG.every((p) => p.checked === LIFECYCLE_TABLE_REVIEWED), `every product was checked on ${LIFECYCLE_TABLE_REVIEWED}`);
  check(LIFECYCLE_CATALOG.every((p) => p.platforms.length === 1 && p.platforms[0] === 'windows'), 'every product applies to Windows only (upstream dates are not a distribution\'s)');
  // The validator itself refuses each defect.
  const bad = [
    { ...LIFECYCLE_CATALOG[0], id: 'x1', source: 'http://example.com/' },
    { ...LIFECYCLE_CATALOG[0], id: 'x2', checked: '2026-13-01' },
    { ...LIFECYCLE_CATALOG[0], id: 'x3', lines: [{ line: '1', label: 'One', endsOn: '2026-02-30' }] },
    { ...LIFECYCLE_CATALOG[0], id: 'x4', lines: [{ line: '1', label: 'One', endsOn: '2027-01-01', source: 'ftp://x' }] },
    { ...LIFECYCLE_CATALOG[0], id: 'x5', lines: [] },
    { ...LIFECYCLE_CATALOG[0], id: 'x6', checked: '2099-01-01' },
    { ...LIFECYCLE_CATALOG[0], id: 'x7', platforms: ['linux'] },
  ];
  const probs = catalogProblems(bad);
  check(['x1', 'x2', 'x3', 'x4', 'x5', 'x6', 'x7'].every((id) => probs.some((p) => p.startsWith(`${id}`))), 'the validator refuses http, a bad checked date, an impossible end date, a non-https line source, no lines, a future check and a non-Windows platform', J(probs));
  check(dateSpan('2027-10')?.precision === 'month' && dateSpan('2026-10-13')?.precision === 'day' && dateSpan('2026-02-30') === null && dateSpan('26-10-13') === null, 'dates: a day, a month, refused impossible or malformed');
}

section('Matching names and versions as Windows reports them');
{
  const cases = [
    ['Microsoft Office Professional Plus 2016', null, 'microsoft-office', '2016'],
    ['Microsoft Office LTSC Professional Plus 2021 - en-us', '16.0.14332.20800', 'microsoft-office', '2021'],
    ['Microsoft Office Home and Business 2019 - en-us', '16.0.10411.20011', 'microsoft-office', '2019'],
    ['Microsoft Office Standard 2013', '15.0.4569.1506', 'microsoft-office', '2013'],
    ['Microsoft SQL Server 2016 (64-bit)', null, 'microsoft-sql-server', '2016'],
    ['Microsoft SQL Server 2019 Express LocalDB', '15.0.2000.5', 'microsoft-sql-server', '2019'],
    ['Microsoft .NET Runtime - 8.0.11 (x64)', '64.44.23628', 'microsoft-dotnet', '8.0'],
    ['Microsoft Windows Desktop Runtime - 6.0.36 (x64)', '48.144.23186', 'microsoft-dotnet', '6.0'],
    ['Microsoft ASP.NET Core 8.0.11 - Shared Framework (x64)', '8.0.11.24521', 'microsoft-dotnet', '8.0'],
    ['Microsoft .NET Core Runtime - 3.1.32 (x64)', '24.128.31910', 'microsoft-dotnet', '3.1'],
    ['Microsoft .NET Runtime - 10.0.1 (x64)', '80.4.1', 'microsoft-dotnet', '10.0'],
    ['Python 3.9.13 (64-bit)', '3.9.13150.0', 'python', '3.9'],
    ['Python 3.12.0rc2 (64-bit)', '3.12.122.0', 'python', '3.12'],
    ['Node.js', '20.11.0', 'nodejs', '20'],
    ['Node.js', 'v22.3.0', 'nodejs', '22'],
    ['PHP 8.1.27', null, 'php', '8.1'],
  ];
  for (const [name, version, id, line] of cases) {
    const r = m(name, version);
    check(r?.productId === id && r?.line === line, `"${name}"${version ? ` ${version}` : ''} → ${id} ${line}`, J(r));
  }
  const notProducts = [
    'Microsoft 365 Apps for business - en-us', 'Microsoft Office 365 ProPlus - en-us', 'Microsoft Visio Professional 2016', 'Microsoft Office Proofing Tools 2016 - English',
    'Microsoft SQL Server 2012 Native Client', 'Microsoft SQL Server 2016 T-SQL Language Service', 'Microsoft SQL Server Management Studio - 19.3',
    'Microsoft .NET Framework 4.8.1', 'Microsoft .NET SDK 8.0.404 (x64)', 'Microsoft .NET Host - 8.0.11 (x64)',
    'Python Launcher', 'Python 3.11.4 Core Interpreter (64-bit)', 'Python 3.11.4 pip Bootstrap (64-bit)',
    'Node.js Tools', '7-Zip 23.01 (x64)', 'Adobe Acrobat Reader DC', 'Java 8 Update 381', 'Google Chrome', '',
  ];
  for (const n of notProducts) check(m(n, '1.0') === null, `"${n}" is not in the catalog: no state at all`);
  check(matchProgram({ name: 42, version: '1' }, NOW) === null && matchProgram({}, NOW) === null, 'a malformed row is no match');
  check(lineOf('20.11.0', 1) === '20' && lineOf('3', 2) === null && lineOf('abc', 1) === null && lineOf(undefined, 1) === null, 'lineOf: a major, no minor, no digits, no version');
}

section('States at the edges');
{
  // SQL Server 2016: extended support's last day 2026-07-14 (Microsoft: ends 7/15/2026 6:59:59 AM PT).
  const sql = (iso) => m('Microsoft SQL Server 2016 (64-bit)', null, at(iso));
  check(sql('2026-07-14T23:59:59Z').state === 'ending' && sql('2026-07-14T23:59:59Z').daysLeft === 0, 'SQL Server 2016 on its last day (2026-07-14): ending, 0 days', J(sql('2026-07-14T23:59:59Z')));
  check(sql('2026-07-15T00:00:00Z').state === 'ended', 'SQL Server 2016 the day after: ended');
  check(sql('2026-04-15T00:00:00Z').state === 'ending' && sql('2026-04-15T00:00:00Z').daysLeft === 90, '90 days before: ending (90 days)', J(sql('2026-04-15T00:00:00Z')));
  check(sql('2026-04-14T00:00:00Z').state === 'supported' && sql('2026-04-14T00:00:00Z').daysLeft === 91, '91 days before: supported', J(sql('2026-04-14T00:00:00Z')));
  check(LIFECYCLE_SOON_DAYS === 90, 'the window is 90 days');
  // Python 3.11: "2027-10", month precision.
  const py = (iso) => m('Python 3.11.9 (64-bit)', '3.11.9150.0', at(iso));
  check(py('2027-07-02T12:00:00Z').state === 'supported', 'Python 3.11 ("2027-10") on 2027-07-02 (91 days before October): supported', J(py('2027-07-02T12:00:00Z')));
  check(py('2027-07-03T12:00:00Z').state === 'ending', 'on 2027-07-03 (90 days before October): ending');
  check(py('2027-10-31T23:59:59Z').state === 'ending' && /during October 2027/.test(py('2027-10-31T23:59:59Z').detail), 'on the last second of October 2027: still ending, "during October 2027"', J(py('2027-10-31T23:59:59Z')));
  check(py('2027-11-01T00:00:00Z').state === 'ended' && /in October 2027/.test(py('2027-11-01T00:00:00Z').detail), 'on 2027-11-01: ended "in October 2027"');
  // At NOW (2026-12-20).
  const at20 = [
    ['Microsoft Office Professional Plus 2016', null, 'ended'], ['Microsoft Office Home and Business 2021', null, 'ended'],
    ['Microsoft Office LTSC Professional Plus 2024', null, 'supported'], ['Microsoft .NET Runtime - 8.0.11 (x64)', null, 'ended'],
    ['Microsoft .NET Runtime - 10.0.1 (x64)', null, 'supported'], ['Python 3.10.11 (64-bit)', null, 'ended'], ['Python 3.13.1 (64-bit)', null, 'supported'],
    ['Node.js', '20.11.0', 'ended'], ['Node.js', '24.1.0', 'supported'], ['PHP 8.2.10', null, 'ending'], ['Microsoft SQL Server 2017 (64-bit)', null, 'supported'],
  ];
  for (const [n, v, s] of at20) check(m(n, v)?.state === s, `on 2026-12-20, ${n}${v ? ` ${v}` : ''}: ${s}`, J(m(n, v)));
  const e = m('Microsoft SQL Server 2014 (64-bit)');
  check(e.state === 'ended' && e.endsOn === '2024-07-09' && e.source === 'https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2014' && /Extended Security Updates/.test(e.detail),
    'an ended match carries its date, its line\'s own source and says paid extended updates cannot be seen', J(e));
}

section('Unknown is never "supported"');
{
  const py316 = m('Python 3.16.0 (64-bit)');
  check(py316?.state === 'unknown' && py316.endsOn === null && /not in the lifecycle table/.test(py316.detail), 'a recognised product on a line the table does not list (Python 3.16): unknown', J(py316));
  const node8 = m('Node.js', '8.17.0');
  check(node8?.state === 'unknown', 'an older line the table does not list (Node.js 8): unknown, not ended or supported');
  check(m('Node.js', null)?.state === 'unknown' && m('Node.js', 'beta')?.state === 'unknown', 'Node.js with no readable version: unknown');
  const late = at(LIFECYCLE_TABLE_REVIEWED + 'T00:00:00Z') + 366 * DAY;
  check(tableStale(late) && !tableStale(NOW), 'the table is stale a year and a day after its review, and not today');
  const s = m('Python 3.13.1 (64-bit)', null, late);
  check(s.state === 'unknown' && /more than a year ago/.test(s.detail), 'with a stale table a line otherwise supported is unknown', J(s));
}

section('Per device: Unknown first, none_found last');
{
  const fresh = NOW - 3_600_000;
  const sw = [
    { name: 'Microsoft Office Professional Plus 2016', version: '16.0.4266.1001', publisher: 'Microsoft Corporation' },
    { name: 'Node.js', version: '24.1.0', publisher: 'Node.js Foundation' },
    { name: 'Google Chrome', version: '131.0.6778.140', publisher: 'Google LLC' },
    { name: 'PHP 8.2.10', version: '8.2.10' },
  ];
  const win = deviceLifecycle({ platform: 'Windows 11 Pro', software: sw, inventoryAt: fresh }, NOW);
  check(win.state === 'ended' && win.ended === 1 && win.ending === 1 && win.notInCatalog === 1 && win.matches.length === 3 && win.matches[0].state === 'ended', 'Windows with Office 2016, Node 24, Chrome and PHP 8.2: ended (1), ending (1), Chrome not in the catalog', J(win));
  check(!win.matches.some((x) => x.name === 'Google Chrome'), 'the unrecognised program is never listed with a state');
  const near = deviceLifecycle({ platform: 'Windows 11 Pro', software: [sw[3], sw[2]], inventoryAt: fresh }, NOW);
  check(near.state === 'ending', 'only PHP 8.2 near its end: ending');
  const none = deviceLifecycle({ platform: 'Windows 11 Pro', software: [sw[1], sw[2]], inventoryAt: fresh }, NOW);
  check(none.state === 'none_found' && none.matches.length === 1 && none.matches[0].state === 'supported', 'Node 24 and Chrome: none_found (Node supported by its date, Chrome not assessed)');
  const empty = deviceLifecycle({ platform: 'Windows 11 Pro', software: [sw[2]], inventoryAt: fresh }, NOW);
  check(empty.state === 'none_found' && empty.matches.length === 0 && empty.notInCatalog === 1, 'nothing recognised: none_found, which says only that nothing recognised is past or near its end');
  const stale = deviceLifecycle({ platform: 'Windows 11 Pro', software: sw, inventoryAt: NOW - LIFECYCLE_INVENTORY_STALE_MS - 1 }, NOW);
  check(stale.state === 'unknown' && stale.reason === 'stale_inventory' && stale.matches.length === 3, 'a stale inventory: unknown (its matches kept, unconfirmed)');
  check(deviceLifecycle({ platform: 'Windows 11 Pro', software: null, inventoryAt: null }, NOW).reason === 'no_inventory', 'no inventory: unknown, no_inventory');
  check(deviceLifecycle({ platform: 'Windows 11 Pro', software: sw, inventoryAt: null }, NOW).reason === 'no_inventory', 'software with no collection time: unknown, no_inventory');
  const lin = deviceLifecycle({ platform: 'Linux (Ubuntu 22.04)', software: [{ name: 'python3', version: '3.10.12-1~22.04' }], inventoryAt: fresh }, NOW);
  check(lin.state === 'not_assessed' && lin.reason === 'not_windows', 'Linux: not assessed (the distribution backports fixes past upstream end of life)');
  check(deviceLifecycle({ platform: 'macOS 15', software: sw, inventoryAt: fresh }, NOW).state === 'not_assessed', 'macOS: not assessed');
  const late = at(LIFECYCLE_TABLE_REVIEWED + 'T00:00:00Z') + 400 * DAY;
  check(deviceLifecycle({ platform: 'Windows 11 Pro', software: sw, inventoryAt: late - 3_600_000 }, late).reason === 'table_stale', 'a stale table: unknown, table_stale');
  const dup = deviceLifecycle({ platform: 'Windows 11 Pro', software: [sw[0], sw[0]], inventoryAt: fresh }, NOW);
  check(dup.matches.length === 1, 'one program listed twice is one match');

  const tally = tallyLifecycle([win, near, none, stale]);
  check(tally.length === 2 && tally[0].label === 'Office 2016' && tally[0].devices === 1 && tally[1].label === 'PHP 8.2' && tally[1].devices === 2,
    'the fleet tally: Office 2016 on one device (ended first), PHP 8.2 on two; the stale device is not counted', J(tally));
  const sum = summariseLifecycle([win, near, none, stale, lin]);
  check(sum.ended === 1 && sum.ending === 1 && sum.noneFound === 1 && sum.unknown === 1 && sum.notAssessed === 1 && sum.unknownBy.stale_inventory === 1, 'the summary counts each state and each Unknown reason', J(sum));
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
