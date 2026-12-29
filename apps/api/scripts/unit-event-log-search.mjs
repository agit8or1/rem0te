#!/usr/bin/env node
// Tests for central event-log search's pure part (0.265, mon.event-log-search,
// §268): apps/api/src/event-log-search/query.ts, against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-event-log-search.mjs
//
// Proves the query string is parsed and bounded (an unknown value is a 400,
// never widened into a default), the level names map to Windows' numbers
// (Information is 4 and 0), the default and widest time range, the export's
// audit filters carry no free text, a row's shape (monitored-only and
// fetched-only fields never leak across), and the CSV line's columns.
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const m = require(join(here, '..', 'dist', 'event-log-search', 'query.js'));
const { csvCell } = require(join(here, '..', 'dist', 'endpoints', 'endpoint-list.service.js'));

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x);
const NOW = Date.parse('2026-12-22T12:00:00Z');
const DAY = 86_400_000;
const refuses = (q, re, n) => {
  try { m.parseEventSearchQuery(q, NOW); check(false, n, 'accepted'); } catch (e) {
    const r = e.getResponse?.() ?? {};
    check(e.getStatus?.() === 400 && r.code === 'BAD_FILTER' && re.test(r.message), n, `${e.getStatus?.()} ${J(r)}`);
  }
};

section('Defaults');
const d = m.parseEventSearchQuery({}, NOW);
check(J(d.sources) === J(['collected', 'monitored', 'fetched']), 'all three stored sources by default (0.316 adds collected)', J(d.sources));
check(d.to.getTime() === NOW && d.from.getTime() === NOW - 7 * DAY, 'the last seven days by default', `${d.from.toISOString()} – ${d.to.toISOString()}`);
check(d.page === 1 && d.pageSize === 50 && d.levels.length === 0 && d.levelValues.length === 0 && d.logs.length === 0, 'page 1 of 50, every level and log');
check(d.customerId === null && d.groupId === null && d.text === null && d.eventId === null, 'no customer, group, text or event id');

section('Levels by name, to Windows\' numbers');
const lv = m.parseEventSearchQuery({ level: 'information,critical' }, NOW);
check(J(lv.levelValues) === J([0, 1, 4]), 'Information is 4 and 0 (LogAlways), Critical 1', J(lv.levelValues));
check(J(m.parseEventSearchQuery({ level: ['error', 'warning', 'error'] }, NOW).levelValues) === J([2, 3]), 'repeated values and arrays: Error 2, Warning 3, once each');
check(m.levelName(0) === 'Information' && m.levelName(1) === 'Critical' && m.levelName(5) === 'Verbose' && m.levelName(null) === 'Unknown' && m.levelName(9) === 'Unknown',
  'level names: 0 Information, 1 Critical, 5 Verbose, missing or out of range Unknown');

section('Refusals: an unknown value is a 400, never a default');
refuses({ source: 'everything' }, /source must be one of/, 'an unknown source');
refuses({ log: 'Microsoft-Windows-Sysmon/Operational' }, /log must be one of/, 'a log outside the five');
refuses({ level: 'fatal' }, /level must be one of/, 'an unknown level');
refuses({ eventId: '-1' }, /eventId/, 'a negative event id');
refuses({ eventId: '4294967296' }, /eventId/, 'an event id above 32 bits');
refuses({ eventId: '12abc' }, /eventId/, 'an event id that is not a number');
refuses({ text: 'a' }, /text must be 2 to 200/, 'one character of text');
refuses({ text: 'x'.repeat(201) }, /text must be 2 to 200/, '201 characters of text');
refuses({ provider: 'p'.repeat(129) }, /provider/, 'a provider over 128 characters');
refuses({ customerId: "x' OR 1=1 --" }, /customerId is not a valid id/, 'a customer id that is not an id');
refuses({ groupId: 'short' }, /groupId is not a valid id/, 'a group id that is too short');
refuses({ from: 'yesterday' }, /from must be a date/, 'a from that is not ISO 8601');
refuses({ from: '2026-12-22T10:00:00Z', to: '2026-12-21T10:00:00Z' }, /from must be before to/, 'from after to');
refuses({ from: '2025-01-01T00:00:00Z', to: '2026-12-22T00:00:00Z' }, /at most 400 days/, 'a range over 400 days');
refuses({ page: '0' }, /page/, 'page 0');
refuses({ page: '501' }, /page/, 'page 501');
refuses({ pageSize: '201' }, /pageSize/, 'a page of 201');
refuses({ level: Array(11).fill('error') }, /Too many values/, 'eleven values for one filter');
refuses({ level: [{ x: 1 }] }, /must be text/, 'an object as a filter value');

section('Accepted values');
const ok = m.parseEventSearchQuery({ businessId: 'cust_12345678', source: 'fetched', log: 'Security', eventId: '4625', text: ' failed logon ', from: '2026-12-01', to: '2026-12-22T00:00:00Z', page: '3', pageSize: '200' }, NOW);
check(ok.customerId === 'cust_12345678' && J(ok.sources) === J(['fetched']) && J(ok.logs) === J(['Security']) && ok.eventId === 4625 && ok.text === 'failed logon' && ok.page === 3 && ok.pageSize === 200,
  'businessId is the customer; source, log, event id, trimmed text, page and size kept', J(ok));
check(ok.from.toISOString() === '2026-12-01T00:00:00.000Z', 'a date alone is midnight UTC', ok.from.toISOString());
check(m.parseEventSearchQuery({ eventId: '4294967295' }, NOW).eventId === 4294967295, 'the largest event id is accepted');

section('The export\'s audit entry records no free text');
const af = m.auditFilters(m.parseEventSearchQuery({ text: 'password=hunter2', provider: 'Secret-Provider', tag: 'vip-ceo', eventId: '4625' }, NOW));
check(af.text === true && af.provider === true && af.tag === true && af.eventId === 4625 && !/hunter2|Secret-Provider|vip-ceo/.test(J(af)), 'text, provider and tag are recorded as present, never their words', J(af));
check(J(m.auditFilters(d)).includes('"text":false'), 'absent text is recorded as false');

section('Rows: the console\'s and the JSON export\'s shape');
const dev = { id: 'ep_1', name: 'ws-01.corp', customer: { id: 'c1', name: 'Acme' }, site: null };
const at = new Date('2026-12-20T10:00:00Z');
const mon = m.rowOut({ source: 'monitored', key: 'f1', endpointId: 'ep_1', at, log: 'System', level: 2, provider: 'disk', eventId: 7n, message: 'bad block', seen: 12, firstSeenAt: new Date('2026-12-01T00:00:00Z'), eventAt: null, class: 'HARDWARE', monitorKey: 'disk-errors', commandId: 'should-not-show' }, dev);
check(mon.sourceLabel === 'Monitor match' && mon.eventId === 7 && mon.levelName === 'Error' && mon.seen === 12 && mon.firstSeenAt === '2026-12-01T00:00:00.000Z' && mon.class === 'HARDWARE' && mon.monitorKey === 'disk-errors' && mon.commandId === null,
  'a monitored row: bigint event id as a number, seen, first seen, class and monitor; no command id', J(mon));
const fet = m.rowOut({ source: 'fetched', key: 'c1:3', endpointId: 'ep_9', at, log: 'Security', level: 0, provider: 'Microsoft-Windows-Security-Auditing', eventId: 4625, message: '=cmd|calc', seen: 5, firstSeenAt: at, eventAt: at, class: 'X', monitorKey: 'y', commandId: 'c1' }, undefined);
check(fet.sourceLabel === 'Fetch' && fet.levelName === 'Information' && fet.seen === null && fet.firstSeenAt === null && fet.class === null && fet.monitorKey === null && fet.commandId === 'c1',
  'a fetched row: no seen, first seen, class or monitor; its command id', J(fet));
const col = m.rowOut({ source: 'collected', key: '42', endpointId: 'ep_1', at, log: 'Security', level: 0, provider: 'Microsoft-Windows-Security-Auditing', eventId: 4624n, message: 'Account Name: [redacted]', seen: 3, firstSeenAt: at, eventAt: at, class: 'X', monitorKey: 'y', commandId: 'c9', redacted: true }, dev);
check(col.sourceLabel === 'Collected' && col.redacted === true && col.eventId === 4624 && col.seen === null && col.firstSeenAt === null && col.class === null && col.monitorKey === null && col.commandId === null,
  '0.316: a collected row says it was redacted; no seen, first seen, class, monitor or command id', J(col));
check(mon.redacted === null && fet.redacted === null, 'only a collected row carries the redacted flag');
check(fet.device.id === 'ep_9' && fet.device.name === '' && fet.customer === null, 'a device no longer readable is its id with no name or customer, never another device\'s');

section('CSV');
const line = m.csvLine(fet);
check(line.length === m.CSV_HEADER.length, `one cell per column (${m.CSV_HEADER.length})`, `${line.length}`);
check(line.map(csvCell)[9] === `"'=cmd|calc"`, 'a message that a spreadsheet would read as a formula is neutralised by csvCell', line.map(csvCell)[9]);

section('The statement says what is and is not searched');
check(/collected from the devices of customers that turned event log collection on/.test(m.STORED_STATEMENT) && /kept 30 days/.test(m.STORED_STATEMENT) && /not collected, matched by a monitor or fetched is not on the server and cannot be found here/.test(m.STORED_STATEMENT),
  'the statement says what is collected (0.316), for how long, and that the rest cannot be found');
const web = readFileSync(join(here, '..', '..', 'web', 'components', 'monitoring', 'event-log-search.tsx'), 'utf8');
check(!web.includes('cannot be found here'), 'the console draws the server\'s statement, it holds no copy of its own');

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
if (failures.length) { for (const x of failures) console.log(`  - ${x}`); process.exit(1); }
