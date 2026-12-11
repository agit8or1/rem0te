#!/usr/bin/env node
// The large-fleet reads of 0.179 (perf.dashboard-large, perf.reports-large,
// perf.refusal-cost, perf.fleet-list-large; §169, docs/server-sizing.md).
//
//   cd apps/api && npx nest build && node scripts/unit-fleet-large.mjs
//
// What can be proved without a database, against the compiled services with a
// recording stand-in for Prisma:
//   - an export over EXPORT_MAX_ROWS (the four one-row-per-device reports),
//     alert frequency and offline time over ALERT_ROWS_MAX, and the alert
//     frequency export over either cap are refused on a count, with the same
//     code and message as before, before any row is read and before anything
//     is audited; at exactly the cap the count refuses nothing;
//   - the count is asked under the same where as the read (devicesWhere, and
//     alertsWhere AND the period), so it refuses what the read would have;
//   - the overview, agent coverage and device health each issue one statement,
//     each classifying the computers once (MATERIALIZED), and their answers
//     map back exactly (epoch milliseconds to dates, the lists, the map);
//   - the device list's export refuses on the page's ids before the rows are
//     read whole.
// That the figures equal 0.178's is e2e-fleet-large.mjs's and
// e2e-fleet-aggregates.mjs's, against a seeded database.

import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const require = createRequire(join(API, 'package.json'));
const dist = (...p) => require(join(API, 'dist', ...p));
const F = dist('reports', 'fleet-sql.js');
const { ReportsService } = dist('reports', 'reports.service.js');
const { EndpointListService } = dist('endpoints', 'endpoint-list.service.js');
const J = JSON.stringify;

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const codeOf = (e) => e?.response?.code ?? e?.getResponse?.()?.code;
const messageOf = (e) => e?.response?.message ?? e?.getResponse?.()?.message;

/** A Prisma stand-in: `count` answers what it is told, every other call is recorded and answers empty. */
function fakePrisma(counts) {
  const calls = [];
  const model = (name) => new Proxy({}, {
    get: (_, op) => async (args) => {
      calls.push({ model: name, op, args });
      if (op === 'count') return counts[name] ?? 0;
      if (op === 'findUnique' || op === 'findFirst' || op === 'aggregate') return null;
      return [];
    },
  });
  const p = new Proxy({ calls }, {
    get: (t, k) => {
      if (k === 'calls') return calls;
      if (k === '$queryRaw') return async (...a) => { calls.push({ model: '$queryRaw', op: 'raw', args: a }); return []; };
      if (typeof k === 'symbol' || k === 'then') return undefined;
      return model(String(k));
    },
  });
  return p;
}
const reads = (calls) => calls.filter((c) => c.op !== 'count' && (c.model === 'endpoint' || c.model === 'monitorAlert' || c.model === '$queryRaw' || c.model === 'endpointInventory'));

const DEVICES_WHERE = { marker: 'devicesWhere' };
const ALERTS_WHERE = { marker: 'alertsWhere' };
function reportsService(counts) {
  const prisma = fakePrisma(counts);
  const audited = [];
  const s = Object.create(ReportsService.prototype);
  Object.assign(s, {
    prisma,
    audit: { logOrFail: async (x) => { audited.push(x); }, log: async () => {} },
    acl: { can: () => true, assertCapability: () => {}, endpointVisibilityWhere: () => ({}) },
    monitoring: { alertWhere: () => ({}) },
    groups: {}, updateTrust: { servedAgent: () => null },
  });
  s.devicesWhere = () => DEVICES_WHERE;
  s.alertsWhere = () => ALERTS_WHERE;
  s.head = () => ({});
  return { s, prisma, audited };
}
const actor = { userId: 'u1', tenantId: 't1', businessId: 'b1', isPlatformAdmin: false, ip: '127.0.0.1' };
const q = { businessId: null, siteId: null, days: 30, silentDays: 7 };
const attempt = async (f) => { try { await f(); return null; } catch (e) { return e; } };

const EXPORT_MSG = 'This report has more than 10000 rows. Narrow it with a customer, site or shorter period and export again.';
const ALERTS_MSG = 'More than 50000 alerts were raised in this period. Choose a shorter period or one customer.';
const OFFLINE_MSG = 'More than 50000 offline alerts fall in this period. Choose a shorter period or one customer.';

// ── Refused before the read ─────────────────────────────────────────────────
for (const report of ['patch-compliance', 'agent-coverage', 'warranty', 'endpoint-health']) {
  const { s, prisma, audited } = reportsService({ endpoint: 10_001 });
  const e = await attempt(() => s.exportCsv(actor, report, q));
  const cnt = prisma.calls.filter((c) => c.op === 'count');
  check(`${report} export over the cap: EXPORT_TOO_LARGE, the same message`, codeOf(e) === 'EXPORT_TOO_LARGE' && messageOf(e) === EXPORT_MSG, `${codeOf(e)} ${messageOf(e)}`);
  check(`${report} export over the cap: one count under devicesWhere, no row read, nothing audited`,
    cnt.length === 1 && cnt[0].model === 'endpoint' && cnt[0].args?.where === DEVICES_WHERE && reads(prisma.calls).length === 0 && audited.length === 0,
    J(prisma.calls.map((c) => `${c.model}.${c.op}`)));
  const at = reportsService({ endpoint: 10_000 });
  await attempt(() => at.s.exportCsv(actor, report, q));
  check(`${report} export at exactly the cap: the count refuses nothing and the report is read`, reads(at.prisma.calls).length > 0, J(at.prisma.calls.map((c) => `${c.model}.${c.op}`)));
}
{
  const { s, prisma, audited } = reportsService({ monitorAlert: 50_001 });
  const e = await attempt(() => s.alertFrequency(actor, q));
  const cnt = prisma.calls.find((c) => c.model === 'monitorAlert' && c.op === 'count');
  const and = cnt?.args?.where?.AND ?? [];
  check('alert frequency over 50,000: REPORT_TOO_LARGE, the same message', codeOf(e) === 'REPORT_TOO_LARGE' && messageOf(e) === ALERTS_MSG, `${codeOf(e)} ${messageOf(e)}`);
  check('alert frequency: counted under alertsWhere AND the period, and no alert row read',
    and.length === 2 && and[0] === ALERTS_WHERE && and[1]?.firstSeenAt?.gte instanceof Date && and[1]?.firstSeenAt?.lte instanceof Date
      && Math.abs(and[1].firstSeenAt.lte - and[1].firstSeenAt.gte - 30 * 86_400_000) < 5
      && !prisma.calls.some((c) => c.model === 'monitorAlert' && c.op === 'findMany') && audited.length === 0,
    J(cnt?.args));
  const ok = reportsService({ monitorAlert: 50_000 });
  await attempt(() => ok.s.alertFrequency(actor, q));
  const fm = ok.prisma.calls.find((c) => c.model === 'monitorAlert' && c.op === 'findMany');
  check('alert frequency at exactly 50,000: read, under the same where as the count', fm && J(fm.args.where) === J(ok.prisma.calls.find((c) => c.op === 'count').args.where), J(fm?.args?.where));
}
{
  const { s, prisma } = reportsService({ monitorAlert: 50_001 });
  const e = await attempt(() => s.offlineTime(actor, q));
  const cnt = prisma.calls.find((c) => c.model === 'monitorAlert' && c.op === 'count');
  check('offline time over 50,000: REPORT_TOO_LARGE, the same message, no alert row read',
    codeOf(e) === 'REPORT_TOO_LARGE' && messageOf(e) === OFFLINE_MSG && cnt?.args?.where?.AND?.[0] === ALERTS_WHERE && cnt.args.where.AND[1]?.kind === 'OFFLINE'
      && !prisma.calls.some((c) => c.model === 'monitorAlert' && c.op === 'findMany'),
    `${codeOf(e)} ${messageOf(e)} ${J(cnt?.args)}`);
}
for (const [n, want, wantMsg] of [[50_001, 'REPORT_TOO_LARGE', ALERTS_MSG], [10_001, 'EXPORT_TOO_LARGE', EXPORT_MSG]]) {
  const { s, prisma, audited } = reportsService({ monitorAlert: n });
  const e = await attempt(() => s.exportCsv(actor, 'alert-frequency', q));
  check(`alert frequency export of ${n} alerts: ${want}, before any row is read or anything audited`,
    codeOf(e) === want && messageOf(e) === wantMsg && !prisma.calls.some((c) => c.model === 'monitorAlert' && c.op === 'findMany') && audited.length === 0,
    `${codeOf(e)} ${J(prisma.calls.map((c) => `${c.model}.${c.op}`))}`);
}
{
  const { s, prisma } = reportsService({ monitorAlert: 10_000 });
  await attempt(() => s.exportCsv(actor, 'alert-frequency', q));
  check('alert frequency export of exactly 10,000: read', prisma.calls.some((c) => c.model === 'monitorAlert' && c.op === 'findMany'));
}

// ── One statement each, the computers classified once ───────────────────────
function rawRecorder(answer) {
  const sqls = [];
  return { sqls, prisma: { $queryRaw: async (sql) => { sqls.push(sql); return answer; } } };
}
const now = new Date('2026-12-10T12:00:00Z');
{
  const seen = now.getTime() - 3_600_000;
  const { sqls, prisma } = rawRecorder([{
    total: 5n, online: 2n, silent: 1n, fresh: 3, up: 1, needs: 2, stale: 1, noscan: 1, newest: seen, oldest_fresh: null,
    w_expired: 1, w_30: 0, w_90: 2, w_unknown: 2,
    flagged: [{ id: 'e1', name: 'PC1', hostname: null, platform: 'Windows 11 Pro', isOnline: false, seen, customerId: 'c1', siteId: null, conn: 'offline', at: null, fresh: 'none', reboot: null }],
    offline: [{ customerId: 'c1', n: 2 }],
    gaps: [{ has_inv: true, manufacturer: 'Dell Inc.', model: null, serial_ok: true, result: null, looked: false, n: 2 }],
  }]);
  const o = await F.overviewCounts(prisma, ['e1', 'e2'], now);
  const sql = sqls[0]?.sql ?? '';
  check('overviewCounts: one statement', sqls.length === 1);
  check('overviewCounts: the computers classified once (a MATERIALIZED classification, read by every figure)', (sql.match(/AS MATERIALIZED/g) ?? []).length >= 1 && (sql.match(/JOIN "Endpoint" e/g) ?? []).length === 1, sql.slice(0, 200));
  check('overviewCounts: counts, the flagged rows, offline per customer and warranty gaps map back',
    o.total === 5 && o.online === 2 && o.agentSilent === 1 && o.flagged.length === 1 && o.flagged[0].lastSeenAt?.getTime() === seen && o.flagged[0].scanAt === null
      && o.offlineByCustomer.get('c1') === 2 && o.warrantyGaps[0].count === 2 && o.warrantyGaps[0].serialUsable === true && o.warrantyGaps[0].looked === false,
    J(o));
  const e = rawRecorder([{ total: 0, flagged: null, offline: null, gaps: null }]);
  const z = await F.overviewCounts(e.prisma, ['x'], now);
  check('overviewCounts: an empty fleet answers empty lists, never null', Array.isArray(z.flagged) && z.flagged.length === 0 && z.offlineByCustomer.size === 0 && z.warrantyGaps.length === 0, J(z));
}
{
  const seen = now.getTime() - 86_400_000;
  const { sqls, prisma } = rawRecorder([{
    groups: [], versions: [],
    no_device_secret: [{ id: 'a', name: 'B', hostname: null, seen }, { id: 'b', name: 'A', hostname: 'h', seen: null }],
    silent: null, non_windows_no_inventory: [{ id: 'c', name: 'C', hostname: null, seen }],
  }]);
  const a = await F.agentCoverageFigures(prisma, ['a', 'b', 'c'], now, now.getTime() - 7 * 86_400_000);
  const sql = sqls[0]?.sql ?? '';
  check('agentCoverageFigures: one statement, the computers classified once', sqls.length === 1 && /AS MATERIALIZED/.test(sql) && (sql.match(/JOIN "Endpoint" e/g) ?? []).length === 1, sql.slice(0, 200));
  const lists = a.lists ?? {};
  check('agentCoverageFigures: the three lists map back with their heartbeat as a date',
    J(Object.keys(lists).sort()) === J(['no_device_secret', 'non_windows_no_inventory', 'silent'])
      && lists.no_device_secret?.length === 2 && lists.no_device_secret[0].lastSeenAt?.getTime() === seen && lists.no_device_secret[1].lastSeenAt === null
      && lists.silent?.length === 0 && lists.non_windows_no_inventory?.[0]?.id === 'c',
    J(lists));
}
{
  const { sqls, prisma } = rawRecorder([{ groups: [], reasons: [], candidates: [] }]);
  await F.healthCounts(prisma, ['a'], now, 7, null).catch(() => {});
  const sql = sqls[0]?.sql ?? '';
  check('healthCounts: one statement, the computers judged once', sqls.length === 1 && /AS MATERIALIZED/.test(sql), sql.slice(0, 200));
}

// ── The device list's export refuses on the page's ids ──────────────────────
{
  const s = Object.create(EndpointListService.prototype);
  const order = [];
  s.alertAccess = () => ({ visible: true, endpointIds: null });
  s.withGroupRule = async (_a, x) => x;
  s.assertAlertUse = () => {};
  s.ids = async () => Array.from({ length: 10_001 }, (_, i) => `e${i}`);
  s.pageOf = async (ids, _q, _al, limit) => { order.push(`pageOf:${limit}`); return ids.slice(0, limit).map((id) => ({ id, total: ids.length })); };
  s.rowsOf = async () => { order.push('rowsOf'); return []; };
  s.audit = { logOrFail: async () => { order.push('audit'); } };
  const e = await attempt(() => s.exportCsv(actor, { sort: 'name', dir: 'asc' }));
  check('device list export of 10,001: EXPORT_TOO_LARGE on the page ids, before a row is read whole or anything audited',
    codeOf(e) === 'EXPORT_TOO_LARGE' && J(order) === J(['pageOf:10001']), `${codeOf(e)} ${J(order)}`);
}

if (failures.length) {
  console.error(`unit-fleet-large: ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`unit-fleet-large: ${passed} passed`);
