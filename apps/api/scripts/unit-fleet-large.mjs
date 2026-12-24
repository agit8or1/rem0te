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
    // 0.199 (perf.dashboard-large): the flagged rows and the gaps come back as text (arrays), and offline per customer
    // is counted from the flagged rows (every offline computer is flagged): two offline at c1, one at c2, one silent at c1.
    flagged: JSON.stringify([
      ['e1', 'PC1', null, 'Windows 11 Pro', false, seen, 'c1', null, 'offline', null, 'none', null],
      ['e2', 'PC2', 'pc2', 'Linux', false, null, 'c1', 's1', 'offline', seen, 'stale', true],
      ['e3', 'PC3', null, null, false, seen, 'c2', null, 'offline', null, 'none', null],
      ['e4', 'PC4', null, null, true, seen, 'c1', null, 'agent_silent', null, 'none', null],
      ['e5', 'PC5', null, null, false, seen, null, null, 'offline', null, 'none', null],
    ]),
    gaps: JSON.stringify([[true, 'Dell Inc.', null, true, null, false, 2]]),
  }]);
  const o = await F.overviewCounts(prisma, ['e1', 'e2'], now);
  const sql = sqls[0]?.sql ?? '';
  check('overviewCounts: one statement', sqls.length === 1);
  check('overviewCounts: the computers classified once (a MATERIALIZED classification, read by every figure)', (sql.match(/AS MATERIALIZED/g) ?? []).length >= 1 && (sql.match(/JOIN "Endpoint" e/g) ?? []).length === 1, sql.slice(0, 200));
  // 0.199: one pass: the classified rows are not materialised a second time, and the flagged list is that pass's own aggregate.
  check('overviewCounts: one pass (f inlined, the flagged list an aggregate of the same scan, offline per customer not grouped in SQL)',
    /f AS NOT MATERIALIZED \(SELECT \* FROM k\)/.test(sql) && /FILTER \(WHERE conn <> 'online' OR reboot IS TRUE\)\)::text AS flagged/.test(sql) && !/AS offline/.test(sql), sql.slice(-600));
  check('overviewCounts: counts, the flagged rows, offline per customer and warranty gaps map back',
    o.total === 5 && o.online === 2 && o.agentSilent === 1 && o.flagged.length === 5 && o.flagged[0].lastSeenAt?.getTime() === seen && o.flagged[0].scanAt === null
      && o.flagged[1].hostname === 'pc2' && o.flagged[1].siteId === 's1' && o.flagged[1].scanAt?.getTime() === seen && o.flagged[1].freshness === 'stale' && o.flagged[1].rebootRequired === true
      && o.flagged[1].lastSeenAt === null && o.flagged[3].conn === 'agent_silent'
      && J([...o.offlineByCustomer]) === J([['c1', 2], ['c2', 1]]) && o.warrantyGaps[0].count === 2 && o.warrantyGaps[0].serialUsable === true && o.warrantyGaps[0].looked === false,
    J(o));
  const e = rawRecorder([{ total: 0, flagged: null, gaps: null }]);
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
  // 0.279 (§286): the export reads the inventory stale threshold first; a stub, as the other reads are.
  s.withInventory = async (q) => { q.inventoryStaleMs = 14 * 86_400_000; };
  s.ids = async () => Array.from({ length: 10_001 }, (_, i) => `e${i}`);
  s.pageOf = async (ids, _q, _al, limit) => { order.push(`pageOf:${limit}`); return ids.slice(0, limit).map((id) => ({ id, total: ids.length })); };
  s.rowsOf = async () => { order.push('rowsOf'); return []; };
  s.audit = { logOrFail: async () => { order.push('audit'); } };
  const e = await attempt(() => s.exportCsv(actor, { sort: 'name', dir: 'asc' }));
  check('device list export of 10,001: EXPORT_TOO_LARGE on the page ids, before a row is read whole or anything audited',
    codeOf(e) === 'EXPORT_TOO_LARGE' && J(order) === J(['pageOf:10001']), `${codeOf(e)} ${J(order)}`);
}

// ── 0.199 (perf.reports-large): the offline time report ─────────────────────
// kindApplies decides each distinct case once; it must answer exactly what
// effectiveRules(rules, scopesFor(ep, groups)).some(kind) answers, for every
// computer. Random rule sets over a few customers, sites, groups and computers:
// global, customer, site, group (with priorities) and own-computer rules,
// enabled and disabled, of OFFLINE and of another kind under the same key.
{
  const E = dist('monitoring', 'engine.js');
  let seed = 0x199199;
  const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
  const pick = (xs) => xs[Math.floor(rnd() * xs.length) % xs.length];
  const custs = ['c1', 'c2', 'c3'], sites = ['s1', 's2', 's3', 's4'], groups = ['g1', 'g2', 'g3'];
  const eps = Array.from({ length: 120 }, (_, i) => ({ id: `e${i}`, customerId: i % 7 === 0 ? null : pick(custs), siteId: i % 5 === 0 ? null : pick(sites) }));
  let bad = 0, cases = 0;
  for (let round = 0; round < 60; round++) {
    const rules = [];
    const n = 1 + Math.floor(rnd() * 14);
    for (let k = 0; k < n; k++) {
      const where = pick(['global', 'b', 's', 'g', 'e']);
      const scopeKey = where === 'global' ? 'global' : where === 'b' ? `b:${pick(custs)}` : where === 's' ? `s:${pick(sites)}` : where === 'g' ? `g:${pick(groups)}` : `e:${pick(eps).id}`;
      const key = pick(['offline', 'offline', 'cpu', 'other']);
      rules.push({ id: `r${round}-${k}`, scopeKey, key, kind: pick(['OFFLINE', 'OFFLINE', 'CPU_HIGH']), enabled: rnd() > 0.3, severity: 'WARNING', params: {}, name: 'x', priority: where === 'g' ? 1 + Math.floor(rnd() * 3) : null });
    }
    const applies = E.kindApplies(rules, 'OFFLINE');
    for (const ep of eps) {
      const gs = groups.filter(() => rnd() > 0.6);
      cases++;
      if (applies(ep, gs) !== E.effectiveRules(rules, E.scopesFor(ep, gs)).some((r) => r.kind === 'OFFLINE')) bad++;
    }
  }
  check(`kindApplies: the same answer as effectiveRules for every computer (${cases} cases over 60 random rule sets)`, bad === 0 && cases === 7200, `${bad} differ`);
}
{
  // offlineAlertsByDevice: one statement over the bound ids, and its text maps back (epoch ms, flags, the first alert's customer and site).
  const t = Date.parse('2026-12-01T10:00:00Z');
  const { sqls, prisma } = rawRecorder([{ rows: JSON.stringify([
    ['e1', 'PC1', null, 'c1', 's1', [[t + 3_600_000, false, true, false, t, '2026-12-01T09:45:00.000Z'], [null, true, false, false, t + 7_200_000, null]]],
    ['e2', 'PC2', 'pc2', null, null, [[t, false, false, true, t - 60_000, null]]],
  ]) }]);
  const d = await F.offlineAlertsByDevice(prisma, ['a1', 'a2', 'a3']);
  const sql = sqls[0]?.sql ?? '';
  check('offlineAlertsByDevice: one statement, ordered as the report read them, reading only those ids',
    sqls.length === 1 && /row_number\(\) OVER \(ORDER BY a\."firstSeenAt", a\.id\)/.test(sql) && /ORDER BY d\.first\)::text AS rows/.test(sql)
      && /COALESCE\(a\."resolveNote" LIKE 'Cleared%', false\)/.test(sql) && /COALESCE\(a\."resolvedById" <> '', false\)/.test(sql), sql.slice(0, 300));
  check('offlineAlertsByDevice: maps back',
    d.length === 2 && d[0].endpointId === 'e1' && d[0].customerId === 'c1' && d[0].siteId === 's1' && d[0].alerts.length === 2
      && d[0].alerts[0].resolvedMs === t + 3_600_000 && d[0].alerts[0].byPerson === true && d[0].alerts[0].open === false && d[0].alerts[0].lastSeenAt === '2026-12-01T09:45:00.000Z'
      && d[0].alerts[1].open === true && d[0].alerts[1].resolvedMs === null && d[1].hostname === 'pc2' && d[1].alerts[0].cleared === true, J(d));
  const z = await F.offlineAlertsByDevice(rawRecorder([{ rows: null }]).prisma, ['x']);
  check('offlineAlertsByDevice: no alerts is an empty list', Array.isArray(z) && z.length === 0);
  // criticalFindings: grouped per computer as text, the finding time back as a date.
  const c = rawRecorder([{ rows: JSON.stringify([['e1', 'PC1', null, 'c1', 's1', 'Windows 11 Pro', [['win.uac.enabled', 'pass', t]]]]) }]);
  const cf = await F.criticalFindings(c.prisma, ['e1'], ['win.uac.enabled'], 20_000);
  check('criticalFindings: one statement, the limit still on findings, grouped per computer',
    c.sqls.length === 1 && /LIMIT \$\d+\s*\)/.test(c.sqls[0].text ?? '') && cf.length === 1 && cf[0].platform === 'Windows 11 Pro' && cf[0].findings[0].checkedAt.getTime() === t, J(cf));
}

if (failures.length) {
  console.error(`unit-fleet-large: ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`unit-fleet-large: ${passed} passed`);
