#!/usr/bin/env node
// The dashboard and the device reports counted in the database (0.150,
// ux.large-fleet-aggregates, §142; docs/server-sizing.md), and a report
// schedule at a tenant's level (sec.reports-schedule-tenant-level).
//
//   cd apps/api && npx nest build && node scripts/unit-fleet-aggregates.mjs
//
// What can be proved without a database:
//   - the serial rule in SQL (fleet-sql.ts SERIAL_CAPTURE, SERIAL_PLACEHOLDER,
//     SERIAL_ONE_CHAR) decides exactly as warranty/vendors.ts cleanSerial over
//     a corpus of real-world firmware strings, Unicode whitespace included,
//     and its placeholder pattern is vendors.ts's own source;
//   - HEALTH_REASON_ORDER and HEALTH_REASON_LEVEL are endpointHealth's codes,
//     levels and order, read from endpointHealth itself;
//   - the disk percentage in SQL (floor(x + 0.5)) is Math.round's, never
//     PostgreSQL's round() on a double;
//   - fleet-sql.ts only reads: one bound array of ids, every query a
//     Prisma.sql template, no unsafe raw, no join or raw fragment, no write;
//   - 0139's original tenant reports plus exactly the two lifecycle exports
//     added by 0245, with the same tenant boundary.
// The equality of every figure with the in-memory reports is
// e2e-fleet-aggregates.mjs's, against a seeded database.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const ROOT = join(API, '..', '..');
const require = createRequire(join(API, 'package.json'));
const dist = (...p) => require(join(API, 'dist', ...p));
const F = dist('reports', 'fleet-sql.js');
const V = dist('warranty', 'vendors.js');
const H = dist('reports', 'endpoint-health.js');
const SF = dist('reports', 'schedule-formats.js');
const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');
const J = JSON.stringify;

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

// ── The serial rule ─────────────────────────────────────────────────────────
// PostgreSQL's ARE and JavaScript agree on every construct used here (a
// bracket expression with \t \n \v \f \r and \uXXXX, {m,n}, a capture, a back
// reference, ^ and $ without newline sensitivity); ~* is the /i flag.
const capture = new RegExp(F.SERIAL_CAPTURE);
const placeholder = new RegExp(F.SERIAL_PLACEHOLDER, 'i');
const oneChar = new RegExp(F.SERIAL_ONE_CHAR);
const sqlUsable = (raw) => {
  if (typeof raw !== 'string') return false;
  const m = raw.match(capture);
  const core = m ? m[1] : null;
  return core !== null && !placeholder.test(core) && !oneChar.test(core);
};
const corpus = [
  null, undefined, '', ' ', 'AB', 'ABC', 'ABCD', '5CG1234XYZ', '  ABCD-1234  ', '\tPF3XYZ12\n', ' PF3XYZ12　', '﻿C02XK0ABJGH5',
  ' ABCD1234 ', '​ABCD1234', 'ABCD 1234', 'ABCD_1234', 'ABCD.1234', 'A'.repeat(40), `B${'A'.repeat(40)}`, '0000000000', '----', 'aaaa', 'AaAa',
  'To Be Filled By O.E.M.', 'to be filled', 'Default string', 'DEFAULT', 'System Serial Number', 'SerialNumber', 'Serial Number', 'None', 'none', 'NONE1',
  'N/A', 'NA', 'n/a', 'NAB1', 'Not Applicable', 'Not Specified', '1234567', '123456789', '12345678', '1234567890', 'Chassis Serial Number', 'Invalid', 'OEM',
  'OEM12345', 'oemx', 'INVALID1', 'DEFAULTX', 'VMware-56 4d 7a', 'Parallels-AB CD', 'R90XYZ12', 'MXL1234ABC', 'CZC1234ABC', 'SN-0001', '-ABC', 'ABC-',
  'é1234', 'ABCDé', 'ABCD\r\n', '\v\fABCD', 'ÅBCD',
];
const disagree = corpus.filter((s) => sqlUsable(s) !== !!V.cleanSerial(s));
check('the SQL serial rule decides as cleanSerial over the whole corpus', disagree.length === 0, J(disagree));
const vendorsSrc = read('apps/api/src/warranty/vendors.ts');
const placeholderSrc = (vendorsSrc.match(/const PLACEHOLDER = \/(.*)\/i;/) ?? [])[1];
check('SERIAL_PLACEHOLDER is vendors.ts PLACEHOLDER\'s own source', placeholderSrc === F.SERIAL_PLACEHOLDER, `${placeholderSrc} vs ${F.SERIAL_PLACEHOLDER}`);
check('SERIAL_CAPTURE is SERIAL_RE\'s body between trimmed whitespace', String(V.SERIAL_RE) === '/^[A-Za-z0-9-]{4,40}$/' && F.SERIAL_CAPTURE.includes('([A-Za-z0-9-]{4,40})'));
// Every character String.prototype.trim removes is in the class, and none it keeps.
const ws = [];
for (let c = 0; c <= 0xffff; c++) { const ch = String.fromCharCode(c); if (`x${ch}x`.trim() === `x${ch}x` && ch.trim() === '') ws.push(c); }
const trimClass = new RegExp(`^${F.SERIAL_TRIM_CLASS}$`);
const notIn = ws.filter((c) => !trimClass.test(String.fromCharCode(c)));
const extra = [];
for (let c = 0; c <= 0xffff; c++) { const ch = String.fromCharCode(c); if (trimClass.test(ch) && ch.trim() !== '') extra.push(c); }
check('SERIAL_TRIM_CLASS is exactly the whitespace String.prototype.trim removes', notIn.length === 0 && extra.length === 0 && ws.length > 20, J({ notIn, extra }));

// ── Health reasons ──────────────────────────────────────────────────────────
const lim = { reportingMs: 30 * 60_000, silentDays: 7 };
const base = { sinceSeenMs: 60_000, agent: 'signed', windows: true, patch: 'up_to_date', pendingCount: 0, rebootRequired: false, diskFreePercent: 50, alerts: { critical: 0, warning: 0, info: 0 } };
check('a computer with nothing wrong has no reason', H.endpointHealth(base, lim).reasons.length === 0 && H.endpointHealth(base, lim).state === 'healthy');
const one = {
  never_reported: { sinceSeenMs: null }, silent: { sinceSeenMs: 8 * 86_400_000 }, not_reporting: { sinceSeenMs: 31 * 60_000 }, no_agent: { agent: 'none' },
  no_scan: { patch: 'no_scan' }, scan_stale: { patch: 'stale_scan' }, updates_missing: { patch: 'needs_updates', pendingCount: 2 }, restart_pending: { rebootRequired: true },
  disk_unknown: { diskFreePercent: null }, disk_critical: { diskFreePercent: 4.9 }, disk_low: { diskFreePercent: 9.9 },
  alerts_hidden: { alerts: null }, critical_alert: { alerts: { critical: 1, warning: 0, info: 0 } }, warning_alert: { alerts: { critical: 0, warning: 1, info: 0 } },
};
check('HEALTH_REASON_ORDER names every code once', J([...F.HEALTH_REASON_ORDER].sort()) === J(Object.keys(one).sort()) && new Set(F.HEALTH_REASON_ORDER).size === 14);
for (const code of F.HEALTH_REASON_ORDER) {
  const h = H.endpointHealth({ ...base, ...one[code] }, lim);
  check(`${code}: endpointHealth gives it alone, at HEALTH_REASON_LEVEL's level`, h.reasons.length === 1 && h.reasons[0].code === code && h.reasons[0].level === F.HEALTH_REASON_LEVEL[code], J(h.reasons));
}
// The order endpointHealth adds them in, within a level (it sorts by level, stably).
const many = H.endpointHealth({ sinceSeenMs: 31 * 60_000, agent: 'none', windows: true, patch: 'needs_updates', pendingCount: 1, rebootRequired: true, diskFreePercent: 9, alerts: { critical: 0, warning: 3, info: 0 } }, lim);
const attn = F.HEALTH_REASON_ORDER.filter((c) => F.HEALTH_REASON_LEVEL[c] === 'attention' && many.reasons.some((r) => r.code === c));
check('within a level, HEALTH_REASON_ORDER is the order endpointHealth adds them', J(many.reasons.map((r) => r.code)) === J(attn), J(many.reasons.map((r) => r.code)));
check('disk limits: SQL uses endpoint-health\'s CRITICAL_DISK_PERCENT and LOW_DISK_PERCENT', H.CRITICAL_DISK_PERCENT === 5 && H.LOW_DISK_PERCENT === 10
  && /import \{ CRITICAL_DISK_PERCENT, LOW_DISK_PERCENT \} from '\.\/endpoint-health';/.test(read('apps/api/src/reports/fleet-sql.ts')));

// ── Rounding ────────────────────────────────────────────────────────────────
let seed = 150;
const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
let bad = 0;
for (let i = 0; i < 200_000; i++) {
  const total = 1 + Math.floor(rnd() * 4_000_000), free = Math.floor(rnd() * total);
  const js = Math.round((1000 * free) / total) / 10;
  const sql = Math.floor((1000 * free) / total + 0.5) / 10;
  if (js !== sql) bad++;
}
for (const [free, total] of [[1, 2], [5, 1000], [15, 1000], [25, 1000], [1, 8], [3, 8], [0, 1]]) {
  if (Math.round((1000 * free) / total) / 10 !== Math.floor((1000 * free) / total + 0.5) / 10) bad++;
}
check('the disk percentage: floor(x + 0.5) is Math.round on every case (ties up, as JavaScript)', bad === 0, String(bad));
const fs = read('apps/api/src/reports/fleet-sql.ts');
check('and fleet-sql writes it so, never with round() on a double', /floor\(1000::float8 \* r\.disk_free \/ r\.disk_total \+ 0\.5\) \/ 10/.test(fs) && !/\bround\(/i.test(fs.replace(/\/\/.*$/gm, '')));

// ── fleet-sql only reads, through one bound array ───────────────────────────
const code = fs.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
const raws = (code.match(/\$queryRaw\b/g) ?? []).length;
// 0.179 folded the overview's and agent coverage's statements into one each: eight in all (§142); 0.182 adds healthDrillIds, nine; 0.197.4 adds criticalFindings (the work queue's coverage cause), ten; 0.199 adds offlineAlertsByDevice (the offline time report's alerts), eleven; 0.279 adds inventoryStates (§286, the inventory state's SQL twin), twelve; 0.286 adds servicesRollup (§293, the agent coverage report's services by customer), thirteen; 0.299 adds alertFrequencyFigures (perf.alert-frequency-sql, the alert frequency report's counting), fourteen.
check('fleet-sql: every query is a $queryRaw of a Prisma.sql template', raws === 14 && raws === (code.match(/\$queryRaw<[^(]*>\(\s*Prisma\.sql`/g) ?? []).length, String(raws));
check('fleet-sql: no unsafe raw, no Prisma.raw, no Prisma.join, no executeRaw, no model call', !/\$queryRawUnsafe|\$executeRaw|Prisma\.raw|Prisma\.join|prisma\.\w+\.(find|create|update|delete|upsert|count|group|aggregate)/.test(code));
check('fleet-sql: no write in the SQL', !/\b(INSERT|UPDATE|DELETE|TRUNCATE|ALTER|CREATE|DROP|GRANT|COPY)\b/.test(code.replace(/'[^'\n]*'/g, '')));
check('fleet-sql: the ids enter once, as one bound text[] (unnest, in idSet)',
  (code.match(/unnest\(\$\{ids\}::text\[\]\)/g) ?? []).length === 1 && /function idSet\(ids: string\[\]\): Prisma\.Sql \{\s*return Prisma\.sql`v AS \(SELECT DISTINCT unnest\(\$\{ids\}::text\[\]\) AS id\)`;/.test(code));
// 0.152 (§144, ux.health-report-alert-counts): the open alerts are counted in the database, behind alertScope's limits as bound values.
const oa = (code.match(/function openAlerts\(sc: OpenAlertScope\): Prisma\.Sql \{[\s\S]*?\n\}/) ?? [''])[0];
check('fleet-sql: open alerts are counted over the visible ids, open or acknowledged only, behind the business, the granted computers and the site, each a bound value',
  /FROM v JOIN "MonitorAlert" x ON x\."endpointId" = v\.id/.test(oa) && /x\.state IN \('OPEN', 'ACKNOWLEDGED'\)/.test(oa)
    && oa.includes('AND (${sc.customerId}::text IS NULL OR x."customerId" = ${sc.customerId}::text)')
    && oa.includes('AND (NOT ${sc.endpointIds !== null}::boolean OR x."endpointId" = ANY(${sc.endpointIds ?? []}::text[]))')
    && oa.includes('AND (${sc.siteId}::text IS NULL OR x."siteId" = ${sc.siteId}::text)')
    && /GROUP BY x\."endpointId"/.test(oa), oa.slice(0, 400));
check('fleet-sql: the health figures use the same openAlerts, and with alerts hidden it counts none (an empty grant)',
  /\$\{openAlerts\(alerts \?\? \{ customerId: null, endpointIds: \[\], siteId: null \}\)\}/.test(code) && (code.match(/openAlerts\(/g) ?? []).length === 3);

// ── 0.152: alertScope is alertWhere's only source, and its limits are the ones fleet-sql binds ──
{
  const M = dist('monitoring', 'monitoring-admin.service.js');
  const svc = Object.create(M.MonitoringAdminService.prototype);
  const visW = { __vis: true };
  svc.acl = {
    resolveScope: (a, b) => b ?? a.businessId ?? null,
    isBusinessOwner: (a) => a.role === 'owner',
    endpointVisibilityWhere: () => visW,
  };
  const owner = { role: 'owner', businessId: 'B1', capabilities: [] };
  const techAll = { role: 'tech', businessId: 'B1', capabilities: [], technician: { businessId: 'B1', sources: [{ capabilities: ['monitoring:alerts'], endpointIds: null }] } };
  const techSome = { role: 'tech', businessId: 'B1', capabilities: [], technician: { businessId: 'B1', sources: [{ capabilities: ['monitoring:alerts'], endpointIds: ['e1', 'e2'] }, { capabilities: ['computers:view'], endpointIds: ['e3'] }, { capabilities: ['monitoring:alerts'], endpointIds: ['e2', 'e4'] }] } };
  const techNone = { role: 'tech', businessId: 'B1', capabilities: [], technician: { businessId: 'B1', sources: [{ capabilities: ['computers:view'], endpointIds: null }] } };
  const user = { role: 'user', businessId: 'B1', capabilities: ['monitoring:alerts'] };
  const plain = { role: 'user', businessId: 'B1', capabilities: [] };
  const throws = (f) => { try { f(); return false; } catch (e) { return e.status === 403; } };
  check('alertScope: a Business Owner is the business, nothing else', J(svc.alertScope(owner)) === J({ customerId: 'B1', endpointIds: null, endpointVisible: false, scope: 'B1' }));
  check('alertScope: a technician with a whole-business grant is the business', J(svc.alertScope(techAll)) === J({ customerId: 'B1', endpointIds: null, endpointVisible: false, scope: 'B1' }));
  check('alertScope: a technician with granted computers is only those that carry monitoring:alerts (never a computers:view-only grant)', J(svc.alertScope(techSome).endpointIds?.sort()) === J(['e1', 'e2', 'e4']));
  check('alertScope: no monitoring:alerts is a refusal, as alertWhere\'s', throws(() => svc.alertScope(techNone)) && throws(() => svc.alertScope(plain)) && throws(() => svc.alertWhere(techNone)) && throws(() => svc.alertWhere(plain)));
  check('alertScope: a Business User is the business and the computers they can see', J(svc.alertScope(user)) === J({ customerId: 'B1', endpointIds: null, endpointVisible: true, scope: 'B1' }));
  check('alertWhere is built from alertScope, field for field',
    J(svc.alertWhere(owner)) === J({ customerId: 'B1' }) && J(svc.alertWhere(techSome)) === J({ customerId: 'B1', endpointId: { in: ['e1', 'e2', 'e4'] } }) && J(svc.alertWhere(user)) === J({ customerId: 'B1', endpoint: visW }));
}
check('fleet-sql imports only Prisma, the service type and the shared constants', J([...fs.matchAll(/^import .* from '([^']+)';$/gm)].map((m) => m[1]))
  === J(['@prisma/client', '../prisma/prisma.service', '../patching/summary', '../common/connectivity', '../common/agent-identity', './endpoint-health']));

// ── The tenant schedule's reports ───────────────────────────────────────────
const m0139 = read('apps/api/prisma/migrations/0139_fleet_aggregates_tenant_schedules/migration.sql');
const chk = [...((m0139.match(/"report" IN \(([^)]*)\)/) ?? [])[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);
const m0245 = read('apps/api/prisma/migrations/0245_app_lifecycle_tenant_schedule/migration.sql');
const tenantCheck = (m0245.match(/ADD CONSTRAINT "ReportSchedule_tenant_level" CHECK \(([^;]+)\);/) ?? [])[1] ?? '';
const chk245 = [...((tenantCheck.match(/"report" IN \(([^)]*)\)/) ?? [])[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);
const originalReports = ['security-summary', 'security-findings', 'security-devices'];
check('0139 keeps its original three reports in order', J(chk) === J(originalReports), J(chk));
check('0245 adds only the two lifecycle exports and matches the API in order',
  J(chk245) === J([...originalReports, 'security-app-lifecycle', 'security-app-lifecycle-devices']) && J(chk245) === J(SF.TENANT_LEVEL_REPORTS), J(chk245));
check('0245 keeps schedules scoped to one tenant without a customer or site',
  /"customerId" IS NULL AND "siteId" IS NULL AND "tenantId" = "reportTenantId"/.test(tenantCheck));
check('all tenant reports are schedulable and adjacent reports remain excluded',
  SF.TENANT_LEVEL_REPORTS.every((r) => SF.isTenantLevelReport(r) && SF.SCHEDULE_FORMATS[r]?.length > 0)
    && !SF.isTenantLevelReport('security-vulnerabilities') && !SF.isTenantLevelReport('patch-compliance'));
check('0139: a tenant\'s schedule names no customer and no site and its tenantId is that tenant; the function only reads its argument',
  /"customerId" IS NULL AND "siteId" IS NULL AND "tenantId" = "reportTenantId"/.test(m0139) && /LANGUAGE plpgsql STABLE/.test(m0139)
    && /RETURN t::timestamptz;\s*EXCEPTION WHEN others THEN\s*RETURN NULL;/.test(m0139) && /ON DELETE CASCADE/.test(m0139));

if (failures.length) {
  console.error(`\n✗ ${failures.length} failed:\n${failures.map((f) => `   ✗ ${f}`).join('\n')}`);
  console.error(`\nunit-fleet-aggregates: ${passed} passed, ${failures.length} failed`);
  process.exit(1);
}
console.log(`unit-fleet-aggregates: ${passed} passed, 0 failed`);
