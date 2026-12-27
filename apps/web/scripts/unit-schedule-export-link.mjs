#!/usr/bin/env node
// "Schedule this export" and the schedule form's control filter (0.138,
// sec.reports-export-schedule-link, sec.reports-schedule-control-filter,
// §130): apps/web/lib/schedule-export-link.ts.
//
//   cd apps/api && npx nest build && cd ../.. && node apps/web/scripts/unit-schedule-export-link.mjs
//
// The module is pure, so it is transpiled with the workspace's TypeScript and
// run as it is; the API's closed lists are read from its compiled dist (and
// FINDING_FILTERS from its source, whose service loads Nest). Covered: every
// closed list agrees with the API's, in order; every catalog control id has
// the shape the link accepts; the link carries only listed keys and values
// and a format the report offers; reading it back drops anything unknown and
// never invents a filter; the control picker offers only the catalog, and a
// control the catalog does not list (or not in the chosen category) is never
// kept; the link is drawn only when the server said `may.create`; and, from
// the sources, the link and the form make no write of their own.
//
// 0.146 (§138, sec.reports-vulnerability-exports-schedule): the
// Vulnerabilities page's two exports link too, each with its one closed
// filter (kev "only", an exposure state from DEVICE_STATES), and
// (sec.rollup-tenant-views) the Center's schedule links stay absent at a
// tenant's level, where every read now carries the tenant.
//
// 0.150 (§142, sec.reports-schedule-tenant-level): a schedule may name a
// tenant (a Platform Admin's), so the Center's three reports that read one
// link at a tenant's level with the tenant (TENANT_LINK_REPORTS, the API's
// TENANT_LEVEL_REPORTS and 0139's CHECK, in order); a business wins over a
// tenant, a vulnerability export never carries one, and reading it back keeps
// a tenant only for those reports and a well-formed id.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const ROOT = join(WEB, '..', '..');
const API = join(ROOT, 'apps', 'api');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const src = readFileSync(join(WEB, 'lib', 'schedule-export-link.ts'), 'utf8');
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
const mod = { exports: {} };
new Function('module', 'exports', js)(mod, mod.exports);
const L = mod.exports;
const apiDist = (...p) => require(join(API, 'dist', ...p));
const C = apiDist('security-center', 'controls.js');
const F = apiDist('reports', 'schedule-formats.js');
const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = JSON.stringify;
const q = (href) => Object.fromEntries(new URLSearchParams(href.slice(href.indexOf('?') + 1)));

// ── Pure ────────────────────────────────────────────────────────────────────
const code = src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
check('the module imports nothing', !/^\s*import\b/m.test(src) && !/\brequire\s*\(/.test(js));
check('and reads no clock, window, storage or network', !/Date\.now|new Date|window\.|document\.|localStorage|fetch\(|XMLHttpRequest|axios|process\./.test(code));

// ── Closed lists agree with the API, in order ───────────────────────────────
const svc = read('apps/api/src/security-center/security-compliance.service.ts');
const apiFilters = [...((svc.match(/export const FINDING_FILTERS = \[([^\]]*)\]/) ?? [])[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);
check('FINDING_STATUSES is the Center\'s FINDING_FILTERS, in order', J(L.FINDING_STATUSES) === J(apiFilters) && apiFilters.length === 6, J(apiFilters));
check('SEVERITIES is controls.ts SEVERITIES, in order', J(L.SEVERITIES) === J(C.SEVERITIES), J(C.SEVERITIES));
check('CATEGORIES is controls.ts CATEGORIES, in order', J(L.CATEGORIES) === J(C.CATEGORIES), J(C.CATEGORIES));
check('FINDINGS_FILTER_KEYS is the schedule\'s, in order', J(L.FINDINGS_FILTER_KEYS) === J(F.FINDINGS_FILTER_KEYS), J(F.FINDINGS_FILTER_KEYS));
for (const r of L.SCHEDULE_LINK_REPORTS) check(`${r}: the formats are SCHEDULE_FORMATS', in order`, J(L.SCHEDULE_FORMATS[r]) === J(F.SCHEDULE_FORMATS[r]), J(F.SCHEDULE_FORMATS[r]));
// 0.251 (§252): the two end-of-support exports sit before the third-party pair, as in SCHEDULABLE_REPORTS.
check('the link reports are the security reports the schedule page offers', J(L.SCHEDULE_LINK_REPORTS) === J(['security-summary', ...F.SECURITY_EXPORT_REPORTS, ...F.VULN_EXPORT_REPORTS, ...F.LIFECYCLE_EXPORT_REPORTS, ...F.APP_EXPORT_REPORTS]));
const VU = apiDist('security-center', 'vulnerabilities.js');
check('VULN_DEVICE_STATES is vulnerabilities.ts DEVICE_STATES, in order', J(L.VULN_DEVICE_STATES) === J(VU.DEVICE_STATES), J(VU.DEVICE_STATES));
check('VULN_FILTER_KEYS is the schedule\'s', J(L.VULN_FILTER_KEYS) === J(F.VULN_FILTER_KEYS), J(F.VULN_FILTER_KEYS));
const ids = C.CONTROLS.map((c) => c.id);
check('every catalog control id has the shape the link accepts', ids.length > 40 && ids.every((id) => L.CONTROL_ID_RE.test(id)), ids.filter((id) => !L.CONTROL_ID_RE.test(id)).join(', '));
for (const bad of ['', 'x', '1abc', 'a b', 'a&b', 'a/b', '<script>', 'a'.repeat(65), 'win.bitlocker.os_volume\n']) check(`a control id ${J(bad)} is refused`, !L.CONTROL_ID_RE.test(bad) && L.cleanFilter('controlId', bad) === null);

// ── The link ────────────────────────────────────────────────────────────────
const A = 'cmA1234567890customer', S = 'cmS1234567890site0000';
let h = L.exportScheduleHref('security-findings', { customerId: A, siteId: S, status: 'fail', severity: 'critical', category: 'encryption', controlId: 'win.bitlocker.os_volume' }, 'json');
check('findings: the page, report, business, site, the four filters, the format and from', h.startsWith('/reports/schedules?')
  && J(q(h)) === J({ report: 'security-findings', businessId: A, siteId: S, status: 'fail', severity: 'critical', category: 'encryption', controlId: 'win.bitlocker.os_volume', format: 'json', from: 'export' }), h);
h = L.exportScheduleHref('security-findings', { status: 'nope', severity: 'urgent', category: 'x', controlId: 'a b', customerId: 'short', siteId: S }, 'pdf');
check('unknown values, a bad id, a site without a business and a format the report does not offer are dropped (the first format instead)', J(q(h)) === J({ report: 'security-findings', format: 'csv', from: 'export' }), h);
h = L.exportScheduleHref('security-devices', { customerId: A, status: 'fail', controlId: 'win.bitlocker.os_volume' }, 'json');
check('device scores take no filters', J(q(h)) === J({ report: 'security-devices', businessId: A, format: 'json', from: 'export' }), h);
h = L.exportScheduleHref('security-summary', { customerId: A, siteId: S }, 'csv');
check('the PDF report is always PDF, with its level', J(q(h)) === J({ report: 'security-summary', businessId: A, siteId: S, format: 'pdf', from: 'export' }), h);
check('the link never carries anything else (no page, pageSize, recipients, time or enabled)', !/page|recipient|time|enabled|attach|frequency/.test(L.exportScheduleHref('security-findings', { customerId: A, page: 2, pageSize: 50, recipientIds: ['x'], time: '01:00', enabled: true }, 'csv')));

h = L.exportScheduleHref('security-vulnerabilities', { customerId: A, kev: 'only', state: 'exposed', status: 'fail' }, 'json');
check('the CVE list: its business, kev only, nothing else (no state, no findings filter)', J(q(h)) === J({ report: 'security-vulnerabilities', businessId: A, kev: 'only', format: 'json', from: 'export' }), h);
h = L.exportScheduleHref('security-vulnerable-devices', { customerId: A, state: 'unknown', kev: 'only' }, 'csv');
check('the device list: its business and one state, never kev', J(q(h)) === J({ report: 'security-vulnerable-devices', businessId: A, state: 'unknown', format: 'csv', from: 'export' }), h);
h = L.exportScheduleHref('security-vulnerable-devices', { state: 'safe' }, 'pdf');
check('an unknown state and a format it does not offer are dropped', J(q(h)) === J({ report: 'security-vulnerable-devices', format: 'csv', from: 'export' }), h);
h = L.exportScheduleHref('security-vulnerabilities', { kev: 'yes' }, null);
check('kev other than "only" is dropped', J(q(h)) === J({ report: 'security-vulnerabilities', format: 'csv', from: 'export' }), h);

// ── Reading it back ─────────────────────────────────────────────────────────
const back = (href) => L.readExportPrefill(href.slice(href.indexOf('?')));
let p = back(L.exportScheduleHref('security-findings', { customerId: A, status: 'excepted', severity: 'low', category: 'patching', controlId: 'win.defender.tamper' }, 'json'));
check('a findings link reads back as its report, format and four filters, to be attached', J(p) === J({ report: 'security-findings', format: 'json', filters: { status: 'excepted', severity: 'low', category: 'patching', controlId: 'win.defender.tamper' }, tenantId: null, attach: true }), J(p));
p = L.readExportPrefill('?report=security-findings&status=fail%26severity%3Dcritical&severity=High&category=encryption&controlId=%3Cimg%3E&format=xml');
check('a value with an injected key, a wrong case, markup or an unknown format is dropped, never repaired', J(p) === J({ report: 'security-findings', format: 'csv', filters: { category: 'encryption' }, tenantId: null, attach: false }), J(p));
p = L.readExportPrefill('?report=security-devices&status=fail&format=json&from=export');
check('a device-score prefill keeps no filter', J(p) === J({ report: 'security-devices', format: 'json', filters: null, tenantId: null, attach: true }), J(p));
p = L.readExportPrefill('?report=security-vulnerabilities&kev=only&state=exposed&status=fail&format=json&from=export');
check('a CVE-list prefill keeps kev only', J(p) === J({ report: 'security-vulnerabilities', format: 'json', filters: { kev: 'only' }, tenantId: null, attach: true }), J(p));
p = L.readExportPrefill('?report=security-vulnerable-devices&state=none_reported&kev=only');
check('a device-list prefill keeps one state only', J(p) === J({ report: 'security-vulnerable-devices', format: 'csv', filters: { state: 'none_reported' }, tenantId: null, attach: false }), J(p));
p = L.readExportPrefill('?report=security-vulnerable-devices&state=Exposed&format=json');
check('a state in the wrong case is dropped, never repaired', J(p) === J({ report: 'security-vulnerable-devices', format: 'json', filters: {}, tenantId: null, attach: false }), J(p));
check('any other report is not an export prefill', L.readExportPrefill('?report=patch-compliance&format=csv') === null && L.readExportPrefill('?report=security-findingsX') === null && L.readExportPrefill('') === null);
check('only from=export asks to attach the file', L.readExportPrefill('?report=security-findings&from=elsewhere').attach === false);
p = L.readExportPrefill('?report=security-findings&status=fail&status=pass');
check('a repeated key takes the first value, as the page reads it', p.filters.status === 'fail', J(p));

// ── A tenant's level (0.150, §142) ─────────────────────────────────────────
const T = 'cmT1234567890tenant00';
// 0.303 (sec.app-lifecycle-exports-tenant-schedule, the owner's decision of 2026-12-27): five, the end-of-support pair last; 0245 re-makes 0139's CHECK.
check('TENANT_LINK_REPORTS is the API\'s TENANT_LEVEL_REPORTS, in order (0.303: five)', J(L.TENANT_LINK_REPORTS) === J(F.TENANT_LEVEL_REPORTS) && J(F.TENANT_LEVEL_REPORTS) === J(['security-summary', 'security-findings', 'security-devices', 'security-app-lifecycle', 'security-app-lifecycle-devices']), J(F.TENANT_LEVEL_REPORTS));
const listIn = (f) => [...((read(f).match(/"report" IN \(([^)]*)\)/) ?? [])[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);
const chkList = listIn('apps/api/prisma/migrations/0139_fleet_aggregates_tenant_schedules/migration.sql');
const chk0245 = listIn('apps/api/prisma/migrations/0245_app_lifecycle_tenant_schedule/migration.sql');
check('0139\'s ReportSchedule_tenant_level CHECK named the first three; 0245\'s names all five, in order', J(chkList) === J(F.TENANT_LEVEL_REPORTS.slice(0, 3)) && J(chk0245) === J(F.TENANT_LEVEL_REPORTS), J([chkList, chk0245]));
for (const r of L.TENANT_LINK_REPORTS) {
  h = L.exportScheduleHref(r, { tenantId: T, status: 'fail' }, null);
  check(`${r} at a tenant's level carries the tenant, no business or site`, q(h).tenantId === T && !('businessId' in q(h)) && !('siteId' in q(h)), h);
  p = back(h);
  check(`${r}: and reads it back`, p?.tenantId === T, J(p));
}
h = L.exportScheduleHref('security-findings', { tenantId: T, customerId: A, siteId: S }, 'csv');
check('a business wins over a tenant: the business and site, never the tenant', q(h).businessId === A && q(h).siteId === S && !('tenantId' in q(h)), h);
for (const r of ['security-vulnerabilities', 'security-vulnerable-devices']) {
  h = L.exportScheduleHref(r, { tenantId: T }, 'csv');
  check(`${r} never carries a tenant (the vulnerability reads take none)`, !('tenantId' in q(h)), h);
}
h = L.exportScheduleHref('security-findings', { tenantId: 'bad id!' }, 'csv');
check('a malformed tenant id is dropped', !('tenantId' in q(h)), h);
check('reading back keeps a tenant only for those reports, a well-formed id and no business',
  L.readExportPrefill(`?report=security-vulnerabilities&tenantId=${T}`).tenantId === null && L.readExportPrefill('?report=security-findings&tenantId=x').tenantId === null
    && L.readExportPrefill(`?report=security-findings&tenantId=${T}&businessId=${A}`).tenantId === null && L.readExportPrefill(`?report=security-devices&tenantId=${T}`).tenantId === T);

// ── The control picker ─────────────────────────────────────────────────────
const catalog = C.CONTROLS.map((c) => ({ id: c.id, title: c.title, category: c.category }));
check('the picker offers the whole catalog with no category', J(L.controlOptions(catalog, null).map((c) => c.id)) === J(ids));
check('and only that category\'s controls with one', L.controlOptions(catalog, 'encryption').length > 0 && L.controlOptions(catalog, 'encryption').every((c) => c.category === 'encryption'));
check('a malformed id from a catalog is never offered', L.controlOptions([{ id: 'a b', title: 'x', category: 'network' }, ...catalog], null).every((c) => c.id !== 'a b'));
check('nothing is offered without a catalog', L.controlOptions(undefined, null).length === 0);
check('a listed control is kept', L.keepCatalogControl('win.bitlocker.os_volume', catalog, null) === 'win.bitlocker.os_volume' && L.keepCatalogControl('win.bitlocker.os_volume', catalog, 'encryption') === 'win.bitlocker.os_volume');
check('one in another category is dropped', L.keepCatalogControl('win.bitlocker.os_volume', catalog, 'network') === null);
check('one the catalog does not list is dropped', L.keepCatalogControl('win.made.up', catalog, null) === null);
check('with no catalog read yet nothing is taken as listed', L.keepCatalogControl('win.bitlocker.os_volume', undefined, null) === null && L.keepCatalogControl(null, catalog, null) === null);

// ── Drawn only on the server's word ────────────────────────────────────────
check('the server said may.create and the view loaded: drawn', L.mayScheduleExport(true, { may: { create: true } }) === true);
for (const [why, v, d] of [['the view did not load', false, { may: { create: true } }], ['may.create is false', true, { may: { create: false } }], ['no answer yet', true, undefined], ['an answer without may', true, {}], ['"true" as a string', true, { may: { create: 'true' } }], ['1', true, { may: { create: 1 } }], ['a refusal (null)', true, null]]) {
  check(`not drawn when ${why}`, L.mayScheduleExport(v, d) === false);
}

// ── The sources: the link only links, the form only fills ─────────────────
const strip = (s) => s.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
const kit = strip(read('apps/web/components/security/compliance-kit.tsx'));
const link = (kit.match(/export function ScheduleExportLink\([\s\S]*?\n\}\n/) ?? [''])[0];
check('ScheduleExportLink reads the schedules list (the schedule page\'s own query key, with the tenant from 0.150) and draws on mayScheduleExport', /queryKey: \['report-schedules', businessId, tenantId\]/.test(link) && /reportSchedulesApi\.list\(businessId, tenantId\)/.test(link)
  && /if \(atTenantOnly \|\| !mayScheduleExport\(viewLoaded, schedules\.data\)\) return null;/.test(link) && /href=\{exportScheduleHref\(report, \{ \.\.\.view, customerId: businessId, tenantId \}, format\)\}/.test(link), link.slice(0, 200));
check('a tenant only for a Platform Admin, only for the three reports, never with a business; otherwise no link at a tenant\'s level',
  /const tenantId = !businessId && isPlatformAdmin && view\.tenantId && isTenantLinkReport\(report\) \? view\.tenantId : null;/.test(link)
    && /const atTenantOnly = !businessId && !!view\.tenantId && !tenantId;/.test(link) && /enabled: mayOwn && viewLoaded && !atTenantOnly,/.test(link));
check('and writes nothing (no mutation, no POST, PUT, PATCH or DELETE)', link.length > 0 && !/useMutation|\.post\(|\.put\(|\.patch\(|\.delete\(|\.create\(|\.update\(|\.remove\(|onClick/.test(link));
const findings = strip(read('apps/web/app/(app)/security/compliance/findings/page.tsx'));
const center = strip(read('apps/web/app/(app)/security/compliance/page.tsx'));
check('the findings page links with its own filters once its own read succeeded', /<ScheduleExportLink report="security-findings" view=\{f\} viewLoaded=\{list\.isSuccess\} testId="security-findings-schedule" \/>/.test(findings));
check('the device scores list and the PDF report link the same way, at a tenant\'s level too (0.150), with the tenant', /<ScheduleExportLink report="security-devices" view=\{level0\} viewLoaded=\{devices\.isSuccess\} testId="security-devices-schedule" \/>/.test(center)
  && /\{allowed && <ScheduleExportLink report="security-summary" view=\{level0\} viewLoaded=\{summary\.isSuccess\} label="Schedule this report" testId="security-report-schedule" \/>\}/.test(center) && !/useMayOwnSchedules/.test(center) && !/atTenant/.test(center)
    && /const level0 = \{ tenantId: d\?\.level === 'tenant' \? d\?\.tenant\?\.id \?\? null : null, customerId: d\?\.customer\?\.id \?\? null, siteId: d\?\.site\?\.id \?\? null \};/.test(center));
check('every read of the Center\'s level carries the tenant (0.146): one params, the summary and the devices both read it, Download PDF is drawn there',
  /const params = centerParams\(\{ tenantId: level\.tenantId, customerId: level\.customerId, siteId: level\.siteId \}\);/.test(center) && !/summaryParams/.test(center)
    && /\{allowed && ready && <PdfReportButton params=\{params\} testId="security-report-pdf" \/>\}/.test(center) && /enabled: ready && allowed,\s*placeholderData/.test(center));
check('the findings page keeps the tenant, narrows its customer picker to it, and links at a tenant\'s level too (0.150)',
  /const KEYS = \['tenantId', 'customerId'/.test(findings) && !/\{!\(f\.tenantId && !f\.customerId\) && <ScheduleExportLink/.test(findings) && /params: centerParams\(\{ tenantId: f\.tenantId \}\)/.test(findings));
const vuln = strip(read('apps/web/app/(app)/security/compliance/vulnerabilities/page.tsx'));
check('the Vulnerabilities page links each export with its own view once its own read succeeded',
  /<ScheduleExportLink report="security-vulnerabilities" view=\{cveParams\} viewLoaded=\{list\.isSuccess\} testId="vulnerabilities-schedule" \/>/.test(vuln)
    && /<ScheduleExportLink report="security-vulnerable-devices" view=\{devParams\} viewLoaded=\{devices\.isSuccess\} testId="vulnerable-devices-schedule" \/>/.test(vuln));
const sched = strip(read('apps/web/app/(app)/reports/schedules/page.tsx'));
// 0.284 (§291): with no customer chosen the period summary (one customer's) is left out too.
check('the schedule page offers a tenant only from the server\'s list, and a tenant\'s schedule only the three reports',
  /const tenantId = isPlatformAdmin && picked\.startsWith\('t:'\) \? picked\.slice\(2\) : null;/.test(sched) && /data\?\.tenants\?\.length/.test(sched)
    && /const shown = tenantId \? offered\.filter\(\(r\) => \(TENANT_LINK_REPORTS as readonly string\[\]\)\.includes\(r\.id\)\) : businessId \? offered : offered\.filter\(\(r\) => r\.id !== 'period-summary'\);/.test(sched)
    && /tenantId: exp && exp\.report === r\.id \? exp\.tenantId : null,/.test(sched));
check('the schedule page reads the export prefill inside its own prefill (read once, after mount)', /const exp = readExportPrefill\(search\);/.test(sched) && /if \(hydrated && prefill === undefined\) setPrefill\(readPrefill\(search\)\);/.test(sched) && /const search = useLocationSearch\(\);/.test(sched));
check('the control picker offers only controlOptions(catalog, category), from the findings read\'s facets', /controlOptions\(catalog, form\.filters\?\.category\)\.map/.test(sched) && /facets\?\.controls/.test(sched) && /api\.get\('\/security\/compliance\/findings', \{ params: \{ page: 1, pageSize: 1,/.test(sched));
check('a prefilled control the catalog does not list is dropped; an edit keeps what is stored', /if \(catalog && !editing\) \{/.test(sched) && /keepCatalogControl\(f\.filters\.controlId, catalog, f\.filters\.category\)/.test(sched));
check('the schedule page still saves only through its one Create or Save', (sched.match(/reportSchedulesApi\.create\(/g) ?? []).length === 1 && (sched.match(/reportSchedulesApi\.update\(/g) ?? []).length === 2 && (sched.match(/save\.mutate\(\)/g) ?? []).length === 1);
check('the save sends filters for a findings or vulnerability schedule only', /filters: form\.report === 'security-findings' \|\| VULN_REPORTS\.includes\(form\.report\) \? form\.filters \?\? null : null,/.test(sched));
check('the vulnerability filters offer kev only and the closed states', /set\(\{ filters: e\.target\.checked \? \{ kev: 'only' \} : null \}\)/.test(sched) && /VULN_DEVICE_STATES\.map\(/.test(sched));

// ── 0.152 (§144, sec.vuln-third-party-exports): the third-party exports ──────
{
  const VA = apiDist('security-center', 'vuln-apps.js');
  check('APP_DEVICE_STATES is vuln-apps.ts APP_STATES, in order', J(L.APP_DEVICE_STATES) === J(VA.APP_STATES), J(VA.APP_STATES));
  check('APP_FILTER_KEYS is the schedule\'s', J(L.APP_FILTER_KEYS) === J(F.APP_FILTER_KEYS), J(F.APP_FILTER_KEYS));
  let h = L.exportScheduleHref('security-third-party', { customerId: A, siteId: S, state: 'possible', kev: 'only', status: 'fail' }, 'json');
  check('the products export: its business, site and format, never a filter', J(q(h)) === J({ report: 'security-third-party', businessId: A, siteId: S, format: 'json', from: 'export' }), h);
  h = L.exportScheduleHref('security-third-party-devices', { customerId: A, state: 'unknown', kev: 'only' }, 'csv');
  check('the devices export: its business and one third-party state, never kev', J(q(h)) === J({ report: 'security-third-party-devices', businessId: A, state: 'unknown', format: 'csv', from: 'export' }), h);
  h = L.exportScheduleHref('security-third-party-devices', { state: 'exposed' }, 'pdf');
  check('a Windows Update state (exposed) is not a third-party state: dropped; a format it does not offer: its first', J(q(h)) === J({ report: 'security-third-party-devices', format: 'csv', from: 'export' }), h);
  h = L.exportScheduleHref('security-third-party-devices', { tenantId: T }, 'csv');
  check('a third-party export never carries a tenant', !('tenantId' in q(h)), h);
  let p = L.readExportPrefill('?report=security-third-party-devices&state=possible&kev=only&format=json&from=export');
  check('a devices prefill keeps one state only', J(p) === J({ report: 'security-third-party-devices', format: 'json', filters: { state: 'possible' }, tenantId: null, attach: true }), J(p));
  p = L.readExportPrefill('?report=security-third-party&state=possible');
  check('a products prefill keeps no filter', J(p) === J({ report: 'security-third-party', format: 'csv', filters: {}, tenantId: null, attach: false }), J(p));
  p = L.readExportPrefill('?report=security-third-party-devices&state=Possible');
  check('a state in the wrong case is dropped, never repaired', J(p?.filters) === J({}), J(p));
  const tp = strip(read('apps/web/components/security/vuln-third-party.tsx'));
  check('the third-party view exports each grouping and links it, once its own read succeeded',
    /<ExportButtons path=\{by === 'products' \? '\/security\/compliance\/third-party-vulnerabilities\/export' : '\/security\/compliance\/third-party-vulnerabilities\/devices\/export'\}/.test(tp)
      && /<ScheduleExportLink report=\{report\} view=\{exportParams\} viewLoaded=\{q\.isSuccess\}/.test(tp)
      && /const report = by === 'products' \? 'security-third-party' : 'security-third-party-devices';/.test(tp));
  check('the export reads the view without its page', /const exportParams: Record<string, string> = \{ \.\.\.base, \.\.\.\(by === 'devices' && state \? \{ state \} : \{\}\) \};/.test(tp));
  check('the schedule page offers the third-party states and says every row is possible',
    /APP_DEVICE_STATES\.map\(/.test(sched) && /Every row of this file is a possible match/.test(sched) && /'security-third-party-devices'\];/.test(sched));
}

// ── 0.251 (§252, sec.app-lifecycle-exports): the end-of-support exports ─────
{
  const AL = apiDist('security-center', 'app-lifecycle.js');
  check('LIFECYCLE_DEVICE_STATES is app-lifecycle.ts DEVICE_LIFECYCLE_STATES, in order', J(L.LIFECYCLE_DEVICE_STATES) === J(AL.DEVICE_LIFECYCLE_STATES), J(AL.DEVICE_LIFECYCLE_STATES));
  check('LIFECYCLE_FILTER_KEYS is the schedule\'s', J(L.LIFECYCLE_FILTER_KEYS) === J(F.LIFECYCLE_FILTER_KEYS), J(F.LIFECYCLE_FILTER_KEYS));
  let h = L.exportScheduleHref('security-app-lifecycle', { customerId: A, siteId: S, state: 'ended', kev: 'only' }, 'json');
  check('the product-line export: its business, site and format, never a filter', J(q(h)) === J({ report: 'security-app-lifecycle', businessId: A, siteId: S, format: 'json', from: 'export' }), h);
  h = L.exportScheduleHref('security-app-lifecycle-devices', { customerId: A, state: 'unknown', kev: 'only' }, 'csv');
  check('the devices export: its business and one end-of-support state, never kev', J(q(h)) === J({ report: 'security-app-lifecycle-devices', businessId: A, state: 'unknown', format: 'csv', from: 'export' }), h);
  h = L.exportScheduleHref('security-app-lifecycle-devices', { state: 'supported' }, 'pdf');
  check('"supported" is not a device state: dropped; a format it does not offer: its first', J(q(h)) === J({ report: 'security-app-lifecycle-devices', format: 'csv', from: 'export' }), h);
  h = L.exportScheduleHref('security-app-lifecycle-devices', { state: 'possible' }, 'csv');
  check('a third-party state is not an end-of-support state: dropped', !('state' in q(h)), h);
  h = L.exportScheduleHref('security-app-lifecycle', { tenantId: T }, 'csv');
  check('0.303: an end-of-support export at a tenant\'s level carries the tenant', q(h).tenantId === T && !('businessId' in q(h)), h);
  h = L.exportScheduleHref('security-app-lifecycle-devices', { tenantId: T, customerId: A }, 'csv');
  check('0.303: and a business still wins over the tenant', q(h).businessId === A && !('tenantId' in q(h)), h);
  let p = L.readExportPrefill('?report=security-app-lifecycle-devices&state=not_assessed&kev=only&format=json&from=export');
  check('a devices prefill keeps one state only', J(p) === J({ report: 'security-app-lifecycle-devices', format: 'json', filters: { state: 'not_assessed' }, tenantId: null, attach: true }), J(p));
  p = L.readExportPrefill('?report=security-app-lifecycle&state=ended&tenantId=' + T);
  check('a product-line prefill keeps no filter, and (0.303) its tenant', J(p) === J({ report: 'security-app-lifecycle', format: 'csv', filters: {}, tenantId: T, attach: false }), J(p));
  p = L.readExportPrefill('?report=security-app-lifecycle-devices&state=Unknown');
  check('a state in the wrong case is dropped, never repaired', J(p?.filters) === J({}), J(p));
  const lv = strip(read('apps/web/components/security/app-lifecycle-view.tsx'));
  check('the End of support view exports each grouping and links it, once its own read succeeded',
    /<ExportButtons path=\{by === 'products' \? '\/security\/compliance\/application-lifecycle\/export' : '\/security\/compliance\/application-lifecycle\/devices\/export'\}/.test(lv)
      && /<ScheduleExportLink report=\{report\} view=\{exportParams\} viewLoaded=\{q\.isSuccess\}/.test(lv)
      && /const report = by === 'products' \? 'security-app-lifecycle' : 'security-app-lifecycle-devices';/.test(lv) && !/api\.(post|put|patch|delete)\(/.test(lv));
  check('the export reads the view without its page', /const exportParams: Record<string, string> = \{ \.\.\.base, \.\.\.\(by === 'devices' && state \? \{ state \} : \{\}\) \};/.test(lv));
  check('the schedule page offers the end-of-support states and says it is lifecycle reporting, not vulnerability management',
    /LIFECYCLE_DEVICE_STATES\.map\(/.test(sched) && /This is lifecycle reporting, not vulnerability management/.test(sched) && /'security-app-lifecycle-devices'\];/.test(sched));
}

if (failures.length) {
  console.error(`\n✗ ${failures.length} failed:\n${failures.map((f) => `   ✗ ${f}`).join('\n')}`);
  console.error(`\nunit-schedule-export-link: ${passed} passed, ${failures.length} failed`);
  process.exit(1);
}
console.log(`unit-schedule-export-link: ${passed} passed, 0 failed`);
