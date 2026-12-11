#!/usr/bin/env node
/**
 * Unit tests for 0.174's report workflows (rep.saved-filters,
 * rep.drilldowns, rep.delivery-diagnostics, §164): the three pure modules,
 * the web copy of the drill-downs, migration 0155's CHECKs against the
 * module's lists, and the source rules around them. No database, no network.
 *
 *   cd apps/api && npx nest build && node scripts/unit-report-workflows.mjs
 */
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = (...p) => require(path.join(here, '..', 'dist', ...p));
const read = (...p) => readFileSync(path.join(here, '..', ...p), 'utf8');
const readRoot = (...p) => readFileSync(path.join(here, '..', '..', '..', ...p), 'utf8');
const SF = dist('reports', 'saved-filters.js');
const DX = dist('reports', 'delivery-diagnostics.js');
const DR = dist('reports', 'drilldowns.js');

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// ── Saved filters ───────────────────────────────────────────────────────────
const sql = read('prisma', 'migrations', '0155_saved_report_filters', 'migration.sql');
const sqlReports = [...((sql.match(/"report" IN \(([^)]*)\)/) ?? ['', ''])[1]).matchAll(/'([^']+)'/g)].map((m) => m[1]);
check('0155 CHECKs the reports, in SAVED_FILTER_REPORTS\' order', same(sqlReports, [...SF.SAVED_FILTER_REPORTS]));
for (const r of SF.SAVED_FILTER_REPORTS) {
  const m = sql.match(new RegExp(`WHEN '${r}' THEN ARRAY\\[([^\\]]*)\\]`));
  const keys = m ? [...m[1].matchAll(/'([^']+)'/g)].map((x) => x[1]) : null;
  check(`0155's filters CHECK keeps exactly ${r}'s keys`, same(keys, [...SF.SAVED_FILTER_KEYS[r]]));
}
check('0155 CHECKs the scope, a shared filter\'s customer and the name', /"scope" IN \('user', 'business'\)/.test(sql) && /"scope" <> 'business' OR "customerId" IS NOT NULL/.test(sql) && /char_length\("name"\) BETWEEN 1 AND 80/.test(sql));
check('every key of every report is a known key', SF.SAVED_FILTER_REPORTS.every((r) => SF.SAVED_FILTER_KEYS[r].every((k) => SF.ALL_SAVED_FILTER_KEYS.includes(k))));
check('the customer is never a key (it is the row\'s own column)', !SF.ALL_SAVED_FILTER_KEYS.includes('businessId') && !SF.ALL_SAVED_FILTER_KEYS.includes('customerId') && !SF.ALL_SAVED_FILTER_KEYS.includes('tenantId'));
check('isSavedFilterReport: only the list', SF.isSavedFilterReport('warranty') && !SF.isSavedFilterReport('security-summary') && !SF.isSavedFilterReport('__proto__') && !SF.isSavedFilterReport(1));
check('isSavedFilterScope: user and business only', SF.isSavedFilterScope('user') && SF.isSavedFilterScope('business') && !SF.isSavedFilterScope('global'));
check('cleanName: trims, refuses empty, long and control characters', SF.cleanName('  Weekly  ') === 'Weekly' && SF.cleanName('') === null && SF.cleanName(' ') === null
  && SF.cleanName('x'.repeat(81)) === null && SF.cleanName('a\u0007b') === null && SF.cleanName('a‮b') === null && SF.cleanName(3) === null);
check('filterShapeProblem: the report\'s own keys only', SF.filterShapeProblem('patch-compliance', { siteId: 'abc' }) === null
  && SF.filterShapeProblem('patch-compliance', { days: '7' }) !== null && SF.filterShapeProblem('alert-frequency', { days: '7' }) === null
  && SF.filterShapeProblem('security-findings', { status: 'fail', controlId: 'win.x' }) === null && SF.filterShapeProblem('warranty', { status: 'fail' }) !== null);
check('filterShapeProblem: values are short strings, never objects or numbers', SF.filterShapeProblem('alert-frequency', { days: 7 }) !== null
  && SF.filterShapeProblem('alert-frequency', { days: { $gt: 1 } }) !== null && SF.filterShapeProblem('alert-frequency', { days: 'x'.repeat(81) }) !== null
  && SF.filterShapeProblem('patch-compliance', []) !== null && SF.filterShapeProblem('patch-compliance', null) !== null);
check('compactFilters drops empties and keeps unknown keys, so they are refused rather than silently lost', same(SF.compactFilters('patch-compliance', { siteId: '', days: '7' }), { days: '7' })
  && SF.filterShapeProblem('patch-compliance', SF.compactFilters('patch-compliance', { siteId: 'a', extra: 'x' })) !== null);

// ── Delivery diagnostics ────────────────────────────────────────────────────
const NOW = Date.parse('2026-12-10T12:00:00Z');
const row = (o) => ({ periodKey: 'W:2026-12-07', occurrenceAt: new Date('2026-12-07T08:00:00Z'), createdAt: new Date('2026-12-07T08:01:00Z'), finishedAt: new Date('2026-12-07T08:01:05Z'), rows: 12, detail: null, status: 'sent', ...o });
const results = (...st) => ({ results: st.map((s, i) => ({ to: `a${i}…@example.com`, status: s })) });
check('the closed codes, each with words', DX.DELIVERY_CODES.every((c) => typeof DX.DELIVERY_TEXT[c] === 'string' && DX.DELIVERY_TEXT[c].length > 10));
check('sent', DX.diagnose(row({ detail: results('sent', 'sent') }), NOW, true).code === 'sent');
check('partial', DX.diagnose(row({ status: 'partial', detail: results('sent', 'relay_refused') }), NOW, true).code === 'partial');
check('a notifications pause', DX.diagnose(row({ status: 'blocked', detail: { reason: 'contained' } }), NOW, true).code === 'contained');
check('the owner lost access', DX.diagnose(row({ status: 'failed', detail: { reason: 'owner_lost_access' } }), NOW, true).code === 'owner_lost_access');
check('no confirmed recipients', DX.diagnose(row({ status: 'failed', detail: { reason: 'no_confirmed_recipients' } }), NOW, true).code === 'no_confirmed_recipients');
const tooLarge = DX.diagnose(row({ status: 'failed', rows: null, detail: { reason: 'EXPORT_TOO_LARGE', told: [{ to: 'o…@example.com', status: 'sent' }] } }), NOW, true);
check('EXPORT_TOO_LARGE: its own code, and the told list is a notice, not a delivery', tooLarge.code === 'export_too_large' && tooLarge.exportCode === 'EXPORT_TOO_LARGE' && tooLarge.recipients.notice && tooLarge.recipients.sent === 0);
check('another export refusal keeps its code', DX.diagnose(row({ status: 'failed', detail: { reason: 'HTTP_403' } }), NOW, true).code === 'export_failed');
check('outbound email off', DX.diagnose(row({ status: 'failed', detail: results('email_off', 'email_off') }), NOW, true).code === 'email_off');
check('the relay refused', DX.diagnose(row({ status: 'failed', detail: results('relay_refused') }), NOW, true).code === 'relay_refused');
check('an SMTP failure', DX.diagnose(row({ status: 'failed', detail: results('EAUTH') }), NOW, true).code === 'smtp_failed');
check('missed', DX.diagnose(row({ status: 'missed' }), NOW, true).code === 'missed');
check('sending, then interrupted after 30 minutes', DX.diagnose(row({ status: 'sending', createdAt: new Date(NOW - 60_000) }), NOW, true).code === 'sending'
  && DX.diagnose(row({ status: 'sending', createdAt: new Date(NOW - 31 * 60_000) }), NOW, true).code === 'interrupted');
check('anything else is unreadable, never sent', DX.diagnose(row({ status: 'weird' }), NOW, true).code === 'unreadable' && DX.diagnose(row({ status: 'blocked', detail: { reason: 'x' } }), NOW, true).code === 'unreadable');
const withA = DX.diagnose(row({ detail: results('sent', 'EAUTH') }), NOW, true);
const without = DX.diagnose(row({ detail: results('sent', 'EAUTH') }), NOW, false);
check('addresses only when asked for, by position otherwise', withA.recipients.outcomes[0].to === 'a0…@example.com' && without.recipients.outcomes.every((o) => !('to' in o)) && same(without.recipients.outcomes.map((o) => o.n), [1, 2]));
check('a stored address that is not a masked address is not shown', DX.diagnose(row({ detail: { results: [{ to: '<script>', status: 'sent' }] } }), NOW, true).recipients.outcomes[0].to === null);
check('a status is a closed word or code, never the relay\'s text', DX.diagnose(row({ detail: { results: [{ to: 'a…@example.com', status: '550 5.7.1 <x@y> rejected: see http://x' }] } }), NOW, true).recipients.outcomes[0].status === 'unknown');
check('nextPeriod: claimed or not, none when off', same(DX.nextPeriod(true, { at: new Date(NOW), periodKey: 'W:2026-12-14' }, ['W:2026-12-14']), { period: 'W:2026-12-14', dueAt: new Date(NOW).toISOString(), claimed: true })
  && DX.nextPeriod(true, { at: new Date(NOW), periodKey: 'W:2026-12-14' }, []).claimed === false && DX.nextPeriod(false, null, []).claimed === null);
check('tallyCodes counts by code', same(DX.tallyCodes([{ code: 'sent' }, { code: 'sent' }, { code: 'missed' }]), { sent: 2, missed: 1 }));

// ── Drill-downs ─────────────────────────────────────────────────────────────
// 0.182 (rep.drilldowns-health) widened the reports by four; unit-report-drilldowns-health.mjs tests those.
check('every drill names its report and its words', DR.DRILLS.every((d) => ['patch-compliance', 'agent-coverage', 'warranty', 'endpoint-health', 'alert-frequency', 'offline-time', 'software-compliance'].includes(DR.DRILL_REPORT[d]) && DR.DRILL_LABEL[d].length > 5));
check('isDrill: only the list', DR.isDrill('patch.needs_updates') && !DR.isDrill('health.critical') && !DR.isDrill('__proto__') && !DR.isDrill(null));
check('drill days: the agent coverage report\'s choices, only for agent.silent', same([...DR.DRILL_DAYS], [1, 3, 7, 14, 30, 90]) && DR.drillTakesDays('agent.silent') && !DR.drillTakesDays('agent.signed'));
check('drillHref: the customer, the site, the drill and nothing else', DR.drillHref('warranty.expired', { businessId: 'cust1', siteId: 'site1' }) === '/endpoints?businessId=cust1&siteId=site1&drill=warranty.expired'
  && DR.drillHref('patch.no_scan', {}) === '/endpoints?drill=patch.no_scan');
check('drillHref: agent.silent carries its window, a bad one the default', DR.drillHref('agent.silent', { silentDays: '14' }).endsWith('drill=agent.silent&drillDays=14') && DR.drillHref('agent.silent', { silentDays: '5' }).endsWith('drillDays=7'));
const fleet = read('src', 'reports', 'fleet-sql.ts');
const cases = [...((fleet.match(/export async function drillIds[\s\S]*?ELSE false END/) ?? [''])[0]).matchAll(/WHEN '([a-z_.0-9]+)' THEN/g)].map((m) => m[1]);
check('fleet-sql drillIds classifies exactly the fleet drills, in order', same(cases, DR.DRILLS.filter((d) => DR.drillFamily(d) === 'fleet')));
check('drillIds is the report\'s own classification (classified), the drill a bound parameter', /drillIds[\s\S]*?\$\{classified\(ids, now\.getTime\(\)\)\}[\s\S]*?CASE \$\{drill\}::text/.test(fleet));
const web = readRoot('apps', 'web', 'lib', 'report-drilldowns.ts');
check('the web copy is byte-identical', web === read('src', 'reports', 'drilldowns.ts'));

// ── The modules are pure ────────────────────────────────────────────────────
for (const f of ['saved-filters.ts', 'delivery-diagnostics.ts', 'drilldowns.ts']) {
  const src = read('src', 'reports', f);
  check(`${f} is pure: no import, no clock`, !/^import /m.test(src) && !/Date\.now|new Date\(\)|process\./.test(src));
}

// ── The routes and services around them ─────────────────────────────────────
const lq = read('src', 'endpoints', 'list-query.ts');
check('the list parses drill in parseListQuery, never parseListFilters (so no view or rule holds one)', /export function parseListQuery[\s\S]*isDrill\(drillRaw\)/.test(lq) && !/export function parseListFilters[\s\S]*?\n}\n[\s\S]*drill/.test(lq.slice(lq.indexOf('export function parseListFilters'), lq.indexOf('export function parseListQuery'))));
const els = read('src', 'endpoints', 'endpoint-list.service.ts');
check('the list resolves a drill over its own candidates AND ACTIVE, through drillIds', /if \(q\.drill\) \{[\s\S]*?AND: \[where, \{ status: 'ACTIVE' \}\][\s\S]*?drillIds\(this\.prisma, candidates/.test(els));
const svc = read('src', 'reports', 'saved-filters.service.ts');
check('saved filters: the report\'s capability first, in every method', (svc.match(/this\.acl\.assertCapability\(a, SAVED_FILTER_CAPABILITY\[report\]\)/g) ?? []).length === 2);
check('saved filters: values through the report\'s own parsers', /parseFindingsQuery\(/.test(svc) && /parseReportQuery\(/.test(svc));
check('saved filters: a site only of the filter\'s own customer', /site\.customerId !== customerId/.test(svc));
check('saved filters: sharing is a Platform Admin\'s or the customer\'s own Business Owner\'s, never a technician\'s', /a\.isPlatformAdmin \|\| \(this\.acl\.isBusinessOwner\(a\) && !a\.technician && a\.businessId === customerId\)/.test(svc));
check('saved filters: audited with ids, the report, the scope and the keys, never a name', (svc.match(/action: 'SAVED_REPORT_FILTER_CHANGED'/g) ?? []).length === 2 && !/meta: \{[^}]*name/.test(svc));
check('saved filters: no fresh sign-in (a filter grants nothing)', !/assertFresh/.test(svc) && !/assertFresh/.test(read('src', 'reports', 'saved-filters.controller.ts')));
check('saved filters: the only writer of SavedReportFilter', ['reports/report-schedules.service.ts', 'reports/reports.service.ts', 'endpoints/endpoint-list.service.ts'].every((f) => !/savedReportFilter\.(create|update|delete|upsert)/.test(read('src', ...f.split('/')))));
const rs = read('src', 'reports', 'report-schedules.service.ts');
check('diagnostics: addresses only for someone who may own the schedule', /const own = a\.isPlatformAdmin \|\| \(!!s\.customerId && s\.customerId === a\.businessId && this\.mayOwn\(a, s\.customerId\)\)/.test(rs)
  && /diagnose\(d, now\.getTime\(\), own\)/.test(rs) && /const book = own \?/.test(rs));
check('diagnostics: other readers need the report\'s capability in that customer, never through a technician grant', /const reader = !own && !!s\.customerId && s\.customerId === a\.businessId && !a\.technician && this\.acl\.can\(a, REPORT_CAPABILITY/.test(rs));
check('diagnostics write nothing', !/(create|update|upsert|delete)(Many)?\(/.test((rs.match(/async diagnostics[\s\S]*?\n {2}}\n/) ?? [''])[0]));

if (failures.length) {
  console.error(`unit-report-workflows: ${passed} passed, ${failures.length} failed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`unit-report-workflows: ${passed} passed, 0 failed`);
