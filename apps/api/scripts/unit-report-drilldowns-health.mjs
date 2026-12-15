#!/usr/bin/env node
/**
 * Unit tests for 0.182's drill-downs on the other four device reports
 * (rep.drilldowns-health, rep.drilldowns, §172): the pure module's lists,
 * windows and links, the list's parser, the web copy, and the source rules
 * that make a link the report's own rule as the caller (never a second one).
 * No database, no network.
 *
 *   cd apps/api && npx nest build && node scripts/unit-report-drilldowns-health.mjs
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
const strip = (x) => x.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
const DR = dist('reports', 'drilldowns.js');
const LQ = dist('endpoints', 'list-query.js');
const EH = dist('reports', 'endpoint-health.js');

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const throws = (f) => { try { f(); return false; } catch { return true; } };

// ── The module ──────────────────────────────────────────────────────────────
const fam = (f) => DR.DRILLS.filter((d) => DR.drillFamily(d) === f);
check('five families, and every drill in exactly one', ['fleet', 'health', 'alerts', 'offline', 'software'].reduce((n, f) => n + fam(f).length, 0) === DR.DRILLS.length);
check('the 0.174 drills are still fleet drills, in order, then patch.fresh and agent.all',
  same(fam('fleet').slice(0, 18), DR.DRILLS.slice(0, 18)) && same(fam('fleet').slice(18), ['patch.fresh', 'agent.all']));
const reportOf = { health: 'endpoint-health', alerts: 'alert-frequency', offline: 'offline-time', software: 'software-compliance' };
check('every new drill names its own report', ['health', 'alerts', 'offline', 'software'].every((f) => fam(f).every((d) => DR.DRILL_REPORT[d] === reportOf[f])));
check('health: the four states and every reason of endpointHealth, nothing else',
  same(fam('health').slice(0, 4).map((d) => d.slice(7)).sort(), [...EH.HEALTH_STATES].sort())
  && fam('health').length === 4 + 14);
const fleetSrc = read('src', 'reports', 'fleet-sql.ts');
const reasonOrder = [...((fleetSrc.match(/export const HEALTH_REASON_ORDER = \[([\s\S]*?)\]/) ?? ['', ''])[1]).matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
check('health reasons are exactly HEALTH_REASON_ORDER', reasonOrder.length === 14 && same(fam('health').slice(4).map((d) => d.slice(7)).sort(), [...reasonOrder].sort()), reasonOrder.join(','));
const caseOf = (fn) => [...((fleetSrc.match(new RegExp(`export async function ${fn}[\\s\\S]*?ELSE false END`)) ?? [''])[0]).matchAll(/WHEN '([a-z_.0-9]+)' THEN/g)].map((m) => m[1]);
check('healthDrillIds classifies exactly the health drills, in order', same(caseOf('healthDrillIds'), fam('health')));
check('drillIds classifies exactly the fleet drills, in order', same(caseOf('drillIds'), fam('fleet')));
check('healthDrillIds reads the report\'s own health CTE with the reader\'s alert scope, the drill a bound parameter',
  /export async function healthDrillIds\(prisma: PrismaService, ids: string\[\], now: Date, silentDays: number, alerts: OpenAlertScope \| null, drill: string\)[\s\S]*?\$\{health\(ids, now\.getTime\(\), silentDays, alerts\)\}[\s\S]*?CASE \$\{drill\}::text/.test(fleetSrc));
check('every drill has words', DR.DRILLS.every((d) => typeof DR.DRILL_LABEL[d] === 'string' && DR.DRILL_LABEL[d].length > 10));

// ── Windows ─────────────────────────────────────────────────────────────────
const rsSrc = read('src', 'reports', 'reports.service.ts');
const arr = (name) => (rsSrc.match(new RegExp(`export const ${name} = \\[([^\\]]*)\\]`)) ?? ['', ''])[1].split(',').map((x) => Number(x.trim())).filter(Number.isFinite);
check('the windows are the reports\' own choices', same([...DR.DRILL_DAYS], arr('SILENT_DAYS')) && same([...DR.DRILL_PERIOD_DAYS], arr('PERIOD_DAYS')), `${arr('SILENT_DAYS')} / ${arr('PERIOD_DAYS')}`);
check('silent days with agent.silent and health.*; the period with alerts.*, offline.recorded and still_offline; none otherwise',
  DR.drillDaysFor('agent.silent') === DR.DRILL_DAYS && fam('health').every((d) => DR.drillDaysFor(d) === DR.DRILL_DAYS)
  && fam('alerts').every((d) => DR.drillDaysFor(d) === DR.DRILL_PERIOD_DAYS) && DR.drillDaysFor('offline.recorded') === DR.DRILL_PERIOD_DAYS && DR.drillDaysFor('offline.still_offline') === DR.DRILL_PERIOD_DAYS
  && ['offline.monitored', 'offline.not_monitored', ...fam('software'), 'patch.fresh', 'agent.all', 'warranty.expired'].every((d) => DR.drillDaysFor(d) === null));
check('defaults: 7 silent days, a 30-day period', DR.drillDaysDefault('health.silent') === 7 && DR.drillDaysDefault('alerts.raised') === 30 && DR.drillDaysDefault('agent.silent') === 7);
check('isDrillDays is per drill', DR.isDrillDays(14, 'health.silent') && !DR.isDrillDays(14, 'alerts.raised') && DR.isDrillDays(365, 'alerts.raised') && !DR.isDrillDays(365, 'health.silent') && !DR.isDrillDays(7, 'software.missing') && DR.isDrillDays(14));
check('only software drills take an entry', fam('software').every(DR.drillTakesEntry) && !DR.DRILLS.filter((d) => !d.startsWith('software.')).some(DR.drillTakesEntry));
check('an entry id is an id, never a path or text', DR.ENTRY_ID_RE.test('clx1y2z3abc') && !DR.ENTRY_ID_RE.test('../x') && !DR.ENTRY_ID_RE.test('a b') && !DR.ENTRY_ID_RE.test('') && !DR.ENTRY_ID_RE.test('x'.repeat(65)));

// ── Links ───────────────────────────────────────────────────────────────────
check('drillHref: a health link carries the silent days', DR.drillHref('health.unhealthy', { businessId: 'c1', silentDays: '14', days: '90' }) === '/endpoints?businessId=c1&drill=health.unhealthy&drillDays=14');
check('drillHref: an alert link carries the period, never the silent days', DR.drillHref('alerts.critical', { siteId: 's1', silentDays: '14', days: '90' }) === '/endpoints?siteId=s1&drill=alerts.critical&drillDays=90');
check('drillHref: a window the report does not offer becomes its default', DR.drillHref('alerts.open', { days: '14' }).endsWith('drillDays=30') && DR.drillHref('health.silent', { silentDays: '365' }).endsWith('drillDays=7'));
check('drillHref: the coverage drills carry no window', DR.drillHref('offline.not_monitored', { days: '90' }) === '/endpoints?drill=offline.not_monitored');
check('drillHref: a software link carries one entry when it is an id, and nothing else', DR.drillHref('software.outdated', { entryId: 'abc123', days: '90' }) === '/endpoints?drill=software.outdated&drillEntry=abc123'
  && DR.drillHref('software.outdated', { entryId: '../x' }) === '/endpoints?drill=software.outdated' && DR.drillHref('alerts.raised', { entryId: 'abc123' }) === '/endpoints?drill=alerts.raised&drillDays=30');
check('drillText: the window in words, and one entry', DR.drillText('alerts.raised', 7) === `${DR.DRILL_LABEL['alerts.raised']} (last 7 days)` && DR.drillText('health.silent', 1) === `${DR.DRILL_LABEL['health.silent']} (silent after 1 day)`
  && DR.drillText('software.missing', null, true).endsWith(', one catalog entry') && DR.drillText('agent.silent', 14) === `${DR.DRILL_LABEL['agent.silent']} in 14 days`);
check('the web copy is byte-identical', readRoot('apps', 'web', 'lib', 'report-drilldowns.ts') === read('src', 'reports', 'drilldowns.ts'));
check('drilldowns.ts is pure: no import, no clock', !/^import /m.test(read('src', 'reports', 'drilldowns.ts')) && !/Date\.now|new Date\(\)|process\./.test(strip(read('src', 'reports', 'drilldowns.ts'))));

// ── The list's parser ───────────────────────────────────────────────────────
const P = (q) => LQ.parseListQuery(q);
check('health drill: the silent days kept, the default 7', P({ drill: 'health.silent', drillDays: '30' }).drillDays === 30 && P({ drill: 'health.silent' }).drillDays === 7);
check('alert drill: the period kept, the default 30', P({ drill: 'alerts.raised', drillDays: '365' }).drillDays === 365 && P({ drill: 'alerts.raised' }).drillDays === 30);
check('software drill: no window, the entry kept', P({ drill: 'software.missing', drillEntry: 'abc' }).drillEntry === 'abc' && P({ drill: 'software.missing' }).drillDays === undefined);
check('refused: a window the report does not offer, a window on a drill without one, an entry elsewhere or malformed, an entry without a drill',
  throws(() => P({ drill: 'alerts.raised', drillDays: '14' })) && throws(() => P({ drill: 'health.silent', drillDays: '365' })) && throws(() => P({ drill: 'offline.not_monitored', drillDays: '30' }))
  && throws(() => P({ drill: 'alerts.raised', drillEntry: 'abc' })) && throws(() => P({ drill: 'software.missing', drillEntry: '../x' })) && throws(() => P({ drillEntry: 'abc' })) && throws(() => P({ drill: 'health.everything' })));
check('a rule or saved view never holds one: parseListFilters ignores drill and drillEntry', !('drill' in LQ.parseListFilters({ drill: 'health.healthy', drillEntry: 'abc' })) && !('drillEntry' in LQ.parseListFilters({ drill: 'software.missing', drillEntry: 'abc' })));

// ── The source rules ────────────────────────────────────────────────────────
const rs = strip(rsSrc);
const ds = rs.slice(rs.indexOf('async drillSet('), rs.indexOf('// ── Export'));
check('drillSet: health through healthInputs (devicesWhere and the reader\'s alert scope) and healthDrillIds',
  /const \{ ids, alerts \} = await this\.healthInputs\(actor, q\);\s*return new Set\(await healthDrillIds\(this\.prisma, ids, now, q\.silentDays, alerts, d\.drill\)\);/.test(ds));
check('drillSet: alerts and offline assert the report route\'s capability (View alerts) first',
  (ds.match(/this\.acl\.assertCapability\(actor, CAP\.ALERTS_VIEW\);/g) ?? []).length === 2
  && /family === 'alerts'\) \{\s*this\.acl\.assertCapability\(actor, CAP\.ALERTS_VIEW\);/.test(ds) && /family === 'offline'\) \{\s*this\.acl\.assertCapability\(actor, CAP\.ALERTS_VIEW\);\s*this\.alertsWhere\(actor, q\);/.test(ds));
check('drillSet: alerts from the report\'s own alertRows, offline from its own episodes and coverage, software from its own rows',
  /alertSets\(await this\.alertRows\(actor, q, now\)\)/.test(ds) && /this\.offlineEpisodes\(actor, q, now\)/.test(ds) && /this\.offlineCoverage\(actor, q\)/.test(ds) && /this\.softwareRows\(actor, q, now\)/.test(ds));
// 0.199.1: the offline sets go through offlineInReport, which keeps the
// episode sets inside devicesWhere (inReport) and takes the coverage sets
// as they are, because offlineCoverage builds them from devicesWhere's own
// rows; the last two conditions pin that.
const oir = rs.slice(rs.indexOf('private async offlineInReport('), rs.indexOf('private async offlineInReport(') + 600);
const ocv = rs.slice(rs.indexOf('private async offlineCoverage('), rs.indexOf('private async offlineCoverage(') + 2000);
check('drillSet: alert and offline sets are kept inside devicesWhere (inReport)',
  /await this\.inReport\(actor, q, alertSets\(/.test(ds) && /await this\.offlineInReport\(actor, q, computers, cov\)/.test(ds)
  && /where: \{ AND: \[this\.devicesWhere\(actor, q\), \{ id: \{ in: all \} \}\] \}/.test(rs)
  && /const sets = offlineSets\(computers, cov\);\s*const episodes = await this\.inReport\(actor, q, \{ 'offline\.recorded': sets\['offline\.recorded'\], 'offline\.still_offline': sets\['offline\.still_offline'\] \}\);\s*return \{ \.\.\.sets, \.\.\.episodes \};/.test(oir)
  && /this\.prisma\.endpoint\.findMany\(\{ where: this\.devicesWhere\(actor, q\),/.test(ocv) && /ids: eps\.map\(\(e\) => e\.id\), not \}/.test(ocv));
check('the report\'s coverage figure and the not-monitored drill share one rule (offlineCoverage)', (rs.match(/this\.offlineCoverage\(actor, q\)/g) ?? []).length === 2);
check('the reports\' device counts come from the same sets the list resolves',
  /counted\(await this\.inReport\(actor, q, alertSets\(rows\)\)\)/.test(rs) && /counted\(await this\.offlineInReport\(actor, q, computers, cov\)\)/.test(rs) && /drills: counted\(softwareSets\(rows, null\)\)/.test(rs));
const els = strip(read('src', 'endpoints', 'endpoint-list.service.ts'));
check('the list keeps its own candidates (visible AND ACTIVE) that are in the report\'s set, and asks the report as the caller',
  /if \(drillFamily\(q\.drill\) !== 'fleet'\) \{\s*const set = await this\.moduleRef\.get<ReportsService>\(DRILL_SET_TOKEN, \{ strict: false \}\)\.drillSet\(actor, \{ drill: q\.drill, drillDays: q\.drillDays, drillEntry: q\.drillEntry, businessId: q\.businessId, siteId: q\.siteId \}\);\s*return candidates\.filter\(\(id\) => set\.has\(id\)\);/.test(els)
  && (els.match(/\.drillSet\(/g) ?? []).length === 1);
check('the list never imports the reports service at run time (a type import, and the token)', /^import type \{ ReportsService \} from '\.\.\/reports\/reports\.service';$/m.test(read('src', 'endpoints', 'endpoint-list.service.ts'))
  && !/^import \{[^}]*\} from '\.\.\/reports\/reports\.service';$/m.test(read('src', 'endpoints', 'endpoint-list.service.ts'))
  && /\{ provide: DRILL_SET_TOKEN, useExisting: ReportsService \}/.test(read('src', 'reports', 'reports.module.ts')));
check('the export audit records the entry', /\.\.\.\(q\.drillEntry \? \{ drillEntry: q\.drillEntry \} : \{\}\)/.test(els));
const web = readRoot('apps', 'web', 'components', 'reports', 'report-kit.tsx');
check('a figure counting something else shows the server\'s device count as its own link, never its value as a list length',
  /href && devices === undefined \?/.test(web) && /href && typeof devices === 'number' && \(/.test(web));
const api = readRoot('apps', 'web', 'components', 'endpoints', 'list', 'api.ts');
check('the web list never stores a drill, its window or its entry in a view', /if \(k === 'drill' \|\| k === 'drillDays' \|\| k === 'drillEntry'\) continue;/.test(api) && /drill: '', drillDays: '', drillEntry: '',/.test(api));

if (failures.length) {
  console.error(`unit-report-drilldowns-health: ${passed} passed, ${failures.length} failed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`unit-report-drilldowns-health: ${passed} passed, 0 failed`);
