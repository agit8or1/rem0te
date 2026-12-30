#!/usr/bin/env node
/**
 * Unit proof of 0.251 (sec.app-lifecycle-exports, §252): the End of support
 * view's CSV and JSON exports, its scheduled exports and its section in the
 * Security & Compliance PDF. Against the compiled code, with in-memory
 * stand-ins for the database, the scope and the audit; no database, no
 * network.
 *
 *   - AppLifecycleService.export, by product line and by device, CSV and
 *     JSON: every row with its state, dates and the vendor's https page;
 *     every CSV cell through csvCell (a device, customer or site name shaped
 *     like a formula is written with a leading '); Unknown stays Unknown (an
 *     Unknown or Not assessed device has no ended or ending count: blank in
 *     CSV, null in JSON, never 0; a count that was not read is blank or null;
 *     a stale inventory's applications are marked unconfirmed); the device
 *     state filter honoured and the page ignored; above EXPORT_MAX_ROWS
 *     refused (EXPORT_TOO_LARGE) before anything is audited; REPORT_EXPORTED
 *     with logOrFail before the body, its meta ids, closed filters and counts
 *     only; a failed audit row means no file;
 *   - AppLifecycleService.reportSection: the Center's scope() first, above
 *     PDF_MAX_DEVICES refused, never cut; the counts, each Unknown reason in
 *     words, the product lines with their pages;
 *   - renderSecurityReport: with `appLifecycle` absent or null the bytes are
 *     0.250's; with it the heading, "This is lifecycle reporting, not
 *     vulnerability management", the checked date, Unknown in words, every
 *     vendor page in full, and the main counts untouched;
 *   - the schedule: SCHEDULE_FORMATS, the filter keys, security:view, the
 *     order of SCHEDULABLE_REPORTS and 0199's CHECKs, the device states,
 *     the mail titles.
 *
 *   cd apps/api && npx nest build && node scripts/unit-app-lifecycle-exports.mjs
 */
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { readPdf } from './lib/pdf-read.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
require('reflect-metadata');
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const read = (...p) => readFileSync(join(here, '..', ...p), 'utf8');
const { AppLifecycleService, LIFECYCLE_EXPORTS, parseLifecycleQuery } = dist('security-center', 'app-lifecycle.service.js');
const L = dist('security-center', 'app-lifecycle.js');
const R = dist('security-center', 'security-report.js');
const { PDF_MAX_DEVICES } = dist('security-center', 'security-compliance.service.js');
const { EXPORT_MAX_ROWS } = dist('endpoints', 'endpoint-list.service.js');
const F = dist('reports', 'schedule-formats.js');
const RS = dist('reports', 'report-schedules.service.js');
const M = dist('email', 'mail-content.js');

let pass = 0, fail = 0;
const check = (name, ok, detail = '') => { if (ok) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${name}${detail ? `\n      ${detail}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const j = (x) => JSON.stringify(x);
const HOUR = 3_600_000;

function parseCsv(text) {
  const rows = []; let row = []; let cell = ''; let q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) { if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (ch === '"') q = false; else cell += ch; continue; }
    if (ch === '"') q = true; else if (ch === ',') { row.push(cell); cell = ''; } else if (ch === '\r') { /* CRLF */ } else if (ch === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; } else cell += ch;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

// ── Synthetic devices, as the endpoint read selects them ────────────────────
const P = (name, version) => ({ name, version, publisher: '' });
const now = new Date();
const inv = (software, at = now) => ({ software, collectedAt: at });
const cust = { id: 'biz-a-0001', name: '@SUM(1+1)' };
const site = { id: 'site-0001', name: '+North' };
const DEVICES = [
  { id: 'ep-old', name: 'OLD', hostname: '=HYPERLINK("http://x.example")', platform: 'Windows 11 Pro', customer: cust, site, inventory: inv([P('Microsoft Office Professional Plus 2016', '16.0.4266.1001'), P('Python 3.9.13 (64-bit)', '3.9.13150.0'), P('Google Chrome', '131.0'), P('Node.js', '24.1.0')]) },
  { id: 'ep-near', name: 'NEAR', hostname: 'NEAR', platform: 'Windows 11 Pro', customer: cust, site: null, inventory: inv([P('PHP 8.2.10', '8.2.10')]) },
  { id: 'ep-clean', name: 'CLEAN', hostname: 'CLEAN', platform: 'Windows 11 Pro', customer: cust, site: null, inventory: inv([P('Node.js', '24.1.0')]) },
  { id: 'ep-stale', name: 'STALE', hostname: 'STALE', platform: 'Windows 10 Pro', customer: cust, site: null, inventory: inv([P('Microsoft Office Professional Plus 2016', '16.0.4266.1001')], new Date(Date.now() - 72 * HOUR)) },
  { id: 'ep-noinv', name: 'NOINV', hostname: 'NOINV', platform: 'Windows 11 Pro', customer: cust, site: null, inventory: null },
  { id: 'ep-linux', name: 'LINUX', hostname: '-LINUX', platform: 'Linux (Ubuntu 22.04)', customer: cust, site: null, inventory: inv([P('python3', '3.10.12')]) },
];

function stub({ devices = DEVICES, auditFails = false } = {}) {
  const calls = [];
  const audits = [];
  const prisma = { endpoint: { findMany: async (q) => { calls.push(['findMany', q.take]); return devices; } } };
  const center = { scope: async (actor, q) => { calls.push(['scope', q.customerId ?? null, q.tenantId ?? null]); return { where: { customerId: 'biz-a-0001' }, level: 'customer', tenant: null, customer: { id: cust.id, name: cust.name }, site: null, auditCustomerId: cust.id }; } };
  const audit = { logOrFail: async (row) => { calls.push('audit'); if (auditFails) throw new Error('audit down'); audits.push(row); } };
  const svc = new AppLifecycleService(prisma, {}, center, audit);
  return { svc, calls, audits };
}
// PHP 8.2 ends 2026-12-31: ending until then, ended after. Every expectation about it is read from the matcher, not a calendar.
const PHP = L.matchProgram(P('PHP 8.2.10', '8.2.10'), Date.now());
const PHP_LABEL = L.LIFECYCLE_STATE_LABEL[PHP.state];
const ENDED = PHP.state === 'ended' ? 2 : 1, ENDING = PHP.state === 'ending' ? 1 : 0;
const actor = { userId: 'user-0001', ip: '10.0.0.1', tenantId: 'tenant-0001', technician: null };
const q = (o = {}) => parseLifecycleQuery(o);
const errCode = (e) => e?.response?.code ?? String(e);

section('The two exports, by their report keys');
check('LIFECYCLE_EXPORTS are the schedule\'s two keys, in order', j([...LIFECYCLE_EXPORTS]) === j(['security-app-lifecycle', 'security-app-lifecycle-devices']) && j([...F.LIFECYCLE_EXPORT_REPORTS]) === j([...LIFECYCLE_EXPORTS]));
{
  const { svc, calls } = stub();
  let err = null; try { await svc.export(actor, 'security-third-party', q(), 'csv'); } catch (e) { err = errCode(e); }
  check('an unknown export is refused before anything is read', err === 'BAD_FILTER' && calls.length === 0, `${err} ${j(calls)}`);
}

section('By product line, CSV: state, dates and the vendor page; only ended and ending lines');
{
  const { svc, calls, audits } = stub();
  const out = await svc.export(actor, 'security-app-lifecycle', q({ page: '3', pageSize: '1' }), 'csv');
  const text = out.body;
  const rows = parseCsv(text.replace(/^\uFEFF/, ''));
  check('a UTF-8 BOM, CRLF lines, text/csv, a dated .csv name', text.startsWith('\uFEFF') && text.includes('\r\n') && out.contentType === 'text/csv; charset=utf-8' && /^security-app-lifecycle-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}\.csv$/.test(out.filename), out.filename);
  check('the header names the state, the dates, the source and the checked day', j(rows[0]) === j(['State', 'Product line', 'Vendor', 'Product', 'End of support', 'End of support (date)', 'Date precision', 'Devices', 'As installed', 'Vendor source', 'Checked']), j(rows[0]));
  const body = rows.slice(1);
  const labels = body.map((r) => `${r[1]}|${r[0]}|${r[7]}`).sort();
  check('every line past or near its end, counted on decided devices only (the stale one is Unknown, not counted), the page ignored',
    j(labels) === j(['Office 2016|End of support|1', `PHP 8.2|${PHP_LABEL}|1`, 'Python 3.9|End of support|1']) && out.rows === 3, j(labels));
  const office = body.find((r) => r[1] === 'Office 2016');
  check('Office 2016: Microsoft, ended 2025-10-14 (a day), the lifecycle page and the checked date',
    office?.[2] === 'Microsoft' && office[5] === '2025-10-14' && office[6] === 'day' && office[9] === 'https://learn.microsoft.com/en-us/lifecycle/products/microsoft-office-2016' && office[10] === L.LIFECYCLE_TABLE_REVIEWED, j(office));
  check('every row has an https vendor source', body.every((r) => /^https:\/\//.test(r[9])));
  check('nothing is written as supported (supported and unknown lines are not product rows)', !/Supported/.test(text));
  check('the scope was read first, the endpoints once with the view\'s bound, then the audit', j(calls.map((c) => (Array.isArray(c) ? c[0] : c))) === j(['scope', 'findMany', 'audit']), j(calls));
  const meta = audits[0]?.meta ?? {};
  check('REPORT_EXPORTED: the report, format, rows, the closed filters; no state on the product export', audits.length === 1 && audits[0].action === 'REPORT_EXPORTED' && audits[0].resourceId === 'security-app-lifecycle'
    && meta.format === 'csv' && meta.rows === 3 && meta.filters?.state === null && audits[0].customerId === cust.id, j(audits[0]));
  check('the audit meta has no name, program, date or URL', !/HYPERLINK|SUM|North|Office|Python|PHP|https?:|20\d\d-/.test(j(meta)), j(meta));
}

section('By device, CSV: formula cells neutralised; Unknown stays Unknown');
{
  const { svc, audits } = stub();
  const out = await svc.export(actor, 'security-app-lifecycle-devices', q(), 'csv');
  const text = out.body;
  const rows = parseCsv(text.replace(/^\uFEFF/, ''));
  check('the header', j(rows[0]) === j(['Customer', 'Site', 'Device', 'Platform', 'State', 'Why unknown', 'Inventory (UTC)', 'Programs', 'Recognised', 'Not in the table', 'Past end of support', 'Ending soon', 'Applications (state, end of support, vendor source)']), j(rows[0]));
  const by = Object.fromEntries(rows.slice(1).map((r) => [r[2].replace(/^'/, ''), r]));
  check('six devices, one row each', rows.length === 7 && out.rows === 6, String(rows.length));
  check('a device name shaped like a formula is written with a leading \' (CSV injection)', text.includes(`"'=HYPERLINK(""http://x.example"")"`), text.slice(0, 400));
  check('so are a customer (@), a site (+) and a hostname (-)', text.includes(`"'@SUM(1+1)"`) && text.includes(`"'+North"`) && text.includes(`"'-LINUX"`));
  check('no cell starts with a bare formula character', rows.slice(1).every((r) => r.every((c) => !/^[=+\-@\t\r]/.test(c))), j(rows.slice(1).map((r) => r.slice(0, 3))));
  const old = by['=HYPERLINK("http://x.example")'];
  check('OLD: past end of support, 4 programs, 3 recognised, 1 not in the table, 2 ended, 0 ending', old?.[4] === L.DEVICE_LIFECYCLE_LABEL.ended && old[7] === '4' && old[8] === '3' && old[9] === '1' && old[10] === '2' && old[11] === '0', j(old));
  check('OLD\'s applications: state, date and vendor page each; Node.js 24 supported by its vendor date', /Office 2016: End of support 2025-10-14 <https:\/\/learn\.microsoft\.com\/[^>]+>/.test(old?.[12] ?? '') && /Node\.js 24: Supported \(vendor date\) 2028-04-30 <https:\/\//.test(old?.[12] ?? ''), old?.[12]);
  const stale = by.STALE;
  check('STALE: Unknown with its reason in words; no ended or ending count (blank, never 0); its application marked unconfirmed',
    stale?.[4] === 'Unknown' && stale[5] === L.LIFECYCLE_REASON_LABEL.stale_inventory && stale[10] === '' && stale[11] === '' && stale[8] === '1' && /\(unconfirmed\)/.test(stale[12]), j(stale));
  const noinv = by.NOINV;
  check('NOINV: Unknown (no inventory); every count blank, never 0', noinv?.[4] === 'Unknown' && noinv[5] === L.LIFECYCLE_REASON_LABEL.no_inventory && [7, 8, 9, 10, 11].every((i) => noinv[i] === '') && noinv[12] === '', j(noinv));
  const lin = by['-LINUX'];
  check('LINUX: Not assessed with its reason; every count blank', lin?.[4] === 'Not assessed' && lin[5] === L.LIFECYCLE_REASON_LABEL.not_windows && [7, 8, 9, 10, 11].every((i) => lin[i] === ''), j(lin));
  check('CLEAN: none found, with 0 ended and 0 ending (decided), never "supported" as a device state', by.CLEAN?.[4] === L.DEVICE_LIFECYCLE_LABEL.none_found && by.CLEAN[10] === '0' && by.CLEAN[11] === '0' && !/Supported/.test(by.CLEAN[4]), j(by.CLEAN));
  check('the audit names the devices export, no state filter', audits[0]?.resourceId === 'security-app-lifecycle-devices' && audits[0].meta.filters.state === null && audits[0].meta.rows === 6);
}

section('By device, JSON: null, never 0, for Unknown; the statement and the reporting sentence');
{
  const { svc, audits } = stub();
  const out = await svc.export(actor, 'security-app-lifecycle-devices', q({ state: 'unknown' }), 'json');
  const doc = JSON.parse(out.body);
  check('JSON, a dated .json name', out.contentType === 'application/json; charset=utf-8' && /^security-app-lifecycle-devices-.*\.json$/.test(out.filename));
  check('the state filter honoured: the two Unknown devices only', doc.rows.length === 2 && out.rows === 2 && doc.rows.every((r) => r.state === 'unknown') && doc.filters.state === 'unknown', j(doc.rows.map((r) => r.state)));
  check('the file says what this is: the reporting sentence, the statement, the table\'s checked date, the window',
    doc.reporting === L.LIFECYCLE_REPORTING_NOTE && /^This is lifecycle reporting, not vulnerability management/.test(doc.reporting) && doc.statement === L.LIFECYCLE_STATEMENT && doc.tableReviewed === L.LIFECYCLE_TABLE_REVIEWED && doc.soonDays === L.LIFECYCLE_SOON_DAYS);
  check('the summary counts every device by state, Unknown with its reasons (the filter narrows the rows, not the counts)',
    doc.summary.devices === 6 && doc.summary.unknown === 2 && doc.summary.notAssessed === 1 && doc.summary.unknownBy.no_inventory === 1 && doc.summary.unknownBy.stale_inventory === 1, j(doc.summary));
  const st = doc.rows.find((r) => r.device.id === 'ep-stale');
  check('STALE: ended and ending null (never 0); its application listed, unconfirmed, with state, date and source',
    st?.ended === null && st.ending === null && st.reason === 'stale_inventory' && st.applications.length === 1 && st.applications[0].confirmed === false
      && st.applications[0].state === 'ended' && st.applications[0].endsOn === '2025-10-14' && /^https:\/\//.test(st.applications[0].source), j(st));
  const ni = doc.rows.find((r) => r.device.id === 'ep-noinv');
  check('NOINV: programs, recognised, ended and ending all null', ni && [ni.programs, ni.recognised, ni.notInCatalog, ni.ended, ni.ending].every((v) => v === null), j(ni));
  check('the scope as the view\'s: level and customer', doc.scope.level === 'customer' && doc.scope.customer.id === cust.id);
  check('the audit carries the state filter', audits[0]?.meta?.filters?.state === 'unknown' && audits[0].meta.format === 'json');
}

section('By product line, JSON');
{
  const { svc } = stub();
  const doc = JSON.parse((await svc.export(actor, 'security-app-lifecycle', q(), 'json')).body);
  const py = doc.rows.find((r) => r.productId === 'python');
  check('each row: state, stateLabel, endsOn, endsOnText, precision, devices, names, source, checked',
    py?.state === 'ended' && py.endsOn === '2025-10-31' && py.precision === 'day' && py.devices === 1 && py.source === 'https://devguide.python.org/versions/' && py.checked === L.LIFECYCLE_TABLE_REVIEWED && py.vendor && Array.isArray(py.names), j(py));
  check('no state filter on the product export', doc.filters.state === null);
}

section('Refused, never cut; no audit row, no file');
{
  const many = Array.from({ length: EXPORT_MAX_ROWS + 1 }, (_, i) => ({ ...DEVICES[4], id: `ep-${i}`, hostname: `PC-${i}` }));
  let { svc, calls } = stub({ devices: many });
  let err = null; try { await svc.export(actor, 'security-app-lifecycle-devices', q(), 'csv'); } catch (e) { err = errCode(e); }
  check(`more than ${EXPORT_MAX_ROWS} device rows: EXPORT_TOO_LARGE, and nothing audited`, err === 'EXPORT_TOO_LARGE' && !calls.includes('audit'), `${err} ${j(calls.slice(-2))}`);
  ({ svc, calls } = stub({ devices: many }));
  const ok = await svc.export(actor, 'security-app-lifecycle-devices', q({ state: 'ended' }), 'csv');
  check('narrowed by state below the cap, the same fleet exports', ok.rows === 0 && calls.includes('audit'));
  ({ svc } = stub({ auditFails: true }));
  err = null; let out = null; try { out = await svc.export(actor, 'security-app-lifecycle', q(), 'csv'); } catch (e) { err = String(e); }
  check('a failed audit row means no file (logOrFail before the body)', out === null && /audit down/.test(err ?? ''), err);
  err = null; try { q({ state: 'supported' }); } catch (e) { err = errCode(e); }
  check('"supported" is not a device state: the parser refuses it (BAD_FILTER)', err === 'BAD_FILTER', err);
}

section('reportSection: the scope first, refused above the bound, Unknown in words');
{
  let { svc, calls } = stub({ devices: Array.from({ length: PDF_MAX_DEVICES + 1 }, (_, i) => ({ ...DEVICES[4], id: `ep-${i}` })) });
  let err = null; try { await svc.reportSection(actor, q()); } catch (e) { err = errCode(e); }
  check(`more than ${PDF_MAX_DEVICES} devices: EXPORT_TOO_LARGE, asked for one more than the bound`, err === 'EXPORT_TOO_LARGE' && calls.some((c) => Array.isArray(c) && c[0] === 'findMany' && c[1] === PDF_MAX_DEVICES + 1), `${err} ${j(calls)}`);
  ({ svc, calls } = stub());
  const s = await svc.reportSection(actor, q({ tenantId: 'tenant-0002' }));
  check('the Center\'s scope() first, with the report\'s own query (the tenant passed through)', calls[0]?.[0] === 'scope' && calls[0][2] === 'tenant-0002' && !calls.includes('audit'), j(calls));
  check('the counts by state', s.devices === 6 && s.ended === ENDED && s.ending === ENDING && s.noneFound === 1 && s.unknownTotal === 2 && s.notAssessed === 1, j(s));
  check('each Unknown reason in words with its count', s.unknown.length === 2 && s.unknown.every((u) => u.devices === 1 && / /.test(u.reason)), j(s.unknown));
  check('the product lines with their state in words, date and https page', s.rows.length === 3 && s.rows.every((r) => /^https:\/\//.test(r.source) && r.state && r.endsOn), j(s.rows));
  check('the reporting sentence, the statement, the checked date', s.reporting === L.LIFECYCLE_REPORTING_NOTE && s.statement === L.LIFECYCLE_STATEMENT && s.tableReviewed === L.LIFECYCLE_TABLE_REVIEWED);
}

section('The PDF section');
{
  const roll = (score, label) => ({ score, label, coverage: 0.85, confidence: 'high', devices: 4, scored: 3, notEnoughEvidence: 1, noSnapshot: 0, notApplicable: 0, excepted: 0 });
  const input = (o = {}) => ({
    generatedAt: Date.UTC(2026, 11, 21, 9, 30), level: 'customer', customer: 'Acme Ltd', site: null, branding: { name: 'Example MSP', logo: null },
    posture: roll(78, 'Good'), health: roll(null, 'Not enough evidence'), children: [], counts: { fail: 7, pass: 120, unknown: 4, not_applicable: 3, stale: 5, excepted: 2 },
    failingControls: [], devices: [{ name: 'PC-1', customer: 'Acme Ltd', site: 'North', platform: 'Windows 11 Pro', posture: '78', health: 'Not enough evidence', coverage: '85%', failing: 3, snapshotDay: '2026-12-21' }],
    statement: 'Where a control is mapped to a framework it is aligned with that framework\'s guidance.', versions: { scores: 1, rollups: 1 }, ...o,
  });
  const { svc } = stub();
  const sec = await svc.reportSection(actor, q());
  const a = R.renderSecurityReport(input());
  check('absent, null and undefined give the same bytes (0.250\'s report)', a.equals(R.renderSecurityReport(input({ appLifecycle: null }))) && a.equals(R.renderSecurityReport(input({ appLifecycle: undefined }))));
  check('without it, no end-of-support heading', !/Application end of support/.test(readPdf(a).text.join('\n')));
  const b = R.renderSecurityReport(input({ appLifecycle: sec }));
  check('the same input gives the same bytes', b.equals(R.renderSecurityReport(input({ appLifecycle: sec }))));
  const r = readPdf(b);
  const text = r.text.join('\n');
  const flat = text.replace(/\n/g, ' ');
  check('a valid PDF', r.ok, j(r.why));
  check('the heading and "This is lifecycle reporting, not vulnerability management"', text.includes('Application end of support') && flat.includes('This is lifecycle reporting, not vulnerability management'));
  check('the table\'s checked date', flat.includes(`Lifecycle table checked ${L.LIFECYCLE_TABLE_REVIEWED}.`), flat.slice(flat.indexOf('Lifecycle table'), flat.indexOf('Lifecycle table') + 80));
  check('devices by state, counted', new RegExp(`Past end of support\n${ENDED}\n`).test(text) && /None found\n1\n/.test(text) && /Unknown\n2\n/.test(text) && /Not assessed\n1\n/.test(text));
  check('Unknown in words: each reason in full, and never read as supported', flat.includes(`Unknown, 1 device: ${L.LIFECYCLE_REASON_LABEL.no_inventory}`) && flat.includes('Unknown is never read as supported.'));
  check('each product line with its state and date', /Office 2016\nEnd of support\n2025-10-14\n1\n/.test(text) && new RegExp(`PHP 8\\.2\n${PHP_LABEL}\n2026-12-31\n1\n`).test(text), text.slice(text.indexOf('Product line'), text.indexOf('Product line') + 200));
  check('every vendor page printed in full', sec.rows.every((x) => flat.includes(x.source)));
  check('the main counts are unchanged by the section', /Pass\n120\n/.test(text) && /Unknown\n4\n/.test(text));
  check('drawn after the device list, before the versions line', text.indexOf('PC-1') < text.indexOf('Application end of support') && text.indexOf('Application end of support') < text.indexOf('Scores version'));
  const none = readPdf(R.renderSecurityReport(input({ appLifecycle: { ...sec, rows: [], ended: 0, ending: 0 } }))).text.join(' ');
  check('no line past or near its end: one sentence in words, no table', none.replace(/\n/g, ' ').includes('No recognised application past or near its end of support') && !/Product line\nState/.test(none));
}

section('Scheduled: formats, filters, capability, order, 0199, mail');
{
  check('CSV or JSON, CSV first; a PDF refused, never swapped', j(F.SCHEDULE_FORMATS['security-app-lifecycle']) === '["csv","json"]' && j(F.SCHEDULE_FORMATS['security-app-lifecycle-devices']) === '["csv","json"]'
    && F.formatFor('security-app-lifecycle', 'pdf').ok === false && F.formatFor('security-app-lifecycle-devices', null).format === 'csv');
  check('the product export keeps no filter, the devices export one state', RS.filterKeysOf('security-app-lifecycle').length === 0 && j(RS.filterKeysOf('security-app-lifecycle-devices')) === '["state"]');
  check('isLifecycleExport names only these two', F.isLifecycleExport('security-app-lifecycle-devices') && !F.isLifecycleExport('security-third-party-devices') && !F.isAppExport('security-app-lifecycle') && !F.isVulnExport('security-app-lifecycle'));
  check('schedulable under security:view, as the view', RS.REPORT_CAPABILITY['security-app-lifecycle'] === 'security:view' && RS.REPORT_CAPABILITY['security-app-lifecycle-devices'] === 'security:view');
  check('0245 allows both lifecycle exports at tenant level, excluding third-party exports',
    F.isTenantLevelReport('security-app-lifecycle') && F.isTenantLevelReport('security-app-lifecycle-devices')
      && !F.isTenantLevelReport('security-third-party') && !F.isTenantLevelReport('security-third-party-devices'));
  const list = [...RS.SCHEDULABLE_REPORTS];
  check('placed before the third-party pair, which stays last', j(list.slice(-4)) === j(['security-app-lifecycle', 'security-app-lifecycle-devices', 'security-third-party', 'security-third-party-devices']) && j(Object.keys(F.SCHEDULE_FORMATS)) === j(list));
  const sql = read('prisma', 'migrations', '0199_app_lifecycle_exports', 'migration.sql');
  const quoted = (x) => (x ?? '').match(/'[^']+'/g)?.map((v) => v.slice(1, -1)) ?? [];
  // 0.284 (§291): 0231 re-makes it with period-summary (§291 checks that); 0199's is the list less that one.
  check('0199 re-makes the report CHECK as SCHEDULABLE_REPORTS (less 0.284\'s period-summary), in order', j(quoted(/"ReportSchedule_report" CHECK \("report" IN \(([^)]*)\)\)/.exec(sql)?.[1])) === j(list.filter((r) => r !== 'period-summary')));
  check('0199 pairs the two with CSV or JSON', /OR \("report" IN \('security-app-lifecycle', 'security-app-lifecycle-devices'\) AND "format" IN \('csv', 'json'\)\)/.test(sql));
  check('0199 CHECKs the params: none on products, one state of DEVICE_LIFECYCLE_STATES (in order) on devices',
    /"report" <> 'security-app-lifecycle' OR "params" = '\{\}'::jsonb/.test(sql) && j(quoted(/"params"->>'state' IN \(([^)]*)\)/.exec(sql)?.[1])) === j([...L.DEVICE_LIFECYCLE_STATES]) && !/'supported'/.test(sql));
  check('0199 touches no row and keeps the other CHECKs', !/UPDATE "|DELETE FROM|INSERT INTO|ReportSchedule_tenant_level|ReportSchedule_third_party_params|ReportSchedule_vulnerability_params|ReportSchedule_findings_params/.test(sql));
  check('the mail names both', M.REPORT_TITLE['security-app-lifecycle'] === 'Application end of support by product line' && M.REPORT_TITLE['security-app-lifecycle-devices'] === 'Application end of support by device');
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);
