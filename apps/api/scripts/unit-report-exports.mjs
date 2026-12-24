#!/usr/bin/env node
// Tests for scheduled security exports and per-customer report branding
// (0.135, sec.reports-scheduled-exports and sec.reports-customer-branding,
// §127), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-report-exports.mjs
//
// No database. Covered:
//   - which file each schedulable report may attach (SCHEDULE_FORMATS), the
//     default and the refusal, agreeing with migration 0124's CHECKs report by
//     report and with SCHEDULABLE_REPORTS in order; the findings filter keys
//     agreeing with 0124's params CHECK; the scheduled export reusing the
//     Center's own export (same cap, same CSV neutralisation, same audit);
//   - branding precedence: the customer's own, else the MSP's, else none,
//     never mixed; the MSP's name as "Prepared by" on a customer's report;
//   - the PDF itself (read back with scripts/lib/pdf-read.mjs): a
//     customer-branded report prints the customer's name and logo in the
//     header, "Prepared for", the MSP in the footer and never the MSP's logo;
//     an MSP-branded input is byte for byte 0.131's; the same input gives the
//     same bytes;
//   - who may set a customer's branding: a Platform Admin or a Business Owner
//     of that customer acting in it; never a technician, a Business User or
//     another customer's owner;
//   - 0124 mirrors 0120's logo and name CHECKs and keeps the row with its
//     customer; the pure modules' imports.
//   - 0.146 (§138): the Vulnerabilities page's two exports are schedulable
//     (CSV or JSON, under security:view, each with its one closed filter, the
//     vulnerability service's own export run as the owner), 0135 re-makes
//     0124's report and format CHECKs and CHECKs their params; a tenant's PDF
//     (sec.rollup-tenant-views) says "Tenant: …" and lists customer · site.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { readPdf } from './lib/pdf-read.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const src = (...p) => readFileSync(join(here, '..', 'src', ...p), 'utf8');
const F = dist('reports', 'schedule-formats.js');
const B = dist('reports', 'branding', 'precedence.js');
const G = dist('reports', 'branding', 'customer-report-branding.guard.js');
const R = dist('security-center', 'security-report.js');
const L = dist('reports', 'pdf', 'logo.js');
const RS = dist('reports', 'report-schedules.service.js');
const M = dist('email', 'mail-content.js');
const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0124_report_exports_customer_branding', 'migration.sql'), 'utf8');
// The newest migration that re-makes the schedule CHECKs (0124, then 0135 in 0.146).
const MIG = join(here, '..', 'prisma', 'migrations');
const latest = readdirSync(MIG).filter((d) => existsSync(join(MIG, d, 'migration.sql'))).sort().map((d) => readFileSync(join(MIG, d, 'migration.sql'), 'utf8'))
  .filter((x) => /"ReportSchedule_format" CHECK/.test(x)).pop() ?? '';
const sql0135 = readFileSync(join(MIG, '0135_vulnerability_export_schedules', 'migration.sql'), 'utf8');
const sql0140 = readFileSync(join(MIG, '0140_remediation_retention_third_party_exports', 'migration.sql'), 'utf8');
const sql0199 = readFileSync(join(MIG, '0199_app_lifecycle_exports', 'migration.sql'), 'utf8');
const sql0231 = readFileSync(join(MIG, '0231_period_history', 'migration.sql'), 'utf8');
const sql0120 = readFileSync(join(here, '..', 'prisma', 'migrations', '0120_security_reports', 'migration.sql'), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const code = (s) => s.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
const imports = (f) => [...f.matchAll(/^import\b[^;]*from '([^']+)';/gm)].map((m) => m[1]);
const quoted = (s) => (s ?? '').match(/'[^']+'/g)?.map((x) => x.slice(1, -1)) ?? [];

// ── Which file a schedule attaches ──────────────────────────────────────────
{
  check('SCHEDULE_FORMATS has exactly the schedulable reports, in order', j(Object.keys(F.SCHEDULE_FORMATS)) === j([...RS.SCHEDULABLE_REPORTS]), j(Object.keys(F.SCHEDULE_FORMATS)));
  // 0.284 (§291): and the period summary JSON only.
  check('the four 0.32 reports are CSV, the security report PDF, the four exports CSV or JSON',
    j(F.SCHEDULE_FORMATS) === j({ 'patch-compliance': ['csv'], 'agent-coverage': ['csv'], 'alert-frequency': ['csv'], 'offline-time': ['csv'], 'period-summary': ['json'], 'security-summary': ['pdf'], 'security-findings': ['csv', 'json'], 'security-devices': ['csv', 'json'], 'security-vulnerabilities': ['csv', 'json'], 'security-vulnerable-devices': ['csv', 'json'], 'security-app-lifecycle': ['csv', 'json'], 'security-app-lifecycle-devices': ['csv', 'json'], 'security-third-party': ['csv', 'json'], 'security-third-party-devices': ['csv', 'json'] }));
  check('no format asked: the report\'s first', j(F.formatFor('security-findings', undefined)) === j({ ok: true, format: 'csv' }) && j(F.formatFor('security-summary', null)) === j({ ok: true, format: 'pdf' }) && j(F.formatFor('offline-time', undefined)) === j({ ok: true, format: 'csv' }));
  check('a format the report offers is kept', j(F.formatFor('security-devices', 'json')) === j({ ok: true, format: 'json' }) && j(F.formatFor('security-findings', 'csv')) === j({ ok: true, format: 'csv' }));
  for (const [r, f] of [['security-summary', 'csv'], ['security-summary', 'json'], ['patch-compliance', 'json'], ['patch-compliance', 'pdf'], ['security-findings', 'pdf'], ['security-devices', 'xlsx']]) {
    const out = F.formatFor(r, f);
    check(`a format the report does not offer is refused, never swapped: ${r} as ${f}`, out.ok === false && /attached as/.test(out.message), j(out));
  }
  check('an unknown report has no format', F.formatFor('security-everything', undefined).ok === false);
  check('the security exports are the Center\'s two reports', j(F.SECURITY_EXPORT_REPORTS) === j(['security-findings', 'security-devices']) && F.isSecurityExport('security-devices') && !F.isSecurityExport('security-summary'));
  check('they are schedulable under security:view, as the Center', RS.REPORT_CAPABILITY['security-findings'] === 'security:view' && RS.REPORT_CAPABILITY['security-devices'] === 'security:view');
  const C = dist('security-center', 'security-compliance.service.js');
  check('the schedulable export names are the Center\'s own export names', j(F.SECURITY_EXPORT_REPORTS) === j([...C.SECURITY_REPORTS]) && j(C.EXPORT_FORMATS) === j(['csv', 'json']));

  const reportCheck = quoted(/"ReportSchedule_report" CHECK \("report" IN \(([^)]*)\)\)/.exec(latest)?.[1]);
  // 0.251 (§252): 0199 re-makes them with the two end-of-support exports; 0140's list is the same less those two.
  // 0.284 (§291): 0231 re-makes them with period-summary; 0199's and 0140's lists are the same less it.
  const noPeriod = RS.SCHEDULABLE_REPORTS.filter((r) => r !== 'period-summary');
  check('the newest migration (0140 in 0.152, 0199 in 0.251, 0231 in 0.284) re-makes the schedulable-report CHECK as SCHEDULABLE_REPORTS, in order', latest === sql0231
    && j(quoted(/"ReportSchedule_report" CHECK \("report" IN \(([^)]*)\)\)/.exec(sql0199)?.[1])) === j(noPeriod)
    && j(quoted(/"ReportSchedule_report" CHECK \("report" IN \(([^)]*)\)\)/.exec(sql0140)?.[1])) === j(noPeriod.filter((r) => !r.startsWith('security-app-lifecycle'))) && j(reportCheck) === j([...RS.SCHEDULABLE_REPORTS]), j(reportCheck));
  const fmt = /"ReportSchedule_format" CHECK \(([\s\S]*?)\n\);/.exec(latest)?.[1] ?? '';
  const arms = [...fmt.matchAll(/\("report" (?:IN \(([^)]*)\)|= ('[^']+')) AND "format" (?:= ('[^']+')|IN \(([^)]*)\))\)/g)]
    .map((m) => ({ reports: quoted(m[1] ?? m[2]), formats: quoted(m[3] ?? m[4]) }));
  const fromSql = {};
  for (const a of arms) for (const r of a.reports) fromSql[r] = a.formats;
  check('the newest format CHECK pairs every report with exactly its formats', j(Object.keys(fromSql).sort()) === j(Object.keys(F.SCHEDULE_FORMATS).sort())
    && Object.entries(F.SCHEDULE_FORMATS).every(([r, f]) => j(fromSql[r]) === j(f)), j(fromSql));
  check('existing schedules keep what they attached (security-summary a PDF, the rest a CSV), and format is NOT NULL',
    /SET "format" = CASE WHEN "report" = 'security-summary' THEN 'pdf' ELSE 'csv' END;/.test(sql) && /ALTER COLUMN "format" SET NOT NULL;/.test(sql));
  check('a findings schedule\'s params hold only the Center\'s four filters (0124)',
    j(F.FINDINGS_FILTER_KEYS) === j(['status', 'severity', 'category', 'controlId'])
      && j(quoted(/"params" - ARRAY\[([^\]]*)\]/.exec(sql)?.[1])) === j([...F.FINDINGS_FILTER_KEYS]));

  const svc = code(src('reports', 'report-schedules.service.ts'));
  check('the scheduled export is the Center\'s own export, as the owner, naming the schedule and its recipients',
    svc.includes("this.center.export(actor!, report, this.centerQuery(s), s.format as 'csv' | 'json', { scheduleId: s.id, recipients: confirmed })")
      && svc.indexOf('this.ownerRefusal(actor, s)') < svc.indexOf('this.center.export('));
  check('its filters go through the Center\'s own parser (an unknown value is a 400, never widened)', (svc.match(/parseFindingsQuery\(/g) ?? []).length === 2);
  const csvc = code(src('security-center', 'security-compliance.service.ts'));
  const exp = (csvc.match(/\n {2}async export\([\s\S]*?\n {2}\}\n/) ?? [''])[0];
  check('the export refuses above EXPORT_MAX_ROWS before it audits, for both lists, and never cuts',
    (exp.match(/if \(n > EXPORT_MAX_ROWS\) throw this\.tooLarge\(\);/g) ?? []).length === 2 && exp.indexOf('throw this.tooLarge()') < exp.indexOf('this.audit.logOrFail(') && !/\.slice\(0, EXPORT_MAX_ROWS|take: EXPORT_MAX_ROWS/.test(exp));
  check('the CSV cells go through csvCell (formula neutralisation), the same as a download', /cells\.map\(csvCell\)/.test(exp));
  const E = dist('endpoints', 'endpoint-list.service.js');
  check('csvCell neutralises a formula cell and quotes the rest', E.csvCell('=HYPERLINK("x")') === '"\'=HYPERLINK(""x"")"' && E.csvCell('+1') === '"\'+1"' && E.csvCell('@SUM') === '"\'@SUM"' && E.csvCell('PC-1') === '"PC-1"' && E.csvCell(-3) === '"-3"');
  check('the audit meta names the schedule and its recipient count only through `via`', /\.\.\.\(via \? \{ via: 'schedule', scheduleId: via\.scheduleId, recipients: via\.recipients \} : \{\}\)/.test(exp));

  const mail = M.reportMail({ report: 'security-findings', business: 'Acme', site: null, days: null, schedule: 'Every Monday', generatedAt: new Date(Date.UTC(2026, 11, 7)), rows: 12, attached: true, format: 'json' }, 'https://rmm.example.test/security/compliance/findings');
  check('the mail says a JSON file is attached, with its rows, and names the export', /attached as JSON \(12 rows\)/.test(mail.text) && /Security findings report/.test(mail.subject), mail.text);
  const mail2 = M.reportMail({ report: 'security-devices', business: null, site: null, days: null, schedule: 'x', generatedAt: new Date(0), rows: 3, attached: true, format: 'csv' }, 'l');
  check('and a CSV one as CSV', /attached as CSV \(3 rows\)/.test(mail2.text) && /Security device scores/.test(mail2.subject));
}

// ── Branding precedence ─────────────────────────────────────────────────────
{
  const msp = { name: 'Example MSP', logo: 'MSP-LOGO' };
  const none = { name: null, logo: null };
  check('a customer with a name and a logo: its own, the MSP as "Prepared by"', j(B.chooseBranding({ name: 'Acme', logo: 'ACME' }, msp)) === j({ source: 'customer', name: 'Acme', logo: 'ACME', preparedBy: 'Example MSP' }));
  check('a customer with a logo only: its logo and no name, never the MSP\'s name beside it', j(B.chooseBranding({ name: null, logo: 'ACME' }, msp)) === j({ source: 'customer', name: null, logo: 'ACME', preparedBy: 'Example MSP' }));
  check('a customer with a name only: its name and no logo, never the MSP\'s logo', j(B.chooseBranding({ name: 'Acme', logo: null }, msp)) === j({ source: 'customer', name: 'Acme', logo: null, preparedBy: 'Example MSP' }));
  check('a customer with nothing set: the MSP\'s', j(B.chooseBranding(none, msp)) === j({ source: 'msp', name: 'Example MSP', logo: 'MSP-LOGO', preparedBy: null }));
  check('no customer row: the MSP\'s', B.chooseBranding(null, msp).source === 'msp');
  check('nothing anywhere: none', j(B.chooseBranding(null, none)) === j({ source: 'none', name: null, logo: null, preparedBy: null }) && B.chooseBranding(none, null).source === 'none');
  check('a customer\'s branding with an MSP that has no name: no "Prepared by"', B.chooseBranding({ name: 'Acme', logo: null }, { name: null, logo: 'MSP-LOGO' }).preparedBy === null);
}

// ── The PDF ─────────────────────────────────────────────────────────────────
function crc(b) { let c = ~0; for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; } return (~c) >>> 0; }
function chunk(t, d) { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t, 'latin1'), d]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([l, td, c]); }
function png(w, h, ct = 2) {
  const ih = Buffer.alloc(13); ih.writeUInt32BE(w, 0); ih.writeUInt32BE(h, 4); ih[8] = 8; ih[9] = ct;
  const ch = ct === 6 ? 4 : 3;
  const raw = Buffer.concat(Array.from({ length: h }, (_, y) => Buffer.concat([Buffer.from([0]), Buffer.from(Array.from({ length: w * ch }, (_, x) => (x * 13 + y * 7) & 0xff))])));
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ih), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
const roll = (score, label) => ({ score, label, coverage: 0.8, confidence: 'high', devices: 2, scored: 2, notEnoughEvidence: 0, noSnapshot: 0, notApplicable: 0, excepted: 0 });
const input = (branding) => ({
  generatedAt: Date.UTC(2026, 11, 7, 8, 0), level: 'customer', customer: 'Acme Ltd', site: null, branding,
  posture: roll(80, 'Good'), health: roll(90, 'Excellent'), children: [],
  counts: { fail: 1, pass: 10, unknown: 0, not_applicable: 0, stale: 0, excepted: 0 }, failingControls: [],
  devices: [{ name: 'PC-1', customer: 'Acme Ltd', site: null, platform: 'Windows 11 Pro', posture: '80', health: '90', coverage: '80% / 80%', failing: 1, snapshotDay: '2026-12-07' }],
  statement: 'aligned with', versions: { scores: 1, rollups: 1 },
});
{
  const cl = L.decodeLogo(png(30, 10));
  const ml = L.decodeLogo(png(7, 5));
  const asLogo = (d) => ({ image: d.image, width: d.width, height: d.height });
  const cust = { source: 'customer', name: 'Acme Ltd', logo: asLogo(cl), preparedBy: 'Example MSP' };
  const a = R.renderSecurityReport(input(cust));
  check('a customer-branded report is deterministic (the same input, the same bytes)', a.equals(R.renderSecurityReport(input(cust))));
  const r = readPdf(a);
  const t = r.text.join('\n');
  check('a valid PDF', r.ok && r.pages >= 1, j(r.why));
  check('the header prints the customer\'s name, labelled "Prepared for"', t.includes('Acme Ltd\nPrepared for') || (t.includes('Prepared for') && t.includes('Acme Ltd')), t.slice(0, 300));
  check('the customer\'s logo is the one image (30 × 10), and the MSP\'s logo is not drawn', r.images.length === 1 && /\/Width 30 \/Height 10/.test(r.images[0].dict) && !r.images.some((i) => /\/Width 7 \/Height 5/.test(i.dict)), j(r.images.map((i) => i.dict)));
  check('every page\'s footer says "Prepared by Example MSP"', r.text.every((x) => x.includes('Prepared by Example MSP · Rem0te · Customer: Acme Ltd')), r.text.map((x) => x.split('\n').slice(-3).join(' | ')).join(' || '));
  check('"Prepared by" appears only in the footer on a customer\'s report', (t.match(/Prepared by/g) ?? []).length === r.pages);

  const noMspName = readPdf(R.renderSecurityReport(input({ ...cust, preparedBy: null })));
  check('with no MSP name, the footer has no "Prepared by"', noMspName.ok && !noMspName.text.join('\n').includes('Prepared by') && noMspName.text.join('\n').includes('Rem0te · Customer: Acme Ltd'));
  const logoOnly = readPdf(R.renderSecurityReport(input({ ...cust, name: null })));
  check('a customer logo with no name: the logo, no name and no "Prepared for"', logoOnly.ok && logoOnly.images.length === 1 && !logoOnly.text.join('\n').includes('Prepared for'));

  const mspInput = { name: 'Example MSP', logo: asLogo(ml) };
  const old = R.renderSecurityReport(input(mspInput));
  check('an MSP-branded input draws exactly as 0.131 (no source field and source "msp" give the same bytes)', old.equals(R.renderSecurityReport(input({ source: 'msp', ...mspInput, preparedBy: null }))));
  const ro = readPdf(old);
  const to = ro.text.join('\n');
  check('the MSP\'s report: its name with "Prepared by" in the header, its name in the footer, no "Prepared for"',
    to.includes('Example MSP\nPrepared by') && ro.text.every((x) => x.includes('Example MSP · Rem0te · Customer: Acme Ltd')) && !to.includes('Prepared for'), to.slice(0, 200));
  check('a customer-branded and an MSP-branded report differ', !a.equals(old));
}

// ── Who may set a customer's branding ───────────────────────────────────────
{
  const base = { userId: 'u', email: 'e', tenantId: 't', capabilities: [], ownBusinessId: null, technician: null };
  const may = (a, c = 'cust_aaaaaaaa') => G.mayBrandCustomer({ ...base, ...a }, c);
  check('a Platform Admin may, for any customer', may({ isPlatformAdmin: true, roleType: null, businessId: null }));
  check('a Business Owner of the customer, acting in it, may', may({ isPlatformAdmin: false, roleType: 'BUSINESS_OWNER', businessId: 'cust_aaaaaaaa', ownBusinessId: 'cust_aaaaaaaa' }));
  check('a Business Owner of another customer may not', !may({ isPlatformAdmin: false, roleType: 'BUSINESS_OWNER', businessId: 'cust_bbbbbbbb', ownBusinessId: 'cust_bbbbbbbb' }));
  check('a technician may not, whatever the assignment (even an owner elsewhere acting here)', !may({ isPlatformAdmin: false, roleType: 'BUSINESS_OWNER', businessId: 'cust_aaaaaaaa', ownBusinessId: 'cust_bbbbbbbb', technician: { businessId: 'cust_aaaaaaaa', capabilities: ['security:view', 'security:configure'], endpointIds: null, sources: [] } }));
  check('an owner whose own membership is elsewhere may not', !may({ isPlatformAdmin: false, roleType: 'BUSINESS_OWNER', businessId: 'cust_aaaaaaaa', ownBusinessId: 'cust_bbbbbbbb' }));
  check('a Business User may not, even with security:configure', !may({ isPlatformAdmin: false, roleType: 'BUSINESS_USER', businessId: 'cust_aaaaaaaa', ownBusinessId: 'cust_aaaaaaaa', capabilities: ['security:view', 'security:configure'] }));
  check('no role may not', !may({ isPlatformAdmin: false, roleType: null, businessId: 'cust_aaaaaaaa' }));
  check('the customer id rule', G.CUSTOMER_ID_RE.test('cmabc12345') && !G.CUSTOMER_ID_RE.test("x'--") && !G.CUSTOMER_ID_RE.test('short'));
}

// ── 0124 and purity ─────────────────────────────────────────────────────────
{
  const logoCheck = (s, table) => (new RegExp(`"${table}_logo" CHECK \\(([\\s\\S]*?)\\n\\);`).exec(s)?.[1] ?? '').replace(/\s+/g, ' ');
  const nameCheck = (s, table) => (new RegExp(`"${table}_name" CHECK \\(([\\s\\S]*?)\\n\\);`).exec(s)?.[1] ?? '').replace(/\s+/g, ' ');
  check('0124\'s logo CHECK is 0120\'s, word for word', logoCheck(sql, 'CustomerReportBranding').length > 100 && logoCheck(sql, 'CustomerReportBranding') === logoCheck(sql0120, 'ReportBranding'), logoCheck(sql, 'CustomerReportBranding'));
  check('0124\'s name CHECK is 0120\'s, word for word', nameCheck(sql, 'CustomerReportBranding').length > 40 && nameCheck(sql, 'CustomerReportBranding') === nameCheck(sql0120, 'ReportBranding'));
  check('one row per customer, deleted with it (a cascade), never moved, never deleted while the customer exists',
    /PRIMARY KEY \("customerId"\)/.test(sql) && /REFERENCES "Customer"\("id"\) ON DELETE CASCADE/.test(sql) && /BEFORE UPDATE OR DELETE ON "CustomerReportBranding"/.test(sql)
      && /NEW\."customerId" IS DISTINCT FROM OLD\."customerId"/.test(sql) && /IF EXISTS \(SELECT 1 FROM "Customer" c WHERE c\.id = OLD\."customerId"\) THEN\s*RAISE EXCEPTION/.test(sql)
      && !/logoUrl|https?:\/\//i.test(sql.replace(/--.*$/gm, '')));
  check('a customer\'s branding change is its own audit action', /ADD VALUE IF NOT EXISTS 'CUSTOMER_REPORT_BRANDING_CHANGED'/.test(sql));
  const fsrc = src('reports', 'schedule-formats.ts');
  const psrc = src('reports', 'branding', 'precedence.ts');
  const impure = /Date\.now\(|new Date\(\)|performance\.now|process\.|require\(|import\(|fetch\(|https?:\/\//;
  check('schedule-formats.ts and precedence.ts are pure (no import, clock, environment or URL)', imports(fsrc).length === 0 && imports(psrc).length === 0 && !impure.test(code(fsrc)) && !impure.test(code(psrc)));
  check('security-report.ts still imports only the PDF writer', j(imports(src('security-center', 'security-report.ts'))) === j(['../reports/pdf/pdf']));
  const bsvc = code(src('reports', 'branding', 'customer-report-branding.service.ts'));
  check('the customer branding service never reads TenantBranding or a URL', !/tenantBranding|logoUrl|fetch\(|safe-https|https?:\/\//.test(bsvc));
}

// ── 0.146 (§138): the vulnerability exports scheduled, and a tenant's PDF ────
{
  const V = dist('security-center', 'security-vulnerabilities.service.js');
  const VU = dist('security-center', 'vulnerabilities.js');
  check('the vulnerability exports are the Vulnerabilities page\'s own two reports, schedulable as CSV or JSON',
    j(F.VULN_EXPORT_REPORTS) === j([...V.VULN_REPORTS]) && F.isVulnExport('security-vulnerable-devices') && !F.isVulnExport('security-devices') && !F.isSecurityExport('security-vulnerabilities')
      // 0.251: the two end-of-support exports sit between them and the third-party pair.
      && j(RS.SCHEDULABLE_REPORTS.slice(-6, -4)) === j([...V.VULN_REPORTS]));
  check('they are schedulable under security:view, as that page', RS.REPORT_CAPABILITY['security-vulnerabilities'] === 'security:view' && RS.REPORT_CAPABILITY['security-vulnerable-devices'] === 'security:view');
  for (const [r, f] of [['security-vulnerabilities', 'pdf'], ['security-vulnerable-devices', 'xlsx']]) check(`${r} as ${f} is refused, never swapped`, F.formatFor(r, f).ok === false);
  check('no format asked: CSV', j(F.formatFor('security-vulnerabilities', null)) === j({ ok: true, format: 'csv' }));
  check('each keeps exactly one filter key: kev for the CVE list, state for the device list; findings keep their four',
    j(RS.filterKeysOf('security-vulnerabilities')) === j(['kev']) && j(RS.filterKeysOf('security-vulnerable-devices')) === j(['state'])
      && j(RS.filterKeysOf('security-findings')) === j([...F.FINDINGS_FILTER_KEYS]) && RS.filterKeysOf('security-devices').length === 0 && RS.filterKeysOf('security-summary').length === 0);
  const vp = /"ReportSchedule_vulnerability_params" CHECK \(([\s\S]*?)\n\);/.exec(sql0135)?.[1] ?? '';
  check('0135 CHECKs the CVE list\'s params as kev "only" and nothing else', /"report" <> 'security-vulnerabilities' OR/.test(vp) && /\("params" - ARRAY\['kev'\]\) = '\{\}'::jsonb/.test(vp) && /"params"->'kev' = '"only"'::jsonb/.test(vp));
  check('and the device list\'s as one exposure state, vulnerabilities.ts DEVICE_STATES in order',
    /\("params" - ARRAY\['state'\]\) = '\{\}'::jsonb/.test(vp) && j(quoted(/"params"->>'state' IN \(([^)]*)\)/.exec(vp)?.[1])) === j([...VU.DEVICE_STATES]), vp);
  check('0135 keeps 0124\'s findings params CHECK and touches no existing row', !/ReportSchedule_findings_params|UPDATE "ReportSchedule"|DELETE FROM/.test(sql0135));
  check('the parser refuses an unknown kev or state (400), never widens',
    (() => { try { V.parseVulnQuery({ kev: 'yes' }); return false; } catch (e) { return e.status === 400; } })()
      && (() => { try { V.parseVulnQuery({ state: 'safe' }); return false; } catch (e) { return e.status === 400; } })());
  const svc = code(src('reports', 'report-schedules.service.ts'));
  const del = (svc.match(/\n {2}private async deliver\([\s\S]*?\n {2}\}\n/) ?? [''])[0];
  check('the scheduled vulnerability export is the vulnerability service\'s own export, as the owner, after ownerRefusal, naming the schedule',
    del.includes("this.vulns.export(actor!, report, this.vulnQuery(s), s.format as 'csv' | 'json', { scheduleId: s.id, recipients: confirmed })")
      && del.indexOf('this.ownerRefusal(actor, s)') < del.indexOf('this.vulns.export(') && (svc.match(/this\.vulns\.export\(/g) ?? []).length === 1);
  check('its filter goes through parseVulnQuery (twice: saving and sending)', (svc.match(/parseVulnQuery\(/g) ?? []).length === 2);
  const vsvc = code(src('security-center', 'security-vulnerabilities.service.ts'));
  const vexp = (vsvc.match(/\n {2}async export\([\s\S]*?\n {2}\}\n/) ?? [''])[0];
  check('that export still refuses above EXPORT_MAX_ROWS before it audits, neutralises every cell and names a schedule only through `via`',
    /via\?: \{ scheduleId: string; recipients: number \}/.test(vexp) && (vexp.match(/if \(rows\.length > EXPORT_MAX_ROWS\) throw this\.tooLarge\(\);/g) ?? []).length === 2
      && vexp.lastIndexOf('throw this.tooLarge()') < vexp.indexOf('this.audit.logOrFail(') && /cells\.map\(csvCell\)/.test(vexp)
      && /\.\.\.\(via \? \{ via: 'schedule', scheduleId: via\.scheduleId, recipients: via\.recipients \} : \{\}\)/.test(vexp));
  const m = M.reportMail({ report: 'security-vulnerabilities', business: 'Acme', site: null, days: null, schedule: 'Every Monday', generatedAt: new Date(0), rows: 4, attached: true, format: 'csv' }, 'l');
  check('the mail names the vulnerability export and says the file is attached', /attached as CSV \(4 rows\)/.test(m.text) && /Vulnerabilities/.test(m.subject), m.subject);

  check('a tenant\'s scope line says Tenant, and the organisation\'s is unchanged',
    R.scopeLine({ level: 'tenant', tenant: 'North tenant', customer: null, site: null }) === 'Tenant: North tenant' && R.scopeLine({ level: 'organisation', customer: null, site: null }) === 'All customers');
  const tIn = { ...input({ name: 'Example MSP', logo: null }), level: 'tenant', tenant: 'North tenant', customer: null, devices: [{ ...input({}).devices[0], site: 'Leeds' }] };
  const tr = readPdf(R.renderSecurityReport(tIn));
  const tt = tr.text.join('\n');
  check('a tenant\'s PDF prints Tenant in its footer and lists each device\'s customer · site', tr.ok && tr.text.every((x) => x.includes('Rem0te · Tenant: North tenant')) && tt.includes('Customer · site') && tt.includes('Acme Ltd · Leeds'), tt.slice(-400));
}

// ── 0.152 (§144, sec.vuln-third-party-exports): the third-party exports scheduled ──
{
  const A = dist('security-center', 'vuln-apps.service.js');
  const VA = dist('security-center', 'vuln-apps.js');
  check('the third-party exports are the view\'s own two reports, last in SCHEDULABLE_REPORTS, CSV or JSON',
    j(F.APP_EXPORT_REPORTS) === j([...A.APP_EXPORTS]) && j(RS.SCHEDULABLE_REPORTS.slice(-2)) === j([...A.APP_EXPORTS])
      && F.isAppExport('security-third-party-devices') && !F.isAppExport('security-vulnerable-devices') && !F.isVulnExport('security-third-party'));
  check('schedulable under security:view, as that view', RS.REPORT_CAPABILITY['security-third-party'] === 'security:view' && RS.REPORT_CAPABILITY['security-third-party-devices'] === 'security:view');
  for (const [r, f] of [['security-third-party', 'pdf'], ['security-third-party-devices', 'xlsx']]) check(`${r} as ${f} is refused, never swapped`, F.formatFor(r, f).ok === false);
  check('the products export keeps no filter, the devices export one state', RS.filterKeysOf('security-third-party').length === 0 && j(RS.filterKeysOf('security-third-party-devices')) === j(['state']));
  check('every exported row says possible', A.MATCH_LABEL === 'possible');
  const tp = /"ReportSchedule_third_party_params" CHECK \(([\s\S]*?)\n\);/.exec(sql0140)?.[1] ?? '';
  check('0140 CHECKs the products export\'s params as empty', /"report" <> 'security-third-party' OR "params" = '\{\}'::jsonb/.test(tp), tp);
  check('and the devices export\'s as one state, vuln-apps.ts APP_STATES in order',
    /\("params" - ARRAY\['state'\]\) = '\{\}'::jsonb/.test(tp) && j(quoted(/"params"->>'state' IN \(([^)]*)\)/.exec(tp)?.[1])) === j([...VA.APP_STATES]), tp);
  check('0140 keeps 0135\'s vulnerability params and 0124\'s findings params, and touches no existing schedule',
    !/ReportSchedule_findings_params|ReportSchedule_vulnerability_params|UPDATE "ReportSchedule"|DELETE FROM "ReportSchedule"/.test(sql0140));
  check('the parser refuses an unknown state (400), never widens', (() => { try { A.parseAppsQuery({ state: 'exposed' }); return false; } catch (e) { return e.status === 400; } })());
  const svc = code(src('reports', 'report-schedules.service.ts'));
  const del = (svc.match(/\n {2}private async deliver\([\s\S]*?\n {2}\}\n/) ?? [''])[0];
  check('the scheduled third-party export is the view\'s own export, as the owner, after ownerRefusal, naming the schedule',
    del.includes("this.apps.export(actor!, report, this.appsQuery(s), s.format as 'csv' | 'json', { scheduleId: s.id, recipients: confirmed })")
      && del.indexOf('this.ownerRefusal(actor, s)') < del.indexOf('this.apps.export(') && (svc.match(/this\.apps\.export\(/g) ?? []).length === 1);
  check('its filter goes through parseAppsQuery (twice: saving and sending)', (svc.match(/parseAppsQuery\(/g) ?? []).length === 2);
  const asvc = code(src('security-center', 'vuln-apps.service.ts'));
  const aexp = (asvc.match(/\n {2}async export\([\s\S]*?\n {2}\}\n/) ?? [''])[0];
  check('the export starts in the Center\'s scope(), refuses above EXPORT_MAX_ROWS twice and never slices',
    aexp.indexOf('this.center.scope(actor, q)') > 0 && (aexp.match(/> EXPORT_MAX_ROWS\) throw this\.tooLarge\(\)/g) ?? []).length === 2 && !/rows\.slice\(|q\.page/.test(aexp));
  check('every CSV cell goes through csvCell, and REPORT_EXPORTED is written with logOrFail before the body is built',
    /cells\.map\(csvCell\)/.test(aexp) && aexp.indexOf('this.audit.logOrFail(') > 0 && aexp.indexOf('this.audit.logOrFail(') < aexp.indexOf('JSON.stringify(') && aexp.indexOf('this.audit.logOrFail(') < aexp.indexOf('cells.map(csvCell)'));
  check('every row and the file say possible: MATCH_LABEL first in every CSV row, on every JSON record and the file, with the statement',
    (aexp.match(/\[\s*MATCH_LABEL, /g) ?? []).length === 2 && (aexp.match(/match: MATCH_LABEL/g) ?? []).length >= 4 && /statement: APPS_STATEMENT/.test(aexp));
  const meta = (aexp.match(/meta: \{[\s\S]*?\n {6}\},/) ?? [''])[0];
  check('the audit meta is ids, closed filters and counts: no name, program, product or CVE', !/name|cve|product|vendor|program/i.test(meta), meta);
  check('the mail names both', /'security-third-party': 'Third-party applications: possible CVEs by product'/.test(src('email', 'mail-content.ts')));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-report-exports: ${passed} passed`);
