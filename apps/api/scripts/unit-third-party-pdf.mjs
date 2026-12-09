#!/usr/bin/env node
/**
 * Unit proof of 0.156 (sec.vuln-third-party-pdf, §148): the Security &
 * Compliance PDF's third-party section. Against the compiled code, with
 * in-memory stand-ins; no database, no network.
 *
 *   - renderSecurityReport: with `thirdParty` absent or null the bytes are the
 *     same (the 0.155 report, MSP or customer branded: no section at all);
 *   - with it: the heading, the statement, the feed line, the devices by
 *     state with each Unknown reason in words, and one row per possible
 *     match whose first column says "possible"; a "+" on a truncated CVE
 *     count; nothing called exposed, confirmed or "not vulnerable";
 *   - the same input gives the same bytes;
 *   - VulnAppsService.reportSection: null with the feed off, before the
 *     scope is read; above PDF_MAX_DEVICES or PDF_MAX_THIRD_PARTY_PRODUCTS
 *     refused (EXPORT_TOO_LARGE), never cut;
 *   - SecurityReportsService: the audit meta gains exactly `thirdParty` and
 *     `thirdPartyRows`.
 *
 *   cd apps/api && npx nest build && node scripts/unit-third-party-pdf.mjs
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
const src = (...p) => readFileSync(join(here, '..', 'src', ...p), 'utf8');
const R = dist('security-center', 'security-report.js');
const { VulnAppsService, PDF_MAX_THIRD_PARTY_PRODUCTS } = dist('security-center', 'vuln-apps.service.js');
const { PDF_MAX_DEVICES } = dist('security-center', 'security-compliance.service.js');

let pass = 0, fail = 0;
const check = (name, ok, detail = '') => { if (ok) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${name}${detail ? `\n      ${detail}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const j = (x) => JSON.stringify(x);

const roll = (score, label) => ({ score, label, coverage: 0.85, confidence: 'high', devices: 4, scored: 3, notEnoughEvidence: 1, noSnapshot: 0, notApplicable: 0, excepted: 0 });
const input = (o = {}) => ({
  generatedAt: Date.UTC(2026, 11, 5, 9, 30), level: 'customer', customer: 'Acme Ltd', site: null, branding: { name: 'Example MSP', logo: null },
  posture: roll(78, 'Good'), health: roll(null, 'Not enough evidence'), children: [], counts: { fail: 7, pass: 120, unknown: 4, not_applicable: 3, stale: 5, excepted: 2 },
  failingControls: [], devices: [{ name: 'PC-1', customer: 'Acme Ltd', site: 'North', platform: 'Windows 11 Pro', posture: '78', health: 'Not enough evidence', coverage: '85%', failing: 3, snapshotDay: '2026-12-05' }],
  statement: 'Where a control is mapped to a framework it is aligned with that framework\'s guidance.', versions: { scores: 1, rollups: 1 }, ...o,
});
const tp = (o = {}) => ({
  feed: 'Fresh', feedFetchedAt: Date.UTC(2026, 11, 5, 3, 0), devices: 6, possible: 2, noneFound: 1, unknownTotal: 2, notAssessed: 1,
  unknown: [{ reason: 'The inventory is older than 36 hours', devices: 1 }, { reason: 'No software inventory yet', devices: 1 }],
  products: [
    { names: 'Mozilla Firefox (x64 en-US)', product: 'firefox', version: '115.0.2', devices: 2, cves: 3, truncated: false },
    { names: 'OpenSSL 1.1.1', product: 'openssl', version: '1.1.1', devices: 1, cves: 50, truncated: true },
  ],
  statement: 'Possible matches only: a guessed product and version listed by the NVD. Not a confirmed vulnerability.', ...o,
});

section('No third-party data: no section, and the bytes are 0.155\'s');
for (const branding of [{ name: 'Example MSP', logo: null }, { source: 'customer', name: 'Acme Ltd', logo: null, preparedBy: 'Example MSP' }]) {
  const kind = branding.source === 'customer' ? 'customer-branded' : 'MSP-branded';
  const a = R.renderSecurityReport(input({ branding }));
  const b = R.renderSecurityReport(input({ branding, thirdParty: null }));
  const c = R.renderSecurityReport(input({ branding, thirdParty: undefined }));
  check(`${kind}: absent, null and undefined give the same bytes`, a.equals(b) && a.equals(c));
  const r = readPdf(a);
  check(`${kind}: a valid PDF with no third-party heading, statement or "possible"`, r.ok && !/Third-party|possible match/i.test(r.text.join('\n')), j(r.why));
}

section('With the section: possible, never exposed, Unknown in words');
{
  const a = R.renderSecurityReport(input({ thirdParty: tp() }));
  check('the same input gives the same bytes', a.equals(R.renderSecurityReport(input({ thirdParty: tp() }))));
  const r = readPdf(a);
  const text = r.text.join('\n');
  const flat = text.replace(/\n/g, ' ');
  check('a valid PDF', r.ok, j(r.why));
  check('the heading and the statement', text.includes('Third-party applications: possible matches') && text.includes('Not a confirmed vulnerability.'));
  check('the feed and when it was fetched', text.includes('Third-party application feed: Fresh, last fetched 2026-12-05 03:00 UTC') && text.includes('6 devices in this view.'), text.slice(text.indexOf('Third-party application feed'), text.indexOf('Third-party application feed') + 120));
  check('devices by state, counted', /Possible matches\n2\n/.test(text) && /No possible match found\n1\n/.test(text) && /Unknown\n2\n/.test(text) && /Not assessed\n1\n/.test(text));
  check('each Unknown reason in words, in full (never a cut cell), with its count', text.includes('Unknown, 1 device: The inventory is older than 36 hours') && text.includes('Unknown, 1 device: No software inventory yet'));
  check('Unknown is never "not vulnerable", and none found is not "nothing vulnerable"', text.includes('Unknown is never "not vulnerable".') && text.includes('Not a statement that nothing is vulnerable.') && flat.includes('every program that could be named was looked up'));
  check('every product row says "possible" first', /possible\nMozilla Firefox \(x64 en-US\)\nfirefox\n115\.0\.2\n2\n3\n/.test(text) && /possible\nOpenSSL 1\.1\.1\nopenssl\n1\.1\.1\n1\n50\+\n/.test(text));
  check('a truncated CVE count carries "+", explained', text.includes('A "+" means the NVD listed more CVEs than it returned.'));
  const claims = flat.replace('Never counted as exposed.', '').replace('Not a confirmed vulnerability.', '');
  check('never "exposed" or "confirmed" as a claim about a match (only in "never counted as exposed" and "not a confirmed vulnerability")', !/exposed|confirmed/i.test(claims), claims.match(/.{0,40}(exposed|confirmed).{0,40}/gi)?.join(' | '));
  check('the main counts are unchanged by the section', /Pass\n120\n/.test(text) && /Unknown\n4\n/.test(text));
  check('it is drawn after the device list, before the versions line', text.indexOf('PC-1') < text.indexOf('Third-party applications') && text.indexOf('Third-party applications') < text.indexOf('Scores version'));
  const none = readPdf(R.renderSecurityReport(input({ thirdParty: tp({ possible: 0, products: [] }) }))).text.join('\n');
  check('no possible match: one line in words, no table', none.includes('No possible match on a device with a decided answer in this view.') && !/\nMatch\nProgram names/.test(none));
  const never = readPdf(R.renderSecurityReport(input({ thirdParty: tp({ feedFetchedAt: null, feed: 'Never fetched' }) }))).text.join('\n');
  check('a feed never fetched says so', never.includes(', never fetched.'));
  const many = Array.from({ length: 120 }, (_, i) => ({ names: `App ${i}`, product: `app${i}`, version: '1.0', devices: 1, cves: 1, truncated: false }));
  const rm = readPdf(R.renderSecurityReport(input({ thirdParty: tp({ products: many }) })));
  check('a long section continues over pages, every row printed', rm.ok && rm.pages >= 2 && many.every((p) => rm.text.join('\n').includes(`possible\nApp ${p.names.slice(4)}\n`)), `${rm.pages} pages`);
  check('THIRD_PARTY_MATCH is the word "possible"', R.THIRD_PARTY_MATCH === 'possible');
}

section('reportSection: off is no section; over the bound refused, never cut');
{
  const view = (enabled) => [{ feed: 'apps', enabled, state: 'fresh', stateLabel: 'Fresh', lastSuccessAt: '2026-12-05T03:00:00.000Z', ageHours: 6, lastResult: 'OK' }];
  const self = (o) => {
    const calls = [];
    const s = {
      calls,
      feeds: { views: async () => { calls.push('views'); return view(o.enabled); } },
      center: { scope: async () => { calls.push('scope'); return { where: { customerId: 'biz-a' } }; } },
      prisma: { endpoint: { findMany: async (q) => { calls.push(['findMany', q.take]); return Array.from({ length: o.devices ?? 2 }, (_, i) => ({ id: `ep-${i}` })); } } },
      assess: async (devs) => { calls.push('assess'); return o.xs ?? devs.map(() => ({ state: 'none_found', reason: null, matches: [] })); },
    };
    s.feedOf = VulnAppsService.prototype.feedOf.bind(s);
    return s;
  };
  const run = async (o) => { const s = self(o); let out, err = null; try { out = await VulnAppsService.prototype.reportSection.call(s, { userId: 'u' }, {}, Date.UTC(2026, 11, 5, 9)); } catch (e) { err = e?.response?.code ?? String(e); } return { out, err, calls: s.calls }; };
  let r = await run({ enabled: false });
  check('the feed off: null, and the scope is never read', r.out === null && r.err === null && j(r.calls) === '["views"]', j(r.calls));
  r = await run({ enabled: true, devices: PDF_MAX_DEVICES + 1 });
  check(`more than ${PDF_MAX_DEVICES} devices: EXPORT_TOO_LARGE, asked for one more than the bound`, r.err === 'EXPORT_TOO_LARGE' && r.calls.some((c) => Array.isArray(c) && c[1] === PDF_MAX_DEVICES + 1) && !r.calls.includes('assess'), j(r.calls));
  const match = (i) => ({ vendor: 'v', product: `p${i}`, version: '1', key: `v:p${i}:1`, names: [`P ${i}`], cves: ['CVE-2024-0001'], truncated: false });
  const xsOf = (n) => [{ state: 'possible', reason: null, matches: Array.from({ length: n }, (_, i) => match(i)) }];
  r = await run({ enabled: true, xs: xsOf(PDF_MAX_THIRD_PARTY_PRODUCTS + 1) });
  check(`more than ${PDF_MAX_THIRD_PARTY_PRODUCTS} possible matches: EXPORT_TOO_LARGE, never cut`, r.err === 'EXPORT_TOO_LARGE', String(r.err));
  r = await run({ enabled: true, xs: xsOf(PDF_MAX_THIRD_PARTY_PRODUCTS) });
  check(`exactly ${PDF_MAX_THIRD_PARTY_PRODUCTS}: every one of them`, r.err === null && r.out.products.length === PDF_MAX_THIRD_PARTY_PRODUCTS, String(r.err));
  r = await run({ enabled: true, xs: [{ state: 'possible', reason: null, matches: [match(1)] }, { state: 'unknown', reason: 'stale_inventory', matches: [] }, { state: 'not_assessed', reason: null, matches: [] }] });
  check('the counts and the Unknown reasons in words, the feed\'s label and time', r.out?.possible === 1 && r.out.unknownTotal === 1 && r.out.notAssessed === 1 && r.out.unknown.length === 1 && /[a-z] [a-z]/.test(r.out.unknown[0].reason) && r.out.feed === 'Fresh' && r.out.feedFetchedAt === Date.parse('2026-12-05T03:00:00.000Z'), j(r.out));
  check('the scope is the Center\'s scope(), before anything is read', j(r.calls.slice(0, 2)) === '["views","scope"]', j(r.calls));
}

section('The download: the same scope and audit; the meta gains a flag and a count');
{
  const svc = src('security-center', 'security-reports.service.ts');
  check('reportSection is asked once, after reportData and before the render', (svc.match(/this\.apps\.reportSection\(/g) ?? []).length === 1 && svc.indexOf('reportData(') < svc.indexOf('this.apps.reportSection(') && svc.indexOf('this.apps.reportSection(') < svc.indexOf('renderSecurityReport('));
  check('the meta adds only thirdParty (a flag) and thirdPartyRows (a count)', /thirdParty: !!thirdParty, thirdPartyRows: thirdParty \? thirdParty\.products\.length : 0,/.test(svc));
  check('the section is passed only when there is one', /\.\.\.\(thirdParty \? \{ thirdParty \} : \{\}\)/.test(svc));
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);
