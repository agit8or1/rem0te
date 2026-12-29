import { A4, PdfDocument, fitText, textWidth, wrapText, type PdfFonts, type PdfImageInput, type PdfPage, type Rgb } from '../reports/pdf/pdf';

/**
 * The Security & Compliance report as a PDF (0.131, sec.reports;
 * docs/security-reports.md): the Center's own figures for one level
 * (organisation, customer or site), laid out on A4 pages.
 *
 * Pure: it imports only the PDF writer (itself pure) and reads no clock,
 * environment, database or file. Everything it prints is handed to it by
 * SecurityReportsService, which reads it through the Center's scope().
 *
 * What it will not do:
 *   - print a number for a level or device without one: "Not enough
 *     evidence" and "No recent snapshot" are printed in words;
 *   - count unknown or stale as passing: the status table prints stale and
 *     unknown on their own rows, and "Pass" is a current pass only;
 *   - claim compliance: the statement says "aligned with" (§116).
 *
 * Branding is the MSP's name and logo, printed in the header and nowhere
 * else. The logo arrives decoded (reports/pdf/logo.ts), never as a URL.
 *
 * 0.135 (sec.reports-customer-branding): on a report about one customer the
 * branding may be that customer's own (`source: 'customer'`, chosen by
 * reports/branding/precedence.ts). Its name and logo take the header, the
 * name labelled "Prepared for", and the MSP's name, when it has one
 * (`preparedBy`), goes in the footer as "Prepared by <MSP>"; the MSP's logo
 * does not appear. An MSP-branded input is drawn exactly as in 0.131, byte
 * for byte.
 *
 * 0.151 (sec.reports-unicode): the caller may hand in the embedded fonts
 * (`PdfFonts`, a type from the writer; the service reads them through
 * reports/pdf/fonts-file.ts). Every measurement and every line then uses
 * them for a string WinAnsi cannot show, so a Cyrillic or Greek name is
 * measured, cut and wrapped as it will be drawn. Without them, and for a
 * report whose text is all WinAnsi, the bytes are 0.131's.
 *
 * 0.156 (sec.vuln-third-party-pdf): an optional section for the third-party
 * possible matches (vuln-apps.ts, 0.148), drawn only when `thirdParty` is
 * handed in, which SecurityReportsService does only while the third-party
 * application feed is switched on. Every product row says "possible", the
 * devices are counted by state with each Unknown reason in words, and
 * nothing in it is added to a status count or read as exposed or "not
 * vulnerable". Without it, the bytes are exactly what they were before 0.156,
 * whoever's branding the report carries.
 */

export const REPORT_TITLE = 'Security & Compliance report';
export const SECURITY_REPORT_VERSION = 1;

export interface ReportRollup {
  score: number | null;
  label: string;
  coverage: number | null;
  confidence: string;
  devices: number;
  scored: number;
  notEnoughEvidence: number;
  noSnapshot: number;
  notApplicable: number;
  excepted: number;
}
/**
 * 0.170 (§160): the two scores' names, the console's (apps/web/lib/score-names.ts).
 * Security Posture and Endpoint Health are separate figures, never combined,
 * and the Endpoint Health score is not the Device health report.
 */
export const SCORE_NAMES = { posture: 'Security Posture', health: 'Endpoint Health' } as const;
export const SCORES_APART = 'Security Posture and Endpoint Health are separate scores, each with its own coverage. They are never added together or averaged into one figure.';

export interface ReportChild { name: string | null; kind: 'customer' | 'site'; devices: number; posture: ReportRollup; health: ReportRollup }
export interface ReportFailingControl { title: string; controlId: string; severity: string; critical: boolean; devices: number; excepted: number }
export interface ReportDevice {
  name: string; customer: string | null; site: string | null; platform: string | null;
  posture: string; health: string; coverage: string; failing: number; snapshotDay: string | null;
}
/** 0.156 (sec.vuln-third-party-pdf): one possible match, by product and version, across the report's devices. */
export interface ReportThirdPartyProduct { names: string; product: string; version: string; devices: number; cves: number; truncated: boolean }
/**
 * 0.156: the third-party section. Counts are devices by state (vuln-apps.ts
 * summariseApps); `unknown` names each reason that has devices, in words.
 */
export interface ReportThirdParty {
  feed: string;
  feedFetchedAt: number | null;
  devices: number;
  possible: number;
  noneFound: number;
  unknownTotal: number;
  unknown: { reason: string; devices: number }[];
  notAssessed: number;
  products: ReportThirdPartyProduct[];
  statement: string;
}
/** What every third-party row says it is. */
export const THIRD_PARTY_MATCH = 'possible';

/**
 * 0.251 (sec.app-lifecycle-exports, §252): the application end-of-support
 * section. Counts are devices by state (app-lifecycle.ts summariseLifecycle),
 * each Unknown reason in words; the rows are the product lines past or near
 * their end (tallyLifecycle), each with its vendor's page, printed in full
 * under the table because a table cell is cut to its column.
 */
export interface ReportAppLifecycleRow { label: string; state: string; endsOn: string; devices: number; source: string }
export interface ReportAppLifecycle {
  /** The day the bundled table was last checked against its sources. */
  tableReviewed: string;
  soonDays: number;
  devices: number;
  ended: number;
  ending: number;
  noneFound: number;
  unknownTotal: number;
  unknown: { reason: string; devices: number }[];
  notAssessed: number;
  rows: ReportAppLifecycleRow[];
  /** "This is lifecycle reporting, not vulnerability management: …" */
  reporting: string;
  statement: string;
}

export interface SecurityReportInput {
  generatedAt: number;
  /** 0.146 (sec.rollup-tenant-views): a Platform Admin's tenant, its customers as children. */
  level: 'organisation' | 'tenant' | 'customer' | 'site';
  /** The tenant's name, on a tenant's report only. */
  tenant?: string | null;
  customer: string | null;
  site: string | null;
  branding: {
    /** Whose branding this is (0.135): the MSP's (the default, as 0.131) or the report's customer's own. */
    source?: 'msp' | 'customer';
    name: string | null;
    logo: { image: PdfImageInput; width: number; height: number } | null;
    /** On a customer-branded report, the MSP's name for the footer ("Prepared by …"). */
    preparedBy?: string | null;
  };
  posture: ReportRollup;
  health: ReportRollup;
  children: ReportChild[];
  counts: { fail: number; pass: number; unknown: number; not_applicable: number; stale: number; excepted: number };
  failingControls: ReportFailingControl[];
  devices: ReportDevice[];
  statement: string;
  versions: { scores: number; rollups: number };
  /** 0.156: the third-party possible matches, only while that feed is on. Absent: no section, and the bytes are 0.155's. */
  thirdParty?: ReportThirdParty | null;
  /** 0.251: application end of support. Absent: no section, and the bytes are 0.250's. */
  appLifecycle?: ReportAppLifecycle | null;
}

const M = 40; // page margin
const W = A4.width - 2 * M;
const FOOT = A4.height - 28;
const BOTTOM = A4.height - 52;
const INK: Rgb = [0.1, 0.12, 0.16];
const MUTED: Rgb = [0.36, 0.39, 0.45];
const RULE: Rgb = [0.8, 0.82, 0.86];
const SHADE: Rgb = [0.94, 0.95, 0.97];
const ACCENT: Rgb = [0.16, 0.33, 0.62];

const pct = (x: number | null) => (x === null ? '—' : `${Math.round(x * 100)}%`);
const iso = (ms: number) => new Date(ms).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function scopeLine(r: Pick<SecurityReportInput, 'level' | 'tenant' | 'customer' | 'site'>): string {
  if (r.level === 'site') return `Site: ${r.site ?? '—'}${r.customer ? ` (customer: ${r.customer})` : ''}`;
  if (r.level === 'customer') return `Customer: ${r.customer ?? '—'}`;
  if (r.level === 'tenant') return `Tenant: ${r.tenant ?? '—'}`;
  return 'All customers';
}

/** A figure in words: a number with its label, or the label alone when there is no number. */
export function figureText(r: Pick<ReportRollup, 'score' | 'label'>): string {
  return r.score === null ? r.label : `${r.score} (${r.label})`;
}

interface Col { head: string; width: number; align?: 'left' | 'right' }

class Layout {
  page!: PdfPage;
  y = 0;
  constructor(private readonly doc: PdfDocument, private readonly running: string) { this.newPage(); }

  get fonts(): PdfFonts | null { return this.doc.fonts; }

  newPage() {
    this.page = this.doc.addPage();
    this.y = M;
    if (this.doc.pages.length > 1) {
      this.page.text(M, this.y + 8, fitText(this.running, W, 8, false, this.fonts), { size: 8, color: MUTED });
      this.page.line(M, this.y + 14, M + W, this.y + 14, RULE);
      this.y += 28;
    }
  }

  need(h: number) { if (this.y + h > BOTTOM) this.newPage(); }

  heading(t: string) {
    this.need(40);
    this.y += 10;
    this.page.text(M, this.y + 12, t, { size: 13, bold: true, color: ACCENT });
    this.y += 20;
  }

  para(t: string, o: { size?: number; color?: Rgb; bold?: boolean } = {}) {
    const size = o.size ?? 9;
    for (const l of wrapText(t, W, size, o.bold ?? false, this.fonts)) {
      this.need(size + 4);
      this.page.text(M, this.y + size, l, { size, color: o.color ?? INK, bold: o.bold });
      this.y += size + 3.5;
    }
    this.y += 3;
  }

  /** A table that continues on the next page with its header repeated. Cells are cut to their column, never wrapped. */
  table(cols: Col[], rows: string[][], size = 8.5) {
    const scale = W / cols.reduce((s, c) => s + c.width, 0);
    const widths = cols.map((c) => c.width * scale);
    const rowH = size + 7;
    // A header may take two lines; anything longer is cut.
    const heads = cols.map((c, i) => {
      const l = wrapText(c.head, widths[i] - 6, size, true, this.fonts);
      return l.length > 2 ? [l[0], fitText(l.slice(1).join(' '), widths[i] - 6, size, true, this.fonts)] : l;
    });
    const headLines = Math.max(...heads.map((l) => l.length));
    const headH = headLines * (size + 2) + 5;
    const head = () => {
      this.page.rect(M, this.y, W, headH, SHADE);
      let x = M;
      cols.forEach((c, i) => {
        heads[i].forEach((t, k) => this.page.text(x + 3, this.y + size + 2.5 + k * (size + 2), t, { size, bold: true, color: INK, align: c.align ?? 'left', width: widths[i] - 6 }));
        x += widths[i];
      });
      this.y += headH;
    };
    this.need(headH + rowH);
    head();
    for (const r of rows) {
      if (this.y + rowH > BOTTOM) { this.newPage(); head(); }
      let x = M;
      cols.forEach((c, i) => {
        this.page.text(x + 3, this.y + size + 2.5, fitText(r[i] ?? '', widths[i] - 6, size, false, this.fonts), { size, color: INK, align: c.align ?? 'left', width: widths[i] - 6 });
        x += widths[i];
      });
      this.y += rowH;
      this.page.line(M, this.y, M + W, this.y, RULE, 0.4);
    }
    this.y += 8;
  }
}

/** The PDF bytes for one report. */
export function renderSecurityReport(r: SecurityReportInput, fonts: PdfFonts | null = null): Buffer {
  const scope = scopeLine(r);
  const doc = new PdfDocument({ title: `${REPORT_TITLE} — ${scope}`, createdAt: r.generatedAt, producer: 'Rem0te', fonts });
  const F = doc.fonts;
  const L = new Layout(doc, `${REPORT_TITLE} · ${scope} · ${iso(r.generatedAt)}`);

  // ── Header: the MSP's (or the customer's own) logo and name, then the title
  const customer = r.branding.source === 'customer';
  let headerH = 0;
  if (r.branding.logo) {
    const { width, height, image } = r.branding.logo;
    const k = Math.min(150 / width, 50 / height, 1);
    const w = width * k, h = height * k;
    L.page.image(doc.addImage(image), M, L.y, w, h);
    headerH = h;
  }
  if (r.branding.name) {
    const name = fitText(r.branding.name, r.branding.logo ? W - 170 : W, 11, true, F);
    const x = r.branding.logo ? M + W - textWidth(name, 11, true, F) : M;
    L.page.text(x, L.y + 14, name, { size: 11, bold: true, color: INK });
    const label = customer ? 'Prepared for' : 'Prepared by';
    L.page.text(r.branding.logo ? M + W - textWidth(label, 8, false, F) : M, L.y + 26, label, { size: 8, color: MUTED });
    headerH = Math.max(headerH, 30);
  }
  if (headerH) { L.y += headerH + 12; L.page.line(M, L.y, M + W, L.y, RULE); L.y += 14; }
  L.page.text(M, L.y + 20, REPORT_TITLE, { size: 20, bold: true, color: INK });
  L.y += 32;
  L.page.text(M, L.y + 12, fitText(scope, W, 12, true, F), { size: 12, bold: true, color: INK });
  L.y += 18;
  L.page.text(M, L.y + 9, `Generated ${iso(r.generatedAt)} from the stored daily snapshots and current findings. ${plural(r.posture.devices + r.posture.notApplicable, 'active device')}.`, { size: 9, color: MUTED });
  L.y += 18;
  L.para(r.statement, { size: 8.5, color: MUTED });

  // ── Summary ────────────────────────────────────────────────────────────────
  L.heading('Summary');
  const sumRow = (label: string, x: ReportRollup, posture: boolean) => [
    label, figureText(x), pct(x.coverage), x.confidence, `${x.scored} of ${x.devices}`, String(x.notEnoughEvidence), String(x.noSnapshot), posture ? String(x.excepted) : '—',
  ];
  L.table([
    { head: 'Score', width: 90 }, { head: 'Figure', width: 120 }, { head: 'Coverage', width: 52, align: 'right' }, { head: 'Confidence', width: 60 },
    { head: 'With a score', width: 60, align: 'right' }, { head: 'Not enough evidence', width: 62, align: 'right' }, { head: 'No recent snapshot', width: 62, align: 'right' }, { head: 'Excepted controls', width: 60, align: 'right' },
  ], [sumRow(SCORE_NAMES.posture, r.posture, true), sumRow(SCORE_NAMES.health, r.health, false)]);
  L.para(SCORES_APART, { size: 8, color: MUTED });
  L.para('A level\'s figure is the mean of its devices that have a number. Devices with Not enough evidence or no recent snapshot are counted apart and never averaged in as 0, and below 50% coverage the level has no number at all.', { size: 8, color: MUTED });
  if (r.posture.notApplicable) L.para(`${plural(r.posture.notApplicable, 'device')} not assessed for Security Posture (security controls are checked on Windows, macOS and Linux).`, { size: 8, color: MUTED });

  // ── Findings by status ─────────────────────────────────────────────────────
  L.heading('Findings by status');
  const c = r.counts;
  L.table([{ head: 'Status', width: 140 }, { head: 'Findings', width: 60, align: 'right' }, { head: 'What it means', width: 315 }], [
    ['Fail', String(c.fail), 'A current finding that failed its check. Includes excepted failures.'],
    ['Excepted (of the failures)', String(c.excepted), 'A failure whose risk was accepted until a date. Never counted as passing.'],
    ['Pass', String(c.pass), 'A current finding that passed. Only a fresh pass is counted here.'],
    ['Unknown', String(c.unknown), 'The device could not report the value. Unknown is never a pass.'],
    ['Stale', String(c.stale), 'Older than its freshness limit. Read as unknown, never as what it said.'],
    ['Not applicable', String(c.not_applicable), 'The control does not apply to that device.'],
  ]);

  // ── Failing controls ───────────────────────────────────────────────────────
  L.heading('Failing controls');
  if (!r.failingControls.length) L.para('No current failing findings in this view.', { color: MUTED });
  else {
    L.table([{ head: 'Control', width: 230 }, { head: 'Severity', width: 60 }, { head: 'Critical', width: 45 }, { head: 'Devices failing', width: 70, align: 'right' }, { head: 'Of them excepted', width: 70, align: 'right' }],
      r.failingControls.map((f) => [f.title, f.severity, f.critical ? 'yes' : 'no', String(f.devices), String(f.excepted)]));
  }

  // ── Children ───────────────────────────────────────────────────────────────
  if (r.children.length) {
    const kind = r.children[0].kind;
    L.heading(kind === 'customer' ? 'By customer' : 'By site');
    L.table([
      { head: kind === 'customer' ? 'Customer' : 'Site', width: 150 }, { head: 'Devices', width: 45, align: 'right' }, { head: SCORE_NAMES.posture, width: 110 },
      { head: 'Coverage', width: 50, align: 'right' }, { head: SCORE_NAMES.health, width: 110 }, { head: 'Coverage', width: 50, align: 'right' },
    ], r.children.map((ch) => [ch.name ?? (kind === 'site' ? 'No site' : 'No customer'), String(ch.devices), figureText(ch.posture), pct(ch.posture.coverage), figureText(ch.health), pct(ch.health.coverage)]));
  }

  // ── Devices ────────────────────────────────────────────────────────────────
  L.heading('Devices');
  if (!r.devices.length) L.para('No active devices in this view.', { color: MUTED });
  else {
    const showWhere = r.level !== 'site';
    L.table([
      // Wide enough that "Not enough evidence" and "No recent snapshot" are never cut.
      { head: 'Device', width: 105 }, ...(showWhere ? [{ head: r.level === 'organisation' || r.level === 'tenant' ? 'Customer · site' : 'Site', width: 90 }] : []),
      { head: 'Platform', width: 75 }, { head: SCORE_NAMES.posture, width: 100 }, { head: SCORE_NAMES.health, width: 100 }, { head: 'Coverage', width: 55, align: 'right' as const },
      { head: 'Failing', width: 38, align: 'right' as const }, { head: 'Snapshot', width: 55 },
    ], r.devices.map((d) => [
      d.name, ...(showWhere ? [r.level === 'organisation' || r.level === 'tenant' ? [d.customer, d.site ?? 'No site'].filter(Boolean).join(' · ') : (d.site ?? 'No site')] : []),
      d.platform ?? '—', d.posture, d.health, d.coverage, String(d.failing), d.snapshotDay ?? 'none',
    ]), 7.5);
  }

  // ── Third-party applications (0.156): possible matches, never exposure ─────
  if (r.thirdParty) thirdPartySection(L, r.thirdParty);

  // ── Application end of support (0.251): lifecycle reporting, never a vulnerability ──
  if (r.appLifecycle) appLifecycleSection(L, r.appLifecycle);

  L.para(`Scores version ${r.versions.scores}, roll-ups version ${r.versions.rollups}, report version ${SECURITY_REPORT_VERSION}. Read only: producing this report changed nothing on any device.`, { size: 7.5, color: MUTED });

  // ── Footers, now that the page count is known ──────────────────────────────
  const total = doc.pages.length;
  doc.pages.forEach((p, i) => {
    p.line(M, FOOT - 10, M + W, FOOT - 10, RULE, 0.4);
    const who = customer ? (r.branding.preparedBy ? `Prepared by ${r.branding.preparedBy} · ` : '') : (r.branding.name ? `${r.branding.name} · ` : '');
    p.text(M, FOOT, fitText(`${who}Rem0te · ${scope}`, W - 80, 7.5, false, F), { size: 7.5, color: MUTED });
    p.text(M, FOOT, `Page ${i + 1} of ${total}`, { size: 7.5, color: MUTED, align: 'right', width: W });
  });
  return doc.toBuffer();
}

/**
 * 0.156 (sec.vuln-third-party-pdf): the third-party section. Devices by state
 * first (Unknown with each reason in words), then one row per possible match
 * with "possible" in its first column. No total is ever printed as "not
 * vulnerable", and a possible match is never called exposed or confirmed.
 */
function thirdPartySection(L: Layout, t: ReportThirdParty) {
  L.heading('Third-party applications: possible matches');
  L.para(t.statement, { size: 8, color: MUTED });
  L.para(`Third-party application feed: ${t.feed}${t.feedFetchedAt === null ? ', never fetched' : `, last fetched ${iso(t.feedFetchedAt)}`}. ${plural(t.devices, 'device')} in this view.`, { size: 8.5 });
  L.table([{ head: 'Devices', width: 150 }, { head: 'Count', width: 50, align: 'right' }, { head: 'What it means', width: 315 }], [
    ['Possible matches', String(t.possible), 'A lead to check. Never counted as exposed.'],
    ['No possible match found', String(t.noneFound), 'Not a statement that nothing is vulnerable.'],
    ['Unknown', String(t.unknownTotal), 'Not decided. Unknown is never "not vulnerable".'],
    ['Not assessed', String(t.notAssessed), 'Installed software is not read on this platform.'],
  ]);
  // Each reason in full, as a paragraph: a table cell is cut to its column, and a reason must never be.
  for (const u of t.unknown) L.para(`Unknown, ${plural(u.devices, 'device')}: ${u.reason}`, { size: 8 });
  L.para('A possible match is a guessed product and version that the NVD lists with a CVE. No possible match found means every program that could be named was looked up and none matched.', { size: 7.5, color: MUTED });
  if (!t.products.length) {
    L.para('No possible match on a device with a decided answer in this view.', { color: MUTED });
    return;
  }
  L.table([
    { head: 'Match', width: 50 }, { head: 'Program names', width: 150 }, { head: 'Product (guessed)', width: 110 }, { head: 'Version', width: 65 },
    { head: 'Devices', width: 45, align: 'right' }, { head: 'Possible CVEs', width: 55, align: 'right' },
  ], t.products.map((p) => [THIRD_PARTY_MATCH, p.names, p.product, p.version, String(p.devices), `${p.cves}${p.truncated ? '+' : ''}`]), 7.5);
  L.para('A "+" means the NVD listed more CVEs than it returned. Possible matches are listed apart from Windows Update and are never added to the counts above.', { size: 7.5, color: MUTED });
}

/**
 * 0.251 (sec.app-lifecycle-exports, §252): the application end-of-support
 * section. The reporting sentence and the table's checked date first, then
 * the devices by state (Unknown with each reason in words, never read as
 * supported), then one row per product line past or near its end, then each
 * vendor page in full. Nothing in it is added to a status count or a score.
 */
function appLifecycleSection(L: Layout, a: ReportAppLifecycle) {
  L.heading('Application end of support');
  L.para(a.reporting, { size: 8.5, bold: true });
  L.para(`Lifecycle table checked ${a.tableReviewed}. ${plural(a.devices, 'device')} in this view. A line ending within ${a.soonDays} days is listed as ending.`, { size: 8.5 });
  L.table([{ head: 'Devices', width: 150 }, { head: 'Count', width: 50, align: 'right' }, { head: 'What it means', width: 315 }], [
    ['Past end of support', String(a.ended), 'A recognised application\'s vendor date has passed.'],
    [`Ending within ${a.soonDays} days`, String(a.ending), 'A recognised application\'s vendor date is near.'],
    ['None found', String(a.noneFound), 'No recognised application is past or near its end. Says nothing of the rest.'],
    ['Unknown', String(a.unknownTotal), 'Not decided. Unknown is never read as supported.'],
    ['Not assessed', String(a.notAssessed), 'The table holds Windows vendor dates only.'],
  ]);
  // Each reason in full, as a paragraph: a table cell is cut to its column, and a reason must never be.
  for (const u of a.unknown) L.para(`Unknown, ${plural(u.devices, 'device')}: ${u.reason}`, { size: 8 });
  if (!a.rows.length) L.para('No recognised application past or near its end of support on a device with a decided answer in this view.', { color: MUTED });
  else {
    L.table([
      { head: 'Product line', width: 170 }, { head: 'State', width: 140 }, { head: 'End of support', width: 95 }, { head: 'Devices', width: 50, align: 'right' },
    ], a.rows.map((x) => [x.label, x.state, x.endsOn, String(x.devices)]), 7.5);
    const seen = new Set<string>();
    for (const x of a.rows) {
      if (seen.has(x.source)) continue;
      seen.add(x.source);
      L.para(`${a.rows.filter((y) => y.source === x.source).map((y) => y.label).join(', ')}: vendor page ${x.source}`, { size: 7.5, color: MUTED });
    }
  }
  L.para(a.statement, { size: 7.5, color: MUTED });
}
