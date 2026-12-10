#!/usr/bin/env node
// Tests for the Security & Compliance report as a PDF (0.131, sec.reports,
// §123), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-reports.mjs
//
// No database and no PDF library: the file is checked with a small reader
// (scripts/lib/pdf-read.mjs; the cross-reference table points at every object, every page
// stream inflates, and the text drawn on the pages is read back from them).
// Covered: the writer (WinAnsi encoding, widths, wrapping, determinism, a
// valid structure), the logo rule (PNG and JPEG by their bytes; SVG, GIF,
// WebP, interlaced, 16-bit, CMYK, damaged and oversized files refused; a
// decompression bomb refused), the report itself (unknown and stale never
// pass, no number printed for a level without one, "aligned with" and never
// "compliant with", branding only in the header and footer, page numbers),
// the modules' purity, and that the schedule and the newest CHECK of the
// schedulable reports (0120, then 0124) agree.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync, readdirSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { readPdf } from './lib/pdf-read.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const src = (...p) => readFileSync(join(here, '..', 'src', ...p), 'utf8');
const P = dist('reports', 'pdf', 'pdf.js');
const L = dist('reports', 'pdf', 'logo.js');
const R = dist('security-center', 'security-report.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

// ── Images made here ────────────────────────────────────────────────────────
function crc(b) { let c = ~0; for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; } return (~c) >>> 0; }
function chunk(t, d, badCrc = false) { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t, 'latin1'), d]); const c = Buffer.alloc(4); c.writeUInt32BE((crc(td) ^ (badCrc ? 1 : 0)) >>> 0); return Buffer.concat([l, td, c]); }
const SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
function png({ w = 4, h = 3, depth = 8, ct = 6, interlace = 0, rows, plte, trns, badCrc = false, idat } = {}) {
  const ih = Buffer.alloc(13); ih.writeUInt32BE(w, 0); ih.writeUInt32BE(h, 4); ih[8] = depth; ih[9] = ct; ih[12] = interlace;
  const ch = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[ct];
  const stride = Math.ceil((w * depth * ch) / 8);
  const raw = rows ?? Buffer.concat(Array.from({ length: h }, (_, y) => Buffer.concat([Buffer.from([0]), Buffer.from(Array.from({ length: stride }, (_, x) => (x * 37 + y * 11) & 0xff))])));
  return Buffer.concat([SIG, chunk('IHDR', ih), ...(plte ? [chunk('PLTE', plte)] : []), ...(trns ? [chunk('tRNS', trns)] : []), chunk('IDAT', idat ?? deflateSync(raw), badCrc), chunk('IEND', Buffer.alloc(0))]);
}
function jpeg({ w = 40, h = 20, comps = 3, sof = 0xc0, precision = 8 } = {}) {
  const app0 = Buffer.from([0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
  const sofSeg = Buffer.alloc(2 + 8 + comps * 3);
  sofSeg[0] = 0xff; sofSeg[1] = sof; sofSeg.writeUInt16BE(8 + comps * 3, 2); sofSeg[4] = precision; sofSeg.writeUInt16BE(h, 5); sofSeg.writeUInt16BE(w, 7); sofSeg[9] = comps;
  return Buffer.concat([Buffer.from([0xff, 0xd8]), app0, sofSeg, Buffer.from([0xff, 0xda, 0x00, 0x02, 0x00, 0xff, 0xd9])]);
}

// ── The writer ──────────────────────────────────────────────────────────────
{
  check('WinAnsi: ASCII and Latin-1 as themselves', j(P.winAnsi('Aé ÿ')) === j([0x41, 0xe9, 0x20, 0xff]));
  check('WinAnsi: Windows-1252 punctuation mapped (’ – • €)', j(P.winAnsi('’–•€')) === j([0x92, 0x96, 0x95, 0x80]));
  check('WinAnsi: anything else is "?", never dropped', j(P.winAnsi('日本')) === j([0x3f, 0x3f]));
  check('WinAnsi: line breaks, tabs and controls are spaces', j(P.winAnsi('a\nb\tc\u0007')) === j([0x61, 0x20, 0x62, 0x20, 0x63, 0x20]));
  check('Helvetica widths: "Hello" at 10 pt', Math.abs(P.textWidth('Hello', 10) - 22.78) < 0.001, String(P.textWidth('Hello', 10)));
  check('Helvetica-Bold is wider', P.textWidth('Security', 10, true) > P.textWidth('Security', 10));
  const lines = P.wrapText('The quick brown fox jumps over the lazy dog again and again, and a Supercalifragilisticexpialidocious word.', 80, 9);
  check('wrapping keeps every line inside its width', lines.length > 3 && lines.every((l) => P.textWidth(l, 9) <= 80), j(lines));
  check('wrapping keeps every word, in order', lines.join(' ').replace(/\s+/g, '') === 'The quick brown fox jumps over the lazy dog again and again, and a Supercalifragilisticexpialidocious word.'.replace(/\s+/g, ''));
  const cut = P.fitText('A very long device name that does not fit', 60, 8);
  check('fitText cuts with an ellipsis', cut.endsWith('…') && P.textWidth(cut, 8) <= 60, cut);
  check('fitText leaves a short string alone', P.fitText('PC-1', 60, 8) === 'PC-1');

  const doc = new P.PdfDocument({ title: 'Zoë’s report', createdAt: Date.UTC(2026, 11, 5, 9, 30) });
  const p = doc.addPage();
  p.text(40, 60, 'Hello (world) \\ back');
  p.rect(40, 70, 100, 10, [0.9, 0.9, 0.9]);
  p.line(40, 90, 200, 90);
  const pdf = doc.toBuffer();
  const r = readPdf(pdf);
  check('a valid file: header, xref offsets, trailer, streams', r.ok && r.pages === 1, j(r.why));
  check('parentheses and backslashes survive as text (hex strings)', r.text[0] === 'Hello (world) \\ back', j(r.text));
  check('the title is a UTF-16 text string', pdf.toString('latin1').includes('/Title <FEFF005A006F00EB'));
  check('the creation date is the one passed in (no clock)', pdf.toString('latin1').includes('/CreationDate (D:20261205093000Z)'));
}

// ── The logo rule ───────────────────────────────────────────────────────────
{
  const rgba = L.decodeLogo(png({ ct: 6, rows: Buffer.concat(Array.from({ length: 3 }, () => Buffer.from([0, ...Array.from({ length: 4 }, (_, x) => [10, 20, 30, x === 0 ? 0 : 255]).flat()]))) }));
  check('PNG RGBA: decoded, with an alpha mask when it has transparency', rgba.ok && rgba.type === 'image/png' && rgba.width === 4 && rgba.image.kind === 'pixels' && rgba.image.pixels.length === 36 && rgba.image.alpha?.length === 12 && rgba.image.alpha[0] === 0, j(rgba.ok ? { w: rgba.width } : rgba));
  const opaque = L.decodeLogo(png({ ct: 2 }));
  check('PNG RGB: no mask', opaque.ok && opaque.image.alpha === null && opaque.image.colorSpace === 'DeviceRGB');
  const grey = L.decodeLogo(png({ ct: 0 }));
  check('PNG greyscale', grey.ok && grey.image.colorSpace === 'DeviceGray' && grey.image.pixels.length === 12);
  // Every PNG row filter: Sub, Up, Average and Paeth over a known image.
  const w = 3, h = 2, bpp = 3;
  const img = [[1, 2, 3, 10, 20, 30, 100, 110, 120], [4, 5, 6, 40, 50, 60, 200, 210, 220]];
  const paeth = (a, b, c) => { const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c); return pa <= pb && pa <= pc ? a : pb <= pc ? b : c; };
  for (const f of [1, 2, 3, 4]) {
    const rows = img.map((row, y) => Buffer.from([f, ...row.map((v, x) => {
      const a = x >= bpp ? row[x - bpp] : 0, b = y ? img[y - 1][x] : 0, c = x >= bpp && y ? img[y - 1][x - bpp] : 0;
      return (v - (f === 1 ? a : f === 2 ? b : f === 3 ? (a + b) >> 1 : paeth(a, b, c)) + 256) & 0xff;
    })]));
    const d = L.decodeLogo(png({ w, h, ct: 2, rows: Buffer.concat(rows) }));
    check(`PNG row filter ${f} is undone`, d.ok && j([...d.image.pixels]) === j(img.flat()), d.ok ? j([...d.image.pixels]) : d.code);
  }
  const pal = L.decodeLogo(png({ w: 8, h: 1, ct: 3, depth: 1, rows: Buffer.from([0, 0b10100000]), plte: Buffer.from([0, 0, 0, 255, 255, 255]), trns: Buffer.from([0]) }));
  check('palette PNG (1 bit) with transparency', pal.ok && pal.image.pixels[0] === 255 && pal.image.pixels[3] === 0 && pal.image.alpha?.[1] === 0 && pal.image.alpha?.[0] === 255, pal.ok ? '' : pal.code);
  const jp = L.decodeLogo(jpeg());
  check('JPEG baseline: frame size read, data kept as it is (DCTDecode)', jp.ok && jp.type === 'image/jpeg' && jp.width === 40 && jp.height === 20 && jp.image.kind === 'jpeg' && jp.image.colorSpace === 'DeviceRGB');
  check('JPEG progressive and greyscale accepted', L.decodeLogo(jpeg({ sof: 0xc2, comps: 1 })).ok && L.decodeLogo(jpeg({ sof: 0xc2, comps: 1 })).image.colorSpace === 'DeviceGray');
  const refused = (name, b, code) => { const d = L.decodeLogo(b); check(`refused: ${name}`, !d.ok && d.code === code, d.ok ? 'accepted' : d.code); };
  refused('SVG', Buffer.from('<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'), 'LOGO_NOT_AN_IMAGE');
  refused('SVG named and declared as PNG (the bytes decide)', Buffer.from('<svg onload="x"/>'), 'LOGO_NOT_AN_IMAGE');
  refused('GIF', Buffer.from('GIF89a\x01\x00\x01\x00\x00\x00\x00;', 'latin1'), 'LOGO_NOT_AN_IMAGE');
  refused('WebP', Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(4), Buffer.from('WEBPVP8 ')]), 'LOGO_NOT_AN_IMAGE');
  refused('HTML', Buffer.from('<html><body>hi</body></html>'), 'LOGO_NOT_AN_IMAGE');
  refused('an empty file', Buffer.alloc(0), 'LOGO_EMPTY');
  refused('a file over 256 KB', Buffer.concat([SIG, Buffer.alloc(L.LOGO_MAX_BYTES)]), 'LOGO_TOO_LARGE');
  refused('an interlaced PNG', png({ interlace: 1 }), 'LOGO_UNSUPPORTED');
  refused('a 16-bit PNG', png({ depth: 16, ct: 2, rows: Buffer.alloc(3 * (1 + 4 * 6)) }), 'LOGO_UNSUPPORTED');
  refused('a PNG with a bad checksum', png({ badCrc: true }), 'LOGO_UNREADABLE');
  refused('a PNG over 2000 pixels a side', png({ w: 2001, h: 1, ct: 0, rows: Buffer.alloc(2002) }), 'LOGO_TOO_LARGE');
  refused('a PNG whose pixels inflate to more than its size says (a bomb)', png({ w: 4, h: 3, ct: 0, idat: deflateSync(Buffer.alloc(5_000_000)) }), 'LOGO_UNREADABLE');
  refused('a PNG whose pixels are short', png({ w: 4, h: 3, ct: 0, idat: deflateSync(Buffer.alloc(5)) }), 'LOGO_UNREADABLE');
  refused('a PNG with an unknown row filter', png({ w: 1, h: 1, ct: 0, rows: Buffer.from([9, 0]) }), 'LOGO_UNREADABLE');
  refused('a palette PNG with no palette', png({ ct: 3, depth: 8 }), 'LOGO_UNREADABLE');
  refused('a CMYK JPEG', jpeg({ comps: 4 }), 'LOGO_UNSUPPORTED');
  refused('a 12-bit JPEG', jpeg({ precision: 12 }), 'LOGO_UNSUPPORTED');
  refused('a lossless JPEG', jpeg({ sof: 0xc3 }), 'LOGO_UNSUPPORTED');
  refused('a JPEG with no frame header', Buffer.from([0xff, 0xd8, 0xff, 0xd9]), 'LOGO_UNREADABLE');
  check('sniffLogo looks at bytes only', L.sniffLogo(png()) === 'image/png' && L.sniffLogo(jpeg()) === 'image/jpeg' && L.sniffLogo(Buffer.from('logo.png')) === null);
  check('exactly two types, and the limits 0120 holds', j(L.LOGO_TYPES) === j(['image/png', 'image/jpeg']) && L.LOGO_MAX_BYTES === 262_144 && L.LOGO_MAX_SIDE === 2000);
}

// ── The report ──────────────────────────────────────────────────────────────
const roll = (score, label, o = {}) => ({ score, label, coverage: score === null ? 0.3 : 0.85, confidence: 'high', devices: 4, scored: score === null ? 0 : 3, notEnoughEvidence: 1, noSnapshot: 0, notApplicable: 0, excepted: 0, ...o });
const input = (o = {}) => ({
  generatedAt: Date.UTC(2026, 11, 5, 9, 30), level: 'customer', customer: 'Acme Ltd', site: null,
  branding: { name: null, logo: null },
  posture: roll(78, 'Good', { excepted: 2 }), health: roll(null, 'Not enough evidence'),
  children: [{ name: 'North', kind: 'site', devices: 2, posture: roll(80, 'Good'), health: roll(null, 'Not enough evidence') }],
  counts: { fail: 7, pass: 120, unknown: 4, not_applicable: 3, stale: 5, excepted: 2 },
  failingControls: [{ title: 'BitLocker protects the system drive', controlId: 'win.bitlocker', severity: 'critical', critical: true, devices: 2, excepted: 0 }],
  devices: [{ name: 'PC-1', customer: 'Acme Ltd', site: 'North', platform: 'Windows 11 Pro', posture: '78', health: 'Not enough evidence', coverage: '85% / 30%', failing: 3, snapshotDay: '2026-12-05' }],
  statement: 'Where a control is mapped to a framework it is aligned with that framework\'s guidance; this is not a certification or an audit opinion.',
  versions: { scores: 1, rollups: 1 }, ...o,
});
{
  const a = R.renderSecurityReport(input());
  const b = R.renderSecurityReport(input());
  check('the same input gives the same bytes (no clock, no randomness)', a.equals(b));
  const r = readPdf(a);
  const text = r.text.join('\n');
  check('a valid PDF', r.ok && r.pages >= 1, j(r.why));
  check('the title, the scope and the generation time', text.includes(R.REPORT_TITLE) && text.includes('Customer: Acme Ltd') && text.includes('Generated 2026-12-05 09:30 UTC'));
  check('the statement says "aligned with", and nothing says "compliant with"', text.includes('aligned with') && !/compliant\s+with/i.test(text));
  check('a level without a number prints its words, never a number', text.includes('Not enough evidence') && !/Endpoint Health\n\d/.test(text));
  check('a figure with a number prints it with its band', text.includes('78 (Good)'));
  check('unknown and stale are counted on their own rows, apart from pass', /Unknown\n4\n/.test(text) && /Stale\n5\n/.test(text) && /Pass\n120\n/.test(text) && text.includes('Unknown is never a pass.') && text.includes('never as what it said'));
  check('excepted failures are counted under fail and never as passing', /Excepted \(of the failures\)\n2\n/.test(text) && text.includes('Never counted as passing.'));
  check('failing controls and devices listed', text.includes('BitLocker protects the system drive') && text.includes('PC-1'));
  check('no branding set: no "Prepared by" and no image', !text.includes('Prepared by') && r.images.length === 0);
  check('page numbers', text.includes(`Page 1 of ${r.pages}`));

  const logo = L.decodeLogo(png({ ct: 6, w: 4, h: 3 }));
  const br = R.renderSecurityReport(input({ branding: { name: 'Example MSP Ltd', logo: { image: logo.image, width: logo.width, height: logo.height } } }));
  const rb = readPdf(br);
  const tb = rb.text.join('\n');
  check('branded: the MSP name with "Prepared by", and the logo as an image with its mask', rb.ok && tb.includes('Example MSP Ltd') && tb.includes('Prepared by')
    && rb.images.length === 2 && rb.images.some((i) => /\/SMask \d+ 0 R/.test(i.dict)) && rb.images.some((i) => /\/ColorSpace \/DeviceGray/.test(i.dict)), j(rb.images.map((i) => i.dict)));
  const jl = L.decodeLogo(jpeg());
  const rj = readPdf(R.renderSecurityReport(input({ branding: { name: null, logo: { image: jl.image, width: jl.width, height: jl.height } } })));
  check('a JPEG logo goes in as DCTDecode, unchanged', rj.ok && rj.images.length === 1 && /\/Filter \/DCTDecode/.test(rj.images[0].dict) && rj.images[0].data.equals(jpeg()));

  const many = Array.from({ length: 150 }, (_, i) => ({ ...input().devices[0], name: `PC-${i}` }));
  const rm = readPdf(R.renderSecurityReport(input({ level: 'organisation', customer: null, devices: many })));
  const tm = rm.text.join('\n');
  check('a long device list continues over pages, every device printed, header repeated', rm.ok && rm.pages >= 3 && many.every((d) => tm.includes(`${d.name}\n`)) && (tm.match(/Security Posture/g) ?? []).length >= rm.pages, `${rm.pages} pages`);
  check('every page has its number and the scope', rm.text.every((t, i) => t.includes(`Page ${i + 1} of ${rm.pages}`) && t.includes('All customers')));
  check('a site report names the site and its customer', R.scopeLine({ level: 'site', customer: 'Acme', site: 'North' }) === 'Site: North (customer: Acme)');
  check('figureText: a number with its band, or the words alone', R.figureText({ score: 61, label: 'Needs attention' }) === '61 (Needs attention)' && R.figureText({ score: null, label: 'Not enough evidence' }) === 'Not enough evidence');
  const empty = readPdf(R.renderSecurityReport(input({ devices: [], failingControls: [], children: [] })));
  check('an empty view says so in words', empty.ok && empty.text.join('\n').includes('No active devices in this view.') && empty.text.join('\n').includes('No current failing findings in this view.'));
}

// ── Purity ──────────────────────────────────────────────────────────────────
{
  const imports = (f) => [...f.matchAll(/^import\b[^;]*from '([^']+)';/gm)].map((m) => m[1]);
  const clock = /Date\.now\(|new Date\(\)|performance\.now|process\.|require\(|import\(|fetch\(|https?:\/\//;
  const code = (s) => s.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  const pdf = src('reports', 'pdf', 'pdf.ts'), logo = src('reports', 'pdf', 'logo.ts'), rep = src('security-center', 'security-report.ts');
  check('pdf.ts imports only node:zlib and ./truetype (0.151) and reads no clock, environment or URL', j(imports(pdf)) === j(['node:zlib', './truetype']) && !clock.test(code(pdf)), j(imports(pdf)));
  check('logo.ts imports only node:zlib and a type from ./pdf', j(imports(logo)) === j(['node:zlib', './pdf']) && /^import type \{ PdfImageInput \} from '\.\/pdf';$/m.test(logo) && !clock.test(code(logo)), j(imports(logo)));
  check('security-report.ts imports only the PDF writer', j(imports(rep)) === j(['../reports/pdf/pdf']) && !clock.test(code(rep)), j(imports(rep)));
  check('no font file, no CDN, no browser', !/\.ttf|\.otf|\.woff|puppeteer|playwright|chromium|cdn/i.test(code(pdf + logo + rep)));
}

// ── The schedule and 0120 agree ─────────────────────────────────────────────
{
  const RS = dist('reports', 'report-schedules.service.js');
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0120_security_reports', 'migration.sql'), 'utf8');
  // The CHECK as the newest migration that re-makes it states it (0120 added security-summary; 0124, 0.135, the Center's two exports).
  const migDir = join(here, '..', 'prisma', 'migrations');
  const latest = readdirSync(migDir).sort().map((d) => { try { return readFileSync(join(migDir, d, 'migration.sql'), 'utf8'); } catch { return ''; } }).filter((x) => /"ReportSchedule_report" CHECK/.test(x)).pop() ?? '';
  const listed = /"ReportSchedule_report" CHECK \("report" IN \(([^)]*)\)\)/.exec(latest)?.[1]?.match(/'[^']+'/g)?.map((x) => x.slice(1, -1)) ?? [];
  check('the security report is schedulable, under security:view', RS.SCHEDULABLE_REPORTS.includes('security-summary') && RS.REPORT_CAPABILITY['security-summary'] === 'security:view');
  check('the newest ReportSchedule_report CHECK names exactly the schedulable reports, in order', j(listed) === j([...RS.SCHEDULABLE_REPORTS]), j(listed));
  check('0120 holds the logo limits and types', /octet_length\("logo"\) BETWEEN 1 AND 262144/.test(sql) && /"logoType" IN \('image\/png', 'image\/jpeg'\)/.test(sql) && /"logoWidth" BETWEEN 1 AND 2000 AND "logoHeight" BETWEEN 1 AND 2000/.test(sql));
  check('0120: one branding row, never deleted', /CHECK \("id" = 'global'\)/.test(sql) && /BEFORE DELETE ON "ReportBranding"/.test(sql));
  const C = dist('security-center', 'security-compliance.service.js');
  check('a PDF lists at most PDF_MAX_DEVICES devices', C.PDF_MAX_DEVICES === 2000);
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-reports: ${passed} passed`);
