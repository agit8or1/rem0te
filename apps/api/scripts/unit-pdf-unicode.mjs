#!/usr/bin/env node
// Tests for the Unicode font in PDF reports (0.151, sec.reports-unicode,
// §143), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-pdf-unicode.mjs
//
// No database, no PDF library and no font library. Covered:
//   - the TrueType reader (truetype.ts): the committed DejaVu files parse,
//     names, cmap lookups (BMP and beyond), advances, and refusals (CFF,
//     a short file, a table outside the file, no Unicode cmap);
//   - the subsetter: .notdef and every component of a composite glyph kept,
//     each kept glyph byte-for-byte the original at its original id, every
//     other glyph empty, valid table checksums and checkSumAdjustment,
//     deterministic, and far smaller than the font;
//   - the writer (pdf.ts): text WinAnsi can show is drawn in Helvetica and
//     the file is byte-identical with and without the fonts (0.131's bytes);
//     Cyrillic, Greek and an astral character drawn in the embedded font
//     read back through the ToUnicode map (scripts/lib/pdf-read.mjs) as
//     themselves; a character the font lacks reads back as U+FFFD, one per
//     character, never dropped; widths are the /W array's; fitting and
//     wrapping measure with the font that will draw;
//   - the report (security-report.ts): a Latin report is byte-identical
//     with and without the fonts; Cyrillic and Greek customer, site,
//     device and branding names read back, regular and bold; without the
//     fonts they are "?" (0.131);
//   - where the font comes from: the committed files and their licence
//     (the SHA-256 the LICENSE names), nest-cli.json copying them into dist,
//     fonts-file.ts the only module naming a font file, reading only beside
//     itself, never a system font directory; the modules' imports.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { readPdf } from './lib/pdf-read.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const srcPath = (...p) => join(here, '..', 'src', ...p);
const src = (...p) => readFileSync(srcPath(...p), 'utf8');
const P = dist('reports', 'pdf', 'pdf.js');
const T = dist('reports', 'pdf', 'truetype.js');
const FF = dist('reports', 'pdf', 'fonts-file.js');
const R = dist('security-center', 'security-report.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const throws = (f) => { try { f(); return false; } catch { return true; } };

const FONTS = FF.REPORT_FONTS;
check('the fonts load from dist at start', FONTS !== null && FF.REPORT_FONTS_ERROR === null, FF.REPORT_FONTS_ERROR ?? '');
if (!FONTS) { console.error('✗ fonts not loaded; cannot continue'); process.exit(1); }
const reg = FONTS.regular, bold = FONTS.bold;

// ── The TrueType reader ─────────────────────────────────────────────────────
{
  check('names: DejaVuSans and DejaVuSans-Bold', reg.postScriptName === 'DejaVuSans' && bold.postScriptName === 'DejaVuSans-Bold', `${reg.postScriptName} ${bold.postScriptName}`);
  check('units per em 2048, a glyph count, a bold flag', reg.unitsPerEm === 2048 && reg.numGlyphs > 5000 && !reg.bold && bold.bold);
  check('cmap: Latin, Cyrillic, Greek have glyphs', ['A', 'Ж', 'ё', 'Ω', 'λ', 'Ł'].every((c) => reg.glyphFor(c.codePointAt(0)) > 0 && bold.glyphFor(c.codePointAt(0)) > 0));
  check('cmap: CJK has no glyph (0, never a wrong one)', reg.glyphFor(0x4e2d) === 0 && reg.glyphFor(0x6771) === 0 && reg.glyphFor(0xac00) === 0);
  check('cmap: U+FFFD has a glyph (the visible replacement)', reg.glyphFor(0xfffd) > 0 && bold.glyphFor(0xfffd) > 0);
  check('cmap: beyond the BMP (format 12) is read', reg.glyphFor(0x1f600) > 0 && reg.glyphFor(0x10ffff) === 0);
  check('advance: space and "A" have their DejaVu advances', reg.advance(reg.glyphFor(0x20)) === 651 && reg.advance(reg.glyphFor(0x41)) === 1401, `${reg.advance(reg.glyphFor(0x20))} ${reg.advance(reg.glyphFor(0x41))}`);
  const file = readFileSync(srcPath('reports', 'pdf', 'fonts', 'DejaVuSans.ttf'));
  check('refused: a CFF font ("OTTO")', throws(() => T.parseTrueType(Buffer.concat([Buffer.from('OTTO'), file.subarray(4)]))));
  check('refused: a short file', throws(() => T.parseTrueType(file.subarray(0, 10))));
  check('refused: a truncated file (a table outside it)', throws(() => T.parseTrueType(file.subarray(0, 4000))));
  const noCmap = Buffer.from(file);
  const n = noCmap.readUInt16BE(4);
  for (let i = 0; i < n; i++) if (noCmap.toString('latin1', 12 + i * 16, 16 + i * 16) === 'cmap') noCmap.write('xmap', 12 + i * 16, 'latin1');
  check('refused: a font with no cmap', throws(() => T.parseTrueType(noCmap)));
}

// ── The subsetter ───────────────────────────────────────────────────────────
const glyf = reg.tables.get('glyf');
const tablesOf = (b) => { const m = new Map(); const n = b.readUInt16BE(4); for (let i = 0; i < n; i++) { const r = 12 + i * 16; m.set(b.toString('latin1', r, r + 4), { sum: b.readUInt32BE(r + 4), off: b.readUInt32BE(r + 8), len: b.readUInt32BE(r + 12) }); } return m; };
const sum32 = (b) => { let s = 0; for (let i = 0; i < b.length; i += 4) s = (s + (((b[i] ?? 0) << 24) | ((b[i + 1] ?? 0) << 16) | ((b[i + 2] ?? 0) << 8) | (b[i + 3] ?? 0)) >>> 0) >>> 0; return s; };
{
  // A composite glyph among Cyrillic or Latin letters with diacritics.
  let composite = 0, compositeCp = 0;
  for (const cp of [0x401, 0x419, 0x439, 0xe9, 0x10d, 0x15a, 0x1ea0]) {
    const g = reg.glyphFor(cp); const [a, b] = reg.glyphRange(g);
    if (b - a >= 10 && glyf.readInt16BE(a) < 0) { composite = g; compositeCp = cp; break; }
  }
  check('found a composite glyph to test with', composite > 0);
  const closed = T.closeGlyphs(reg, [composite]);
  check('closeGlyphs keeps .notdef, the glyph and its components', closed[0] === 0 && closed.includes(composite) && closed.length >= 3, `U+${compositeCp.toString(16)} → ${j(closed)}`);
  const gids = [reg.glyphFor(0x416), reg.glyphFor(0x3a9), composite];
  const sub = T.subsetTrueType(reg, gids);
  check('the subset is deterministic', sub.equals(T.subsetTrueType(reg, [...gids].reverse())));
  check('the subset is small (well under the font)', sub.length < 80_000 && sub.length < file_len() / 5, String(sub.length));
  const st = tablesOf(sub);
  check('the subset holds exactly head, hhea, maxp, hmtx, loca, glyf and the hinting tables', j([...st.keys()]) === j(['cvt ', 'fpgm', 'glyf', 'head', 'hhea', 'hmtx', 'loca', 'maxp', 'prep']), j([...st.keys()]));
  check('every table checksum is right', [...st].every(([tag, t]) => tag === 'head' || sum32(sub.subarray(t.off, t.off + t.len)) === t.sum));
  check('checkSumAdjustment makes the file sum 0xB1B0AFBA', sum32(sub) === 0xb1b0afba, sum32(sub).toString(16));
}
function file_len() { return statSync(srcPath('reports', 'pdf', 'fonts', 'DejaVuSans.ttf')).size; }
{
  // Read the subset's own glyphs back (it has no cmap, so through loca directly).
  const gids = [reg.glyphFor(0x416), reg.glyphFor(0x3a9)];
  const sub = T.subsetTrueType(reg, gids);
  const st = tablesOf(sub);
  const loca = sub.subarray(st.get('loca').off, st.get('loca').off + st.get('loca').len);
  const sg = sub.subarray(st.get('glyf').off, st.get('glyf').off + st.get('glyf').len);
  const at = (g) => [loca.readUInt32BE(g * 4), loca.readUInt32BE(g * 4 + 4)];
  const same = (g) => { const [a, b] = at(g); const [oa, ob] = reg.glyphRange(g); return sg.subarray(a, a + (ob - oa)).equals(glyf.subarray(oa, ob)); };
  check('kept glyphs are the original bytes at their original ids', gids.every(same) && same(0));
  const empty = [reg.glyphFor(0x41), reg.glyphFor(0x42), 100, reg.numGlyphs - 1].filter((g) => !gids.includes(g));
  check('every other glyph is empty', empty.every((g) => { const [a, b] = at(g); return a === b; }));
  check('loca is long and covers every glyph', loca.length === (reg.numGlyphs + 1) * 4 && sub.readInt16BE(st.get('head').off + 50) === 1);
}

// ── The writer ──────────────────────────────────────────────────────────────
const DATE = Date.UTC(2026, 11, 8, 10, 0);
function draw(fonts, lines) {
  const doc = new P.PdfDocument({ title: 'Test', createdAt: DATE, fonts });
  const p = doc.addPage();
  lines.forEach((l, i) => p.text(40, 60 + i * 14, l.text, { bold: !!l.bold }));
  return doc.toBuffer();
}
{
  const latin = [{ text: 'Acme Ltd — Zoë’s café, “quoted” €5' }, { text: 'Bold line', bold: true }];
  check('WinAnsi text: byte-identical with and without the fonts (0.131\'s bytes)', draw(FONTS, latin).equals(draw(null, latin)));
  check('needsUnicode: WinAnsi text needs nothing else', !P.needsUnicode('Acme — Zoë’s €5 …\tx') && P.needsUnicode('Привет') && P.needsUnicode('Ω') && P.needsUnicode('中'));

  const lines = [{ text: 'Компания «Ромашка» — Ёжик' }, { text: 'Ελληνική Εταιρεία Ωμέγα', bold: true }, { text: 'Smile 😀 ok' }, { text: 'Hello' }];
  const pdf = draw(FONTS, lines);
  const r = readPdf(pdf);
  check('a Unicode document is a valid file with both embedded fonts', r.ok && r.fonts.length === 2, j(r.why));
  check('Cyrillic reads back through the ToUnicode map', r.text[0].split('\n')[0] === lines[0].text, j(r.text[0]));
  check('Greek (bold) reads back through the ToUnicode map', r.text[0].split('\n')[1] === lines[1].text, j(r.text[0]));
  check('an astral character (a surrogate pair in ToUnicode) reads back', r.text[0].split('\n')[2] === lines[2].text, j(r.text[0]));
  check('a Latin line next to them is still Helvetica (F1)', r.text[0].split('\n')[3] === 'Hello' && /\/F1 10 Tf [^\n]*<48656C6C6F> Tj/.test(require('node:zlib').inflateSync(pageStream(pdf)).toString('latin1')));
  check('the embedded fonts are subsets named with a six-letter tag', r.fonts.every((f) => /^[A-Z]{6}\+DejaVuSans(-Bold)?$/.test(f.baseFont)), j(r.fonts.map((f) => f.baseFont)));
  check('each embedded file is a parseable TrueType subset of the drawn glyphs only', r.fonts.every((f) => { const t = tablesOf(f.file); return t.has('glyf') && !t.has('cmap') && f.file.length < 80_000; }));
  check('the same input gives the same bytes', pdf.equals(draw(FONTS, lines)));

  const cjk = draw(FONTS, [{ text: 'Branch 東京支店 ok' }]);
  const rc = readPdf(cjk);
  check('a character the font lacks is drawn as U+FFFD and reads back as U+FFFD, one each, never dropped', rc.ok && rc.text[0] === 'Branch ���� ok', j(rc.text));
  const rq = readPdf(draw(null, [{ text: 'Компания 東京' }]));
  check('without the fonts: "?" for every such character, as 0.131', rq.ok && rq.text[0] === '???????? ??' && rq.fonts.length === 0, j(rq.text));

  // Widths: the measurement and the /W array agree.
  const s = 'Жж Ωω';
  const w = [...s].reduce((a, ch) => a + Math.round(reg.advance(reg.glyphFor(ch.codePointAt(0))) * 1000 / 2048), 0) * 10 / 1000;
  check('textWidth with the fonts is the sum of the /W widths', Math.abs(P.textWidth(s, 10, false, FONTS) - w) < 1e-9, `${P.textWidth(s, 10, false, FONTS)} vs ${w}`);
  const wa = readPdf(draw(FONTS, [{ text: s }]));
  const cid = /\/W \[([^\n]*)\] \/CIDToGIDMap/.exec(draw(FONTS, [{ text: s }]).toString('latin1'))?.[1] ?? '';
  check('the /W array names each drawn glyph\'s width', wa.ok && [...s].filter((c) => c !== ' ').every((ch) => { const g = reg.glyphFor(ch.codePointAt(0)); return new RegExp(`(^|\\] )${g} \\[${Math.round(reg.advance(g) * 1000 / 2048)}`).test(cid) || cid.includes(String(Math.round(reg.advance(g) * 1000 / 2048))); }), cid);
  const cut = P.fitText('Очень длинное имя компьютера в бухгалтерии', 80, 8, false, FONTS);
  check('fitText cuts a Cyrillic name with an ellipsis, inside its width as drawn', cut.endsWith('…') && P.textWidth(cut, 8, false, FONTS) <= 80 && cut.startsWith('Очень'), cut);
  const wrapped = P.wrapText('Очень длинное имя компьютера в бухгалтерии на третьем этаже', 90, 9, false, FONTS);
  check('wrapText keeps every Cyrillic line inside its width', wrapped.length > 2 && wrapped.every((l) => P.textWidth(l, 9, false, FONTS) <= 90), j(wrapped));
}
function pageStream(pdf) {
  const s = pdf.toString('latin1');
  const pageId = Number(/(\d+) 0 obj\n<< \/Type \/Page /.exec(s)[1]);
  const m = new RegExp(`\\n${pageId + 1} 0 obj\\n<< /Filter /FlateDecode /Length (\\d+) >>\\nstream\\n`).exec(s);
  const start = m.index + m[0].length;
  return pdf.subarray(start, start + Number(m[1]));
}

// ── The report ──────────────────────────────────────────────────────────────
const roll = (score, label, o = {}) => ({ score, label, coverage: score === null ? 0.3 : 0.85, confidence: 'high', devices: 4, scored: score === null ? 0 : 3, notEnoughEvidence: 1, noSnapshot: 0, notApplicable: 0, excepted: 0, ...o });
const input = (o = {}) => ({
  generatedAt: DATE, level: 'customer', customer: 'Acme Ltd', site: null,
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
  check('a Latin report is byte-identical with and without the fonts (0.131\'s bytes)', R.renderSecurityReport(input(), FONTS).equals(R.renderSecurityReport(input())));
  const uni = input({
    customer: 'ООО «Ромашка»',
    branding: { name: 'Ελληνική Υποστήριξη', logo: null },
    children: [{ name: 'Москва', kind: 'site', devices: 2, posture: roll(80, 'Good'), health: roll(null, 'Not enough evidence') }],
    devices: [{ name: 'Бухгалтерия-ПК', customer: 'ООО «Ромашка»', site: 'Москва', platform: 'Windows 11 Pro', posture: '78', health: 'Not enough evidence', coverage: '85% / 30%', failing: 3, snapshotDay: '2026-12-05' },
      { name: 'Αθήνα-01', customer: 'ООО «Ромашка»', site: 'Москва', platform: 'Windows 11 Pro', posture: '61', health: '70', coverage: '85% / 80%', failing: 1, snapshotDay: '2026-12-05' },
      { name: '東京-01', customer: 'ООО «Ромашка»', site: 'Москва', platform: 'Windows 11 Pro', posture: '61', health: '70', coverage: '85% / 80%', failing: 1, snapshotDay: '2026-12-05' }],
  });
  const a = R.renderSecurityReport(uni, FONTS);
  const r = readPdf(a);
  const all = r.text.join('\n');
  check('a report with Cyrillic and Greek names is a valid file', r.ok, j(r.why));
  check('the customer\'s name (bold) reads back', all.includes('Customer: ООО «Ромашка»'), all.slice(0, 400));
  check('the branding name (bold) reads back', all.includes('Ελληνική Υποστήριξη'));
  check('the site and device names (regular) read back', all.includes('Москва') && all.includes('Бухгалтерия-ПК') && all.includes('Αθήνα-01'));
  check('a CJK device name reads back as replacement characters, never dropped', all.includes('��-01'));
  check('no "?" stands for a Cyrillic or Greek letter', !/\?{2,}/.test(all));
  check('a Unicode report is deterministic', a.equals(R.renderSecurityReport(uni, FONTS)));
  const old = readPdf(R.renderSecurityReport(uni)).text.join('\n');
  check('without the fonts the names print as "?" (0.131)', old.includes('Customer: ??? «???????»') && !old.includes('Москва'), old.slice(0, 200));
  // A many-page report draws the running header and footer in the font too.
  const many = R.renderSecurityReport(input({ customer: 'ООО «Ромашка»', devices: Array.from({ length: 90 }, (_, i) => ({ name: `Компьютер-${i}`, customer: 'ООО «Ромашка»', site: 'Москва', platform: 'Linux', posture: '50', health: '60', coverage: '60% / 60%', failing: 0, snapshotDay: '2026-12-05' })) }), FONTS);
  const rm = readPdf(many);
  check('a many-page report: every page reads back with its names', rm.ok && rm.pages > 2 && rm.text.every((t) => t.includes('ООО «Ромашка»')), `${rm.pages} ${j(rm.why)}`);
}

// ── Where the font comes from ───────────────────────────────────────────────
{
  const dir = srcPath('reports', 'pdf', 'fonts');
  const lic = readFileSync(join(dir, 'LICENSE'), 'utf8');
  const sha = (f) => createHash('sha256').update(readFileSync(join(dir, f))).digest('hex');
  check('exactly the two fonts and their licence are committed', j(readdirSync(dir).sort()) === j(['DejaVuSans-Bold.ttf', 'DejaVuSans.ttf', 'LICENSE']));
  check('the LICENSE names each file\'s SHA-256', lic.includes(`${sha('DejaVuSans.ttf')}  DejaVuSans.ttf`) && lic.includes(`${sha('DejaVuSans-Bold.ttf')}  DejaVuSans-Bold.ttf`));
  check('the LICENSE carries the Bitstream Vera licence and the public-domain statement', /Bitstream Vera Fonts Copyright/.test(lic) && /Permission is hereby granted, free of charge/.test(lic) && /DejaVu changes are in public domain/.test(lic) && /renamed to names not containing either the words "Bitstream" or the word\n"Vera"/.test(lic));
  const nest = JSON.parse(readFileSync(join(here, '..', 'nest-cli.json'), 'utf8'));
  // 0.271 (§274): the list also copies the vendored Agit8or Connect catalog; the fonts entry is unchanged.
  check('nest-cli.json copies the fonts into dist', j(nest.compilerOptions?.assets) === j([{ include: 'reports/pdf/fonts/*', watchAssets: false },
    { include: 'connect/vendor/agit8or-connect/catalog/**/*.json', watchAssets: false }, { include: 'connect/vendor/agit8or-connect/*.json', watchAssets: false }]));
  const dd = join(here, '..', 'dist', 'reports', 'pdf', 'fonts');
  check('dist holds the same files', existsSync(dd) && ['DejaVuSans.ttf', 'DejaVuSans-Bold.ttf', 'LICENSE'].every((f) => readFileSync(join(dd, f)).equals(readFileSync(join(dir, f)))));
  const code = (s) => s.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  const imports = (f) => [...f.matchAll(/^import\b[^;]*from '([^']+)';/gm)].map((m) => m[1]);
  const walk = (d) => readdirSync(d).flatMap((f) => { const p = join(d, f); return statSync(p).isDirectory() ? walk(p) : [p]; });
  const naming = walk(srcPath()).filter((f) => f.endsWith('.ts') && /\.ttf\b|\.otf\b|\.woff/.test(code(readFileSync(f, 'utf8')))).map((f) => f.slice(srcPath().length + 1));
  check('fonts-file.ts is the only module that names a font file', j(naming) === j(['reports/pdf/fonts-file.ts']), j(naming));
  const ff = code(src('reports', 'pdf', 'fonts-file.ts'));
  check('fonts-file.ts reads only beside itself, never a system font directory, the environment or a URL',
    /join\(__dirname, 'fonts'\)/.test(ff) && (ff.match(/readFileSync\(/g) ?? []).length === 2 && !/\/usr\/|fontconfig|process\.env|https?:\/\/|fetch\(/.test(ff)
      && j(imports(src('reports', 'pdf', 'fonts-file.ts'))) === j(['node:fs', 'node:path', './pdf', './truetype']));
  const clock = /Date\.now\(|new Date\(\)|performance\.now|process\.|require\(|import\(|fetch\(|https?:\/\/|readFileSync|node:fs/;
  check('truetype.ts imports nothing and reads no clock, environment, file or URL', imports(src('reports', 'pdf', 'truetype.ts')).length === 0 && !clock.test(code(src('reports', 'pdf', 'truetype.ts'))));
  check('pdf.ts imports exactly node:zlib and ./truetype', j(imports(src('reports', 'pdf', 'pdf.ts'))) === j(['node:zlib', './truetype']) && !clock.test(code(src('reports', 'pdf', 'pdf.ts'))));
  check('security-report.ts still imports only the PDF writer', j(imports(src('security-center', 'security-report.ts'))) === j(['../reports/pdf/pdf']));
  const svc = code(src('security-center', 'security-reports.service.ts'));
  check('the report service hands the loaded fonts to the layout, once', (svc.match(/REPORT_FONTS\)/g) ?? []).length === 1 && /\}, REPORT_FONTS\);/.test(svc));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-pdf-unicode: ${passed} passed`);
