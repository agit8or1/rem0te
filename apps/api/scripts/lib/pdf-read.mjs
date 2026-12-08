// A small PDF reader for the tests (0.131, sec.reports): no PDF library.
//
//   import { readPdf } from './lib/pdf-read.mjs';
//   const r = readPdf(buffer);
//   // { ok, why[], pages, text[] (one per page stream), images[], objects, fonts[] }
//
// It checks what Rem0te's writer (apps/api/src/reports/pdf/pdf.ts) promises:
// the header and %%EOF, startxref pointing at the cross-reference table,
// every table entry pointing at its object, the trailer, each stream's
// /Length, and every page stream inflating. The text is read back from the
// hex strings the writer draws with Tj, one string per line.
//
// 0.151 (sec.reports-unicode): a string drawn in an embedded Type0 font
// (Identity-H) is read back through that font's ToUnicode CMap, never from
// the glyph ids, so a Cyrillic or Greek name that reads back as itself
// proves the map. A glyph with no entry reads as "\u0000" (and is a
// failure: `why` names it). For every embedded font it also checks the
// pieces a viewer needs: Type0 → one CIDFontType2 with /CIDToGIDMap
// /Identity and a /W array → a FontDescriptor with a /FontFile2 whose
// /Length1 is its inflated length and whose bytes are a TrueType file; the
// summary is `fonts` ({ id, baseFont, glyphs (ToUnicode entries), file:
// the TrueType bytes }).
import { inflateSync } from 'node:zlib';

/** One bfchar CMap as a Map of glyph id (number) to string. */
function parseCmap(text) {
  const map = new Map();
  for (const block of text.matchAll(/beginbfchar\n([\s\S]*?)\nendbfchar/g)) {
    for (const line of block[1].split('\n')) {
      const m = /^<([0-9A-F]{4})> <([0-9A-F]+)>$/.exec(line);
      if (!m) continue;
      const u = Buffer.from(m[2], 'hex');
      let s = '';
      for (let i = 0; i + 1 < u.length; i += 2) s += String.fromCharCode(u.readUInt16BE(i));
      map.set(parseInt(m[1], 16), s);
    }
  }
  return map;
}

export function readPdf(buf) {
  const s = buf.toString('latin1');
  const out = { ok: true, why: [], pages: 0, text: [], images: [], objects: 0, fonts: [] };
  const bad = (w) => { out.ok = false; out.why.push(w); };
  if (!s.startsWith('%PDF-1.4\n')) bad('header');
  if (!/%%EOF\n$/.test(s)) bad('eof');
  const sx = /startxref\n(\d+)\n%%EOF\n$/.exec(s);
  if (!sx) { bad('startxref'); return out; }
  const xref = Number(sx[1]);
  if (s.slice(xref, xref + 5) !== 'xref\n') bad('startxref does not point at xref');
  const head = /^xref\n0 (\d+)\n/.exec(s.slice(xref));
  if (!head) { bad('xref header'); return out; }
  const n = Number(head[1]);
  out.objects = n - 1;
  const table = s.slice(xref + head[0].length);
  const objAt = new Map();
  for (let id = 1; id < n; id++) {
    const line = table.slice(id * 20, id * 20 + 20);
    const m = /^(\d{10}) 00000 n \n$/.exec(line);
    if (!m) { bad(`xref line ${id}`); continue; }
    if (!s.startsWith(`${id} 0 obj\n`, Number(m[1]))) bad(`object ${id} not at its offset`);
    objAt.set(id, Number(m[1]));
  }
  const trailer = /trailer\n<< \/Size (\d+) \/Root 1 0 R \/Info 5 0 R >>/.exec(s);
  if (!trailer || Number(trailer[1]) !== n) bad('trailer');
  out.pages = Number(/\/Type \/Pages \/Kids \[[^\]]*\] \/Count (\d+)/.exec(s)?.[1] ?? 0);

  // Every object's dictionary (its first line) and, for a stream, its data.
  const dicts = new Map();
  const streams = new Map();
  for (const [id, at] of objAt) {
    const body = s.slice(at + `${id} 0 obj\n`.length, s.indexOf('\n', at + `${id} 0 obj\n`.length));
    dicts.set(id, body);
  }
  const re = /(\d+) 0 obj\n<< ([^\n]*?) \/Length (\d+) >>\nstream\n/g;
  let m;
  while ((m = re.exec(s))) {
    const start = m.index + m[0].length, len = Number(m[3]);
    if (s.slice(start + len, start + len + 11) !== '\nendstream\n') { bad(`stream ${m[1]} length`); continue; }
    const data = buf.subarray(start, start + len);
    if (/\/Subtype \/Image/.test(m[2])) { out.images.push({ dict: m[2], data }); continue; }
    let raw;
    try { raw = inflateSync(data); } catch { bad(`stream ${m[1]} does not inflate`); continue; }
    streams.set(Number(m[1]), { dict: m[2], raw });
  }

  // Embedded fonts: Type0 → CIDFontType2 → FontDescriptor → FontFile2, and the ToUnicode map.
  const fontInfo = new Map();
  for (const [id, d] of dicts) {
    if (!/^<< \/Type \/Font \/Subtype \/Type0 /.test(d)) continue;
    const base = /\/BaseFont \/([A-Z]{6}\+[A-Za-z0-9_.+-]+) /.exec(d)?.[1];
    const desc = Number(/\/DescendantFonts \[(\d+) 0 R\]/.exec(d)?.[1]);
    const tu = Number(/\/ToUnicode (\d+) 0 R/.exec(d)?.[1]);
    if (!base || !/\/Encoding \/Identity-H /.test(d)) bad(`font ${id}: base name or Identity-H`);
    const cid = dicts.get(desc) ?? '';
    if (!/\/Subtype \/CIDFontType2 /.test(cid) || !/\/CIDToGIDMap \/Identity/.test(cid) || !/\/W \[/.test(cid) || !/\/Registry \(Adobe\) \/Ordering \(Identity\)/.test(cid)) bad(`font ${id}: CIDFontType2`);
    const fd = dicts.get(Number(/\/FontDescriptor (\d+) 0 R/.exec(cid)?.[1])) ?? '';
    const ffId = Number(/\/FontFile2 (\d+) 0 R/.exec(fd)?.[1]);
    const ff = streams.get(ffId);
    let file = null;
    if (!ff) bad(`font ${id}: FontFile2`);
    else {
      file = ff.raw;
      const len1 = Number(/\/Length1 (\d+)/.exec(ff.dict)?.[1]);
      if (len1 !== file.length) bad(`font ${id}: Length1`);
      if (file.length < 12 || file.readUInt32BE(0) !== 0x00010000) bad(`font ${id}: not a TrueType file`);
    }
    const cm = streams.get(tu);
    if (!cm || !/begincmap/.test(cm.raw.toString('latin1'))) bad(`font ${id}: ToUnicode`);
    const glyphs = cm ? parseCmap(cm.raw.toString('latin1')) : new Map();
    fontInfo.set(id, glyphs);
    out.fonts.push({ id, baseFont: base, glyphs, file });
  }

  // Each page's content stream, decoded with the page's own font resources.
  for (const [id, d] of [...dicts].sort((a, b) => a[0] - b[0])) {
    if (!/^<< \/Type \/Page /.test(d)) continue;
    const contents = Number(/\/Contents (\d+) 0 R/.exec(d)?.[1]);
    const res = new Map([...(/\/Font << ([^>]*) >>/.exec(d)?.[1] ?? '').matchAll(/\/(F\d+) (\d+) 0 R/g)].map((x) => [x[1], Number(x[2])]));
    const st = streams.get(contents);
    if (!st) { bad(`page ${id}: contents`); continue; }
    const ops = st.raw.toString('latin1');
    const page = [];
    for (const t of ops.matchAll(/\/(F\d+) [\d.]+ Tf [^<]*<([0-9A-F]*)> Tj/g)) {
      const fid = res.get(t[1]);
      if (fid === undefined) { bad(`page ${id}: ${t[1]} not in its resources`); continue; }
      const glyphs = fontInfo.get(fid);
      if (!glyphs) { page.push(Buffer.from(t[2], 'hex').toString('latin1')); continue; }
      const b = Buffer.from(t[2], 'hex');
      let line = '';
      for (let i = 0; i + 1 < b.length; i += 2) {
        const g = b.readUInt16BE(i);
        if (!glyphs.has(g)) { bad(`page ${id}: glyph ${g} has no ToUnicode entry`); line += '\u0000'; } else line += glyphs.get(g);
      }
      page.push(line);
    }
    out.text.push(page.join('\n'));
  }
  return out;
}
