// A small PDF reader for the tests (0.131, sec.reports): no PDF library.
//
//   import { readPdf } from './lib/pdf-read.mjs';
//   const r = readPdf(buffer); // { ok, why[], pages, text[] (one per page stream), images[], objects }
//
// It checks what Rem0te's writer (apps/api/src/reports/pdf/pdf.ts) promises:
// the header and %%EOF, startxref pointing at the cross-reference table,
// every table entry pointing at its object, the trailer, each stream's
// /Length, and every page stream inflating. The text is read back from the
// hex strings the writer draws with Tj, one string per line.
import { inflateSync } from 'node:zlib';

export function readPdf(buf) {
  const s = buf.toString('latin1');
  const out = { ok: true, why: [], pages: 0, text: [], images: [], objects: 0 };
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
  for (let id = 1; id < n; id++) {
    const line = table.slice(id * 20, id * 20 + 20);
    const m = /^(\d{10}) 00000 n \n$/.exec(line);
    if (!m) { bad(`xref line ${id}`); continue; }
    if (!s.startsWith(`${id} 0 obj\n`, Number(m[1]))) bad(`object ${id} not at its offset`);
  }
  const trailer = /trailer\n<< \/Size (\d+) \/Root 1 0 R \/Info 5 0 R >>/.exec(s);
  if (!trailer || Number(trailer[1]) !== n) bad('trailer');
  out.pages = Number(/\/Type \/Pages \/Kids \[[^\]]*\] \/Count (\d+)/.exec(s)?.[1] ?? 0);
  // Every stream: its /Length is its length, and Flate streams inflate.
  const re = /(\d+) 0 obj\n<< ([^\n]*?) \/Length (\d+) >>\nstream\n/g;
  let m;
  while ((m = re.exec(s))) {
    const start = m.index + m[0].length, len = Number(m[3]);
    if (s.slice(start + len, start + len + 11) !== '\nendstream\n') { bad(`stream ${m[1]} length`); continue; }
    const data = buf.subarray(start, start + len);
    if (/\/Subtype \/Image/.test(m[2])) { out.images.push({ dict: m[2], data }); continue; }
    let ops;
    try { ops = inflateSync(data).toString('latin1'); } catch { bad(`stream ${m[1]} does not inflate`); continue; }
    const page = [];
    for (const t of ops.matchAll(/<([0-9A-F]*)> Tj/g)) page.push(Buffer.from(t[1], 'hex').toString('latin1'));
    out.text.push(page.join('\n'));
  }
  return out;
}

