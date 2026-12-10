/**
 * A small TrueType reader and subsetter for the PDF writer (0.151,
 * sec.reports-unicode; docs/security-reports.md).
 *
 * Why it exists: the built-in Helvetica in WinAnsi cannot draw a Cyrillic,
 * Greek or other non-Latin name, so the writer embeds a TrueType font
 * (DejaVu Sans, committed with its licence in ./fonts). Embedding the whole
 * file would put ~750 KB in every report, so only the glyphs the document
 * draws are kept.
 *
 * Pure: it imports nothing, and reads no clock, environment or file. The font
 * arrives as bytes (./fonts-file.ts reads the repository's copy once at
 * start). The same bytes and the same glyphs give the same subset.
 *
 * What it reads: the table directory, head, hhea, maxp, hmtx, loca, glyf,
 * cmap (formats 4 and 12), OS/2, post and name (the PostScript name). A
 * font with CFF outlines ('OTTO'), a missing table or a table outside the
 * file is refused with an Error.
 *
 * How it subsets: glyph ids are kept as they are (the PDF draws with
 * Identity-H and CIDToGIDMap /Identity, so a CID is the glyph id), and every
 * glyph not drawn is emptied. Composite glyphs bring their components.
 * The subset keeps head, hhea, maxp, hmtx, loca (long), glyf and the hinting
 * tables cvt, fpgm and prep; nothing else (no cmap: the PDF never asks the
 * font for a character, and the ToUnicode map gives the text back).
 *
 * What it does not do: shaping (Arabic joining, Indic reordering, ligatures),
 * bidirectional reordering, kerning or mark positioning. A character is one
 * glyph, drawn left to right at its advance.
 */

export interface TrueTypeFont {
  /** The PostScript name (name table id 6), or "Font" when there is none. */
  readonly postScriptName: string;
  readonly unitsPerEm: number;
  readonly numGlyphs: number;
  readonly bbox: readonly [number, number, number, number];
  readonly ascent: number;
  readonly descent: number;
  readonly capHeight: number;
  /** In degrees. */
  readonly italicAngle: number;
  readonly bold: boolean;
  /** The glyph for a code point, or 0 (.notdef) when the font has none. */
  glyphFor(cp: number): number;
  /** A glyph's advance width in font units. */
  advance(gid: number): number;
  /** Internal: the raw tables, by tag. */
  readonly tables: ReadonlyMap<string, Buffer>;
  readonly glyphRange: (gid: number) => [number, number];
}

const need = (ok: boolean, what: string) => { if (!ok) throw new Error(`truetype: ${what}`); };

function table(tables: Map<string, Buffer>, tag: string): Buffer {
  const t = tables.get(tag);
  need(!!t, `missing table ${tag}`);
  return t!;
}

function parseCmap(cmap: Buffer): (cp: number) => number {
  need(cmap.length >= 4, 'cmap header');
  const n = cmap.readUInt16BE(2);
  need(cmap.length >= 4 + n * 8, 'cmap records');
  let best: { off: number; rank: number } | null = null;
  for (let i = 0; i < n; i++) {
    const platform = cmap.readUInt16BE(4 + i * 8);
    const encoding = cmap.readUInt16BE(6 + i * 8);
    const off = cmap.readUInt32BE(8 + i * 8);
    need(off + 2 <= cmap.length, 'cmap subtable offset');
    const format = cmap.readUInt16BE(off);
    // Prefer full Unicode (format 12), then the BMP (format 4), Windows before Unicode platform.
    let rank = 0;
    if (format === 12 && ((platform === 3 && encoding === 10) || platform === 0)) rank = platform === 3 ? 4 : 3;
    else if (format === 4 && ((platform === 3 && encoding === 1) || platform === 0)) rank = platform === 3 ? 2 : 1;
    if (rank && (!best || rank > best.rank)) best = { off, rank };
  }
  need(!!best, 'no Unicode cmap (format 4 or 12)');
  const off = best!.off;
  const format = cmap.readUInt16BE(off);
  if (format === 12) {
    need(off + 16 <= cmap.length, 'cmap 12 header');
    const groups = cmap.readUInt32BE(off + 12);
    need(off + 16 + groups * 12 <= cmap.length, 'cmap 12 groups');
    const starts: number[] = [], ends: number[] = [], gids: number[] = [];
    for (let g = 0; g < groups; g++) {
      const p = off + 16 + g * 12;
      starts.push(cmap.readUInt32BE(p)); ends.push(cmap.readUInt32BE(p + 4)); gids.push(cmap.readUInt32BE(p + 8));
    }
    return (cp) => {
      let lo = 0, hi = groups - 1;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (cp < starts[mid]) hi = mid - 1;
        else if (cp > ends[mid]) lo = mid + 1;
        else return gids[mid] + (cp - starts[mid]);
      }
      return 0;
    };
  }
  need(off + 14 <= cmap.length, 'cmap 4 header');
  const segX2 = cmap.readUInt16BE(off + 6);
  const segs = segX2 / 2;
  const endsAt = off + 14, startsAt = endsAt + segX2 + 2, deltaAt = startsAt + segX2, rangeAt = deltaAt + segX2;
  need(rangeAt + segX2 <= cmap.length, 'cmap 4 segments');
  return (cp) => {
    if (cp > 0xffff) return 0;
    for (let i = 0; i < segs; i++) {
      const end = cmap.readUInt16BE(endsAt + i * 2);
      if (cp > end) continue;
      const start = cmap.readUInt16BE(startsAt + i * 2);
      if (cp < start) return 0;
      const delta = cmap.readUInt16BE(deltaAt + i * 2);
      const ro = cmap.readUInt16BE(rangeAt + i * 2);
      if (ro === 0) return (cp + delta) & 0xffff;
      const p = rangeAt + i * 2 + ro + (cp - start) * 2;
      if (p + 2 > cmap.length) return 0;
      const g = cmap.readUInt16BE(p);
      return g === 0 ? 0 : (g + delta) & 0xffff;
    }
    return 0;
  };
}

function parseName(name: Buffer | undefined): string {
  if (!name || name.length < 6) return 'Font';
  const count = name.readUInt16BE(2), strings = name.readUInt16BE(4);
  for (let i = 0; i < count && 6 + i * 12 + 12 <= name.length; i++) {
    const r = 6 + i * 12;
    const platform = name.readUInt16BE(r), id = name.readUInt16BE(r + 6), len = name.readUInt16BE(r + 8), off = name.readUInt16BE(r + 10);
    if (id !== 6 || strings + off + len > name.length) continue;
    const raw = name.subarray(strings + off, strings + off + len);
    let s = '';
    if (platform === 3 || platform === 0) for (let k = 0; k + 1 < raw.length; k += 2) s += String.fromCharCode(raw.readUInt16BE(k));
    else s = raw.toString('latin1');
    // A PDF name: printable ASCII without delimiters.
    s = s.replace(/[^A-Za-z0-9_.+-]/g, '');
    if (s) return s.slice(0, 63);
  }
  return 'Font';
}

/** Read a TrueType font from its bytes. Throws on anything it cannot read. */
export function parseTrueType(buf: Buffer): TrueTypeFont {
  need(buf.length >= 12, 'short file');
  const version = buf.readUInt32BE(0);
  need(version === 0x00010000 || version === 0x74727565, 'not a TrueType font (CFF and collections are refused)');
  const numTables = buf.readUInt16BE(4);
  need(buf.length >= 12 + numTables * 16, 'table directory');
  const tables = new Map<string, Buffer>();
  for (let i = 0; i < numTables; i++) {
    const r = 12 + i * 16;
    const tag = buf.toString('latin1', r, r + 4);
    const off = buf.readUInt32BE(r + 8), len = buf.readUInt32BE(r + 12);
    need(off + len <= buf.length, `table ${tag} outside the file`);
    tables.set(tag, buf.subarray(off, off + len));
  }
  const head = table(tables, 'head'), hhea = table(tables, 'hhea'), maxp = table(tables, 'maxp');
  const hmtx = table(tables, 'hmtx'), loca = table(tables, 'loca'), glyf = table(tables, 'glyf');
  need(head.length >= 54 && hhea.length >= 36 && maxp.length >= 6, 'head, hhea or maxp too short');
  const unitsPerEm = head.readUInt16BE(18);
  need(unitsPerEm >= 16 && unitsPerEm <= 16384, 'unitsPerEm');
  const longLoca = head.readInt16BE(50) === 1;
  const numGlyphs = maxp.readUInt16BE(4);
  const numHMetrics = hhea.readUInt16BE(34);
  need(numHMetrics >= 1 && numHMetrics <= numGlyphs && hmtx.length >= numHMetrics * 4, 'hmtx');
  need(loca.length >= (numGlyphs + 1) * (longLoca ? 4 : 2), 'loca');
  const locaAt = (gid: number) => (longLoca ? loca.readUInt32BE(gid * 4) : loca.readUInt16BE(gid * 2) * 2);
  const glyphRange = (gid: number): [number, number] => {
    if (gid < 0 || gid >= numGlyphs) return [0, 0];
    const a = locaAt(gid), b = locaAt(gid + 1);
    need(a <= b && b <= glyf.length, `glyph ${gid} outside glyf`);
    return [a, b];
  };
  const os2 = tables.get('OS/2');
  const post = tables.get('post');
  const ascent = os2 && os2.length >= 72 ? os2.readInt16BE(68) : hhea.readInt16BE(4);
  const descent = os2 && os2.length >= 72 ? os2.readInt16BE(70) : hhea.readInt16BE(6);
  const capHeight = os2 && os2.length >= 90 && os2.readUInt16BE(0) >= 2 ? os2.readInt16BE(88) : ascent;
  const italicAngle = post && post.length >= 8 ? post.readInt32BE(4) / 65536 : 0;
  const bold = (head.readUInt16BE(44) & 1) === 1;
  const lookup = parseCmap(table(tables, 'cmap'));
  return {
    postScriptName: parseName(tables.get('name')),
    unitsPerEm, numGlyphs,
    bbox: [head.readInt16BE(36), head.readInt16BE(38), head.readInt16BE(40), head.readInt16BE(42)],
    ascent, descent, capHeight, italicAngle, bold,
    glyphFor: (cp) => { const g = lookup(cp); return g > 0 && g < numGlyphs ? g : 0; },
    advance: (gid) => hmtx.readUInt16BE(Math.min(Math.max(gid, 0), numHMetrics - 1) * 4),
    tables, glyphRange,
  };
}

/** Composite glyph flags (glyf). */
const ARGS_ARE_WORDS = 0x0001, HAVE_SCALE = 0x0008, MORE_COMPONENTS = 0x0020, XY_SCALE = 0x0040, TWO_BY_TWO = 0x0080;

/** The glyphs a set needs: the set, .notdef, and every component of a composite, recursively. */
export function closeGlyphs(font: TrueTypeFont, gids: Iterable<number>): number[] {
  const glyf = font.tables.get('glyf')!;
  const seen = new Set<number>();
  const todo = [0, ...[...gids].filter((g) => Number.isInteger(g) && g >= 0 && g < font.numGlyphs)];
  while (todo.length) {
    const g = todo.pop()!;
    if (seen.has(g)) continue;
    seen.add(g);
    const [a, b] = font.glyphRange(g);
    if (b - a < 10 || glyf.readInt16BE(a) >= 0) continue;
    let p = a + 10;
    for (let guard = 0; guard < 64; guard++) {
      need(p + 4 <= b, `composite glyph ${g}`);
      const flags = glyf.readUInt16BE(p), comp = glyf.readUInt16BE(p + 2);
      if (comp < font.numGlyphs && !seen.has(comp)) todo.push(comp);
      p += 4 + (flags & ARGS_ARE_WORDS ? 4 : 2) + (flags & HAVE_SCALE ? 2 : flags & XY_SCALE ? 4 : flags & TWO_BY_TWO ? 8 : 0);
      if (!(flags & MORE_COMPONENTS)) break;
    }
  }
  return [...seen].sort((x, y) => x - y);
}

function checksum(b: Buffer): number {
  let sum = 0;
  for (let i = 0; i < b.length; i += 4) {
    const w = ((b[i] ?? 0) << 24) | ((b[i + 1] ?? 0) << 16) | ((b[i + 2] ?? 0) << 8) | (b[i + 3] ?? 0);
    sum = (sum + (w >>> 0)) >>> 0;
  }
  return sum;
}

/**
 * A TrueType file holding only the glyphs given (and what they need), each
 * at its original id; every other glyph is empty. Deterministic.
 */
export function subsetTrueType(font: TrueTypeFont, gids: Iterable<number>): Buffer {
  const keep = new Set(closeGlyphs(font, gids));
  const glyf = font.tables.get('glyf')!;
  const parts: Buffer[] = [];
  const loca = Buffer.alloc((font.numGlyphs + 1) * 4);
  let off = 0;
  for (let g = 0; g < font.numGlyphs; g++) {
    loca.writeUInt32BE(off, g * 4);
    if (!keep.has(g)) continue;
    const [a, b] = font.glyphRange(g);
    if (b === a) continue;
    const data = glyf.subarray(a, b);
    const pad = (4 - (data.length % 4)) % 4;
    parts.push(data, Buffer.alloc(pad));
    off += data.length + pad;
  }
  loca.writeUInt32BE(off, font.numGlyphs * 4);
  const head = Buffer.from(font.tables.get('head')!);
  head.writeUInt32BE(0, 8); // checkSumAdjustment, set below
  head.writeInt16BE(1, 50); // long loca
  const out = new Map<string, Buffer>([
    ['glyf', Buffer.concat(parts)],
    ['head', head],
    ['hhea', font.tables.get('hhea')!],
    ['hmtx', font.tables.get('hmtx')!],
    ['loca', loca],
    ['maxp', font.tables.get('maxp')!],
  ]);
  for (const t of ['cvt ', 'fpgm', 'prep']) { const b = font.tables.get(t); if (b) out.set(t, b); }
  const tags = [...out.keys()].sort();
  const n = tags.length;
  let es = 0; while (1 << (es + 1) <= n) es++;
  const header = Buffer.alloc(12 + n * 16);
  header.writeUInt32BE(0x00010000, 0);
  header.writeUInt16BE(n, 4);
  header.writeUInt16BE((1 << es) * 16, 6);
  header.writeUInt16BE(es, 8);
  header.writeUInt16BE(n * 16 - (1 << es) * 16, 10);
  const bodies: Buffer[] = [];
  let at = header.length;
  tags.forEach((tag, i) => {
    const b = out.get(tag)!;
    const r = 12 + i * 16;
    header.write(tag, r, 4, 'latin1');
    header.writeUInt32BE(checksum(b), r + 4);
    header.writeUInt32BE(at, r + 8);
    header.writeUInt32BE(b.length, r + 12);
    const pad = (4 - (b.length % 4)) % 4;
    bodies.push(b, Buffer.alloc(pad));
    at += b.length + pad;
  });
  const file = Buffer.concat([header, ...bodies]);
  const headAt = header.readUInt32BE(12 + tags.indexOf('head') * 16 + 8);
  file.writeUInt32BE((0xb1b0afba - checksum(file)) >>> 0, headAt + 8);
  return file;
}
