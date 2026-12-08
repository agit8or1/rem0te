import { deflateSync } from 'node:zlib';
import { subsetTrueType, type TrueTypeFont } from './truetype';

/**
 * A small PDF 1.4 writer (0.131, sec.reports; docs/security-reports.md).
 *
 * Why it exists: Rem0te had no PDF output and no PDF library, and the
 * design's "server-side HTML-to-PDF renderer" means a headless browser on
 * the portal host. A report needs text, rules, shaded table rows and one
 * picture, which PDF draws natively, so this writes them directly: no
 * production dependency, no browser, nothing fetched, no font file.
 *
 * Pure: its imports are node:zlib (to compress page streams and pixels) and
 * ./truetype (itself import-free). It reads no clock (the creation date is
 * passed in), no environment and no file.
 *
 * Fonts. Text WinAnsi can show is drawn in PDF's built-in Helvetica and
 * Helvetica-Bold in WinAnsiEncoding, exactly as in 0.131, so a report whose
 * text is all WinAnsi is byte-for-byte what 0.131 wrote. From 0.151
 * (sec.reports-unicode), when the caller hands in `PdfFonts` (DejaVu Sans
 * and DejaVu Sans Bold, read from the repository by ./fonts-file.ts), a
 * string with any character WinAnsi cannot show is drawn whole in the
 * embedded font instead: a Type0 font, CIDFontType2, Identity-H, a subset
 * holding only the glyphs drawn (./truetype.ts), and a ToUnicode map so the
 * text can be searched and copied. A character the embedded font has no
 * glyph for (Chinese, Japanese, Korean, most emoji) is drawn as U+FFFD, the
 * replacement character, and reads back as U+FFFD; never dropped. Without
 * `PdfFonts` a character WinAnsi cannot show is "?", as in 0.131. No
 * shaping or bidirectional reordering: a character is one glyph, left to
 * right.
 *
 * Coordinates are top-left, in points, on an A4 page (595.28 × 841.89).
 */

export const A4 = { width: 595.28, height: 841.89 } as const;
export type Rgb = readonly [number, number, number];

/** Helvetica advance widths (1/1000 em) for 0x20–0x7E, from the standard AFM. */
const HELV = [
  278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
  556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
  1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
  667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
  333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
  556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
/** Helvetica-Bold advance widths for 0x20–0x7E. */
const HELV_BOLD = [
  278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
  556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
  975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
  667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
  333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
  611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

/** Windows-1252 code points above 0x7F that are not Latin-1 (WinAnsiEncoding's 0x80–0x9F). */
const CP1252: Readonly<Record<string, number>> = {
  '€': 0x80, '‚': 0x82, 'ƒ': 0x83, '„': 0x84, '…': 0x85, '†': 0x86, '‡': 0x87, 'ˆ': 0x88, '‰': 0x89,
  'Š': 0x8a, '‹': 0x8b, 'Œ': 0x8c, 'Ž': 0x8e, '‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94, '•': 0x95,
  '–': 0x96, '—': 0x97, '˜': 0x98, '™': 0x99, 'š': 0x9a, '›': 0x9b, 'œ': 0x9c, 'ž': 0x9e, 'Ÿ': 0x9f,
};
const SPECIAL_WIDTH: Readonly<Record<number, number>> = { 0x85: 1000, 0x91: 222, 0x92: 222, 0x93: 333, 0x94: 333, 0x95: 350, 0x96: 556, 0x97: 1000 };

/**
 * A string as WinAnsiEncoding bytes. Whitespace and control characters
 * become a space; anything WinAnsi cannot show becomes "?".
 */
export function winAnsi(s: string): number[] {
  const out: number[] = [];
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (c < 0x20 || c === 0x7f || (c >= 0x80 && c < 0xa0) || c === 0x2028 || c === 0x2029) out.push(0x20);
    else if (c < 0x7f || (c >= 0xa0 && c <= 0xff)) out.push(c);
    else if (CP1252[ch] !== undefined) out.push(CP1252[ch]);
    else out.push(0x3f);
  }
  return out;
}

function charWidth(b: number, bold: boolean): number {
  if (b >= 0x20 && b <= 0x7e) return (bold ? HELV_BOLD : HELV)[b - 0x20];
  return SPECIAL_WIDTH[b] ?? 556;
}

/** The embedded Unicode fonts (0.151), read once at start by ./fonts-file.ts and handed in. */
export interface PdfFonts { readonly regular: TrueTypeFont; readonly bold: TrueTypeFont }

/** U+FFFD, drawn for a character the embedded font has no glyph for. */
export const REPLACEMENT = 0xfffd;

const isBlank = (c: number) => c < 0x20 || c === 0x7f || (c >= 0x80 && c < 0xa0) || c === 0x2028 || c === 0x2029;

/** Whether a string has a character WinAnsi cannot show (and so, with fonts, is drawn in the embedded font). */
export function needsUnicode(s: string): boolean {
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (isBlank(c) || c < 0x7f || (c >= 0xa0 && c <= 0xff) || CP1252[ch] !== undefined) continue;
    return true;
  }
  return false;
}

/**
 * A string as glyphs of the embedded font, each with the code point its
 * ToUnicode entry names. Whitespace and control characters become a space;
 * a character the font lacks becomes U+FFFD's glyph (or "?" when the font
 * has none), read back as that character, never dropped.
 */
export function unicodeGlyphs(s: string, font: TrueTypeFont): { gid: number; cp: number }[] {
  const out: { gid: number; cp: number }[] = [];
  const space = font.glyphFor(0x20);
  const repl = font.glyphFor(REPLACEMENT);
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (isBlank(c)) { out.push({ gid: space, cp: 0x20 }); continue; }
    const g = font.glyphFor(c);
    if (g) out.push({ gid: g, cp: c });
    else if (repl) out.push({ gid: repl, cp: REPLACEMENT });
    else out.push({ gid: font.glyphFor(0x3f), cp: 0x3f });
  }
  return out;
}

/** A glyph's width in 1/1000 em, exactly as the /W array states it. */
const glyphWidth = (font: TrueTypeFont, gid: number) => Math.round((font.advance(gid) * 1000) / font.unitsPerEm);

/** The embedded font a string is drawn in, or null for Helvetica. */
const unicodeFontFor = (s: string, bold: boolean, fonts: PdfFonts | null | undefined): TrueTypeFont | null =>
  (fonts && needsUnicode(s) ? (bold ? fonts.bold : fonts.regular) : null);

/** The width of a string in points at a size, as the PDF will draw it (given the same fonts). */
export function textWidth(s: string, size: number, bold = false, fonts: PdfFonts | null = null): number {
  let w = 0;
  const font = unicodeFontFor(s, bold, fonts);
  if (font) for (const g of unicodeGlyphs(s, font)) w += glyphWidth(font, g.gid);
  else for (const b of winAnsi(s)) w += charWidth(b, bold);
  return (w * size) / 1000;
}

/** Cut a string to fit a width, ending in "…" when it was cut. */
export function fitText(s: string, maxWidth: number, size: number, bold = false, fonts: PdfFonts | null = null): string {
  if (textWidth(s, size, bold, fonts) <= maxWidth) return s;
  const chars = [...s];
  while (chars.length > 0 && textWidth(`${chars.join('')}…`, size, bold, fonts) > maxWidth) chars.pop();
  return chars.length ? `${chars.join('').trimEnd()}…` : '';
}

/** Break text into lines no wider than maxWidth, at spaces; a word wider than a line is broken by character. */
export function wrapText(s: string, maxWidth: number, size: number, bold = false, fonts: PdfFonts | null = null): string[] {
  const width = (t: string) => textWidth(t, size, bold, fonts);
  const lines: string[] = [];
  for (const para of s.split(/\r?\n/)) {
    let line = '';
    for (const word of para.split(/\s+/).filter(Boolean)) {
      const next = line ? `${line} ${word}` : word;
      if (width(next) <= maxWidth) { line = next; continue; }
      if (line) lines.push(line);
      if (width(word) <= maxWidth) { line = word; continue; }
      let part = '';
      for (const ch of word) {
        if (width(part + ch) > maxWidth && part) { lines.push(part); part = ch; } else part += ch;
      }
      line = part;
    }
    lines.push(line);
  }
  return lines;
}

const num = (n: number) => {
  const r = Math.round(n * 100) / 100;
  return Object.is(r, -0) ? '0' : String(r);
};
const rgb = (c: Rgb) => c.map((x) => num(Math.min(1, Math.max(0, x)))).join(' ');
const hex = (bytes: number[]) => `<${Buffer.from(bytes).toString('hex').toUpperCase()}>`;

/** A picture for the document: a JPEG as it is (DCTDecode), or decoded pixels with an optional alpha channel. */
export type PdfImageInput =
  | { kind: 'jpeg'; width: number; height: number; colorSpace: 'DeviceRGB' | 'DeviceGray'; data: Buffer }
  | { kind: 'pixels'; width: number; height: number; colorSpace: 'DeviceRGB' | 'DeviceGray'; pixels: Buffer; alpha: Buffer | null };

export interface TextOptions { size?: number; bold?: boolean; color?: Rgb; align?: 'left' | 'right' | 'center'; width?: number }

/** The embedded fonts' use across a document: per font, glyph id → the code point its ToUnicode entry names. */
interface FontUse { readonly fonts: PdfFonts; readonly glyphs: [Map<number, number>, Map<number, number>] }

export class PdfPage {
  /** The page's drawing operators, in order. */
  readonly ops: string[] = [];
  readonly images = new Set<string>();
  /** Which embedded fonts this page draws with: [regular (F3), bold (F4)]. */
  readonly unicode: [boolean, boolean] = [false, false];
  readonly width = A4.width;
  readonly height = A4.height;

  constructor(private readonly use: FontUse | null = null) {}

  /** Text with its baseline at y (from the top). With `width`, aligned within [x, x + width]. */
  text(x: number, y: number, s: string, o: TextOptions = {}) {
    const size = o.size ?? 10;
    const bold = o.bold ?? false;
    const fonts = this.use?.fonts ?? null;
    const font = unicodeFontFor(s, bold, fonts);
    let code: string;
    let name: string;
    if (font && this.use) {
      const glyphs = unicodeGlyphs(s, font);
      if (!glyphs.length) return;
      const used = this.use.glyphs[bold ? 1 : 0];
      // The smallest code point a glyph was drawn for names it, whatever the order of drawing.
      for (const g of glyphs) { const had = used.get(g.gid); if (had === undefined || g.cp < had) used.set(g.gid, g.cp); }
      this.unicode[bold ? 1 : 0] = true;
      const b = Buffer.alloc(glyphs.length * 2);
      glyphs.forEach((g, i) => b.writeUInt16BE(g.gid, i * 2));
      code = `<${b.toString('hex').toUpperCase()}>`;
      name = bold ? 'F4' : 'F3';
    } else {
      const bytes = winAnsi(s);
      if (!bytes.length) return;
      code = hex(bytes);
      name = bold ? 'F2' : 'F1';
    }
    let dx = x;
    if (o.width !== undefined && o.align && o.align !== 'left') {
      const w = textWidth(s, size, bold, fonts);
      dx = o.align === 'right' ? x + o.width - w : x + (o.width - w) / 2;
    }
    this.ops.push(`BT /${name} ${num(size)} Tf ${rgb(o.color ?? [0, 0, 0])} rg ${num(dx)} ${num(this.height - y)} Td ${code} Tj ET`);
  }

  rect(x: number, y: number, w: number, h: number, fill: Rgb) {
    this.ops.push(`q ${rgb(fill)} rg ${num(x)} ${num(this.height - y - h)} ${num(w)} ${num(h)} re f Q`);
  }

  line(x1: number, y1: number, x2: number, y2: number, color: Rgb = [0.75, 0.75, 0.75], width = 0.5) {
    this.ops.push(`q ${num(width)} w ${rgb(color)} RG ${num(x1)} ${num(this.height - y1)} m ${num(x2)} ${num(this.height - y2)} l S Q`);
  }

  image(name: string, x: number, y: number, w: number, h: number) {
    this.images.add(name);
    this.ops.push(`q ${num(w)} 0 0 ${num(h)} ${num(x)} ${num(this.height - y - h)} cm /${name} Do Q`);
  }
}

interface ImageObj { name: string; input: PdfImageInput }

const pdfDate = (ms: number) => {
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, '0');
  return `D:${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
};
/** A PDF text string (Info dictionary) as UTF-16BE with its byte-order mark, so any name survives. */
const textString = (s: string) => {
  const b = Buffer.alloc(2 + s.length * 2);
  b.writeUInt16BE(0xfeff, 0);
  for (let i = 0; i < s.length; i++) b.writeUInt16BE(s.charCodeAt(i), 2 + i * 2);
  return `<${b.toString('hex').toUpperCase()}>`;
};

/** A six-letter subset tag from the font's name and its glyphs (deterministic; FNV-1a). */
function subsetTag(name: string, gids: number[]): string {
  let h = 0x811c9dc5;
  const mix = (x: number) => { h ^= x & 0xff; h = Math.imul(h, 0x01000193) >>> 0; };
  for (const ch of name) mix(ch.charCodeAt(0));
  for (const g of gids) { mix(g >> 8); mix(g); }
  let t = '';
  for (let i = 0; i < 6; i++) { t += String.fromCharCode(65 + (h % 26)); h = Math.floor(h / 26); }
  return t;
}

/** A code point as UTF-16BE hex, for a ToUnicode entry. */
function utf16Hex(cp: number): string {
  const s = String.fromCodePoint(cp);
  let out = '';
  for (let i = 0; i < s.length; i++) out += s.charCodeAt(i).toString(16).toUpperCase().padStart(4, '0');
  return out;
}

/** The ToUnicode CMap: each drawn glyph id back to its character. */
function toUnicodeCmap(glyphs: Map<number, number>): string {
  const entries = [...glyphs.entries()].sort((a, b) => a[0] - b[0]);
  const blocks: string[] = [];
  for (let i = 0; i < entries.length; i += 100) {
    const chunk = entries.slice(i, i + 100);
    blocks.push(`${chunk.length} beginbfchar\n${chunk.map(([g, cp]) => `<${g.toString(16).toUpperCase().padStart(4, '0')}> <${utf16Hex(cp)}>`).join('\n')}\nendbfchar`);
  }
  return [
    '/CIDInit /ProcSet findresource begin', '12 dict begin', 'begincmap',
    '/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def', '/CMapName /Adobe-Identity-UCS def', '/CMapType 2 def',
    '1 begincodespacerange', '<0000> <FFFF>', 'endcodespacerange', ...blocks,
    'endcmap', 'CMapName currentdict /CMap defineresource pop', 'end', 'end',
  ].join('\n');
}

/** The /W array: runs of consecutive glyph ids with their widths in 1/1000 em. */
function widthsArray(font: TrueTypeFont, gids: number[]): string {
  const runs: string[] = [];
  let i = 0;
  while (i < gids.length) {
    let j = i;
    while (j + 1 < gids.length && gids[j + 1] === gids[j] + 1) j++;
    runs.push(`${gids[i]} [${gids.slice(i, j + 1).map((g) => glyphWidth(font, g)).join(' ')}]`);
    i = j + 1;
  }
  return `[${runs.join(' ')}]`;
}

export class PdfDocument {
  readonly pages: PdfPage[] = [];
  private readonly imgs: ImageObj[] = [];
  private readonly use: FontUse | null;

  constructor(private readonly meta: { title: string; createdAt: number; producer?: string; fonts?: PdfFonts | null }) {
    this.use = meta.fonts ? { fonts: meta.fonts, glyphs: [new Map(), new Map()] } : null;
  }

  /** The embedded fonts this document measures and draws with, or null (Helvetica only). */
  get fonts(): PdfFonts | null { return this.use?.fonts ?? null; }

  addPage(): PdfPage {
    const p = new PdfPage(this.use);
    this.pages.push(p);
    return p;
  }

  /** Register a picture and get the name to draw it by. */
  addImage(input: PdfImageInput): string {
    const name = `Im${this.imgs.length + 1}`;
    this.imgs.push({ name, input });
    return name;
  }

  /** The finished file. Every offset in the cross-reference table is the byte offset of its object. */
  toBuffer(): Buffer {
    const chunks: Buffer[] = [];
    let size = 0;
    const offsets: number[] = [];
    const push = (b: Buffer | string) => { const buf = typeof b === 'string' ? Buffer.from(b, 'latin1') : b; chunks.push(buf); size += buf.length; };
    const obj = (id: number, body: string) => { offsets[id] = size; push(`${id} 0 obj\n${body}\nendobj\n`); };
    const stream = (id: number, dict: string, data: Buffer) => {
      offsets[id] = size;
      push(`${id} 0 obj\n<< ${dict} /Length ${data.length} >>\nstream\n`);
      push(data);
      push('\nendstream\nendobj\n');
    };

    push('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n');
    // 1 catalog, 2 pages, 3–4 fonts, 5 info, then images (and their masks), then each embedded font that was
    // drawn with (five objects each; none when nothing needed one, so such a file is 0.131's), then each page
    // and its content.
    let next = 6;
    const imageIds = new Map<string, number>();
    const maskIds = new Map<string, number>();
    for (const im of this.imgs) {
      imageIds.set(im.name, next++);
      if (im.input.kind === 'pixels' && im.input.alpha) maskIds.set(im.name, next++);
    }
    const unicodeIds: [number | null, number | null] = [null, null];
    if (this.use) for (const k of [0, 1] as const) if (this.use.glyphs[k].size) { unicodeIds[k] = next; next += 5; }
    const pageIds = this.pages.map(() => { const id = next; next += 2; return id; });

    obj(1, '<< /Type /Catalog /Pages 2 0 R >>');
    obj(2, `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${this.pages.length} >>`);
    obj(3, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
    obj(4, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
    obj(5, `<< /Title ${textString(this.meta.title)} /Producer ${textString(this.meta.producer ?? 'Rem0te')} /CreationDate (${pdfDate(this.meta.createdAt)}) >>`);
    for (const im of this.imgs) {
      const i = im.input;
      const id = imageIds.get(im.name)!;
      if (i.kind === 'jpeg') {
        stream(id, `/Type /XObject /Subtype /Image /Width ${i.width} /Height ${i.height} /ColorSpace /${i.colorSpace} /BitsPerComponent 8 /Filter /DCTDecode`, i.data);
      } else {
        const mask = maskIds.get(im.name);
        stream(id, `/Type /XObject /Subtype /Image /Width ${i.width} /Height ${i.height} /ColorSpace /${i.colorSpace} /BitsPerComponent 8 /Filter /FlateDecode${mask ? ` /SMask ${mask} 0 R` : ''}`, deflateSync(i.pixels));
        if (mask && i.alpha) stream(mask, `/Type /XObject /Subtype /Image /Width ${i.width} /Height ${i.height} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode`, deflateSync(i.alpha));
      }
    }
    for (const k of [0, 1] as const) {
      const base = unicodeIds[k];
      if (base === null || !this.use) continue;
      const font = k ? this.use.fonts.bold : this.use.fonts.regular;
      const glyphs = this.use.glyphs[k];
      const gids = [...glyphs.keys()].sort((a, b) => a - b);
      const fontName = `${subsetTag(font.postScriptName, gids)}+${font.postScriptName}`;
      const em = (v: number) => Math.round((v * 1000) / font.unitsPerEm);
      const file = subsetTrueType(font, gids);
      obj(base, `<< /Type /Font /Subtype /Type0 /BaseFont /${fontName} /Encoding /Identity-H /DescendantFonts [${base + 1} 0 R] /ToUnicode ${base + 4} 0 R >>`);
      obj(base + 1, `<< /Type /Font /Subtype /CIDFontType2 /BaseFont /${fontName} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor ${base + 2} 0 R /DW 1000 /W ${widthsArray(font, gids)} /CIDToGIDMap /Identity >>`);
      obj(base + 2, `<< /Type /FontDescriptor /FontName /${fontName} /Flags 4 /FontBBox [${font.bbox.map(em).join(' ')}] /ItalicAngle ${num(font.italicAngle)} /Ascent ${em(font.ascent)} /Descent ${em(font.descent)} /CapHeight ${em(font.capHeight)} /StemV ${font.bold ? 140 : 80} /FontFile2 ${base + 3} 0 R >>`);
      stream(base + 3, `/Filter /FlateDecode /Length1 ${file.length}`, deflateSync(file));
      stream(base + 4, '/Filter /FlateDecode', deflateSync(Buffer.from(toUnicodeCmap(glyphs), 'latin1')));
    }
    this.pages.forEach((p, n) => {
      const id = pageIds[n];
      const xo = [...p.images].map((name) => `/${name} ${imageIds.get(name)} 0 R`).join(' ');
      const uni = ([0, 1] as const).filter((k) => p.unicode[k] && unicodeIds[k] !== null).map((k) => ` /F${3 + k} ${unicodeIds[k]} 0 R`).join('');
      obj(id, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${num(p.width)} ${num(p.height)}] /Resources << /Font << /F1 3 0 R /F2 4 0 R${uni} >>${xo ? ` /XObject << ${xo} >>` : ''} >> /Contents ${id + 1} 0 R >>`);
      stream(id + 1, '/Filter /FlateDecode', deflateSync(Buffer.from(p.ops.join('\n'), 'latin1')));
    });

    const xref = size;
    const lines = ['xref', `0 ${next}`, '0000000000 65535 f '];
    for (let id = 1; id < next; id++) lines.push(`${String(offsets[id]).padStart(10, '0')} 00000 n `);
    push(`${lines.join('\n')}\ntrailer\n<< /Size ${next} /Root 1 0 R /Info 5 0 R >>\nstartxref\n${xref}\n%%EOF\n`);
    return Buffer.concat(chunks);
  }
}
