import { deflateSync } from 'node:zlib';

/**
 * A small PDF 1.4 writer (0.131, sec.reports; docs/security-reports.md).
 *
 * Why it exists: Rem0te had no PDF output and no PDF library, and the
 * design's "server-side HTML-to-PDF renderer" means a headless browser on
 * the portal host. A report needs text, rules, shaded table rows and one
 * picture, which PDF draws natively, so this writes them directly: no
 * production dependency, no browser, nothing fetched, no font file.
 *
 * Pure: its one import is node:zlib (to compress page streams and pixels).
 * It reads no clock (the creation date is passed in), no environment and no
 * file. The two fonts are PDF's built-in Helvetica and Helvetica-Bold in
 * WinAnsiEncoding; a character WinAnsi cannot show is drawn as "?", never
 * dropped silently (embedding a Unicode font is a roadmap item,
 * `sec.reports-unicode`).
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

/** The width of a string in points at a size, as the PDF will draw it. */
export function textWidth(s: string, size: number, bold = false): number {
  let w = 0;
  for (const b of winAnsi(s)) w += charWidth(b, bold);
  return (w * size) / 1000;
}

/** Cut a string to fit a width, ending in "…" when it was cut. */
export function fitText(s: string, maxWidth: number, size: number, bold = false): string {
  if (textWidth(s, size, bold) <= maxWidth) return s;
  const chars = [...s];
  while (chars.length > 0 && textWidth(`${chars.join('')}…`, size, bold) > maxWidth) chars.pop();
  return chars.length ? `${chars.join('').trimEnd()}…` : '';
}

/** Break text into lines no wider than maxWidth, at spaces; a word wider than a line is broken by character. */
export function wrapText(s: string, maxWidth: number, size: number, bold = false): string[] {
  const lines: string[] = [];
  for (const para of s.split(/\r?\n/)) {
    let line = '';
    for (const word of para.split(/\s+/).filter(Boolean)) {
      const next = line ? `${line} ${word}` : word;
      if (textWidth(next, size, bold) <= maxWidth) { line = next; continue; }
      if (line) lines.push(line);
      if (textWidth(word, size, bold) <= maxWidth) { line = word; continue; }
      let part = '';
      for (const ch of word) {
        if (textWidth(part + ch, size, bold) > maxWidth && part) { lines.push(part); part = ch; } else part += ch;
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

export class PdfPage {
  /** The page's drawing operators, in order. */
  readonly ops: string[] = [];
  readonly images = new Set<string>();
  readonly width = A4.width;
  readonly height = A4.height;

  /** Text with its baseline at y (from the top). With `width`, aligned within [x, x + width]. */
  text(x: number, y: number, s: string, o: TextOptions = {}) {
    const size = o.size ?? 10;
    const bold = o.bold ?? false;
    const bytes = winAnsi(s);
    if (!bytes.length) return;
    let dx = x;
    if (o.width !== undefined && o.align && o.align !== 'left') {
      const w = textWidth(s, size, bold);
      dx = o.align === 'right' ? x + o.width - w : x + (o.width - w) / 2;
    }
    this.ops.push(`BT /${bold ? 'F2' : 'F1'} ${num(size)} Tf ${rgb(o.color ?? [0, 0, 0])} rg ${num(dx)} ${num(this.height - y)} Td ${hex(bytes)} Tj ET`);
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

export class PdfDocument {
  readonly pages: PdfPage[] = [];
  private readonly imgs: ImageObj[] = [];

  constructor(private readonly meta: { title: string; createdAt: number; producer?: string }) {}

  addPage(): PdfPage {
    const p = new PdfPage();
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
    // 1 catalog, 2 pages, 3–4 fonts, 5 info, then images (and their masks), then each page and its content.
    let next = 6;
    const imageIds = new Map<string, number>();
    const maskIds = new Map<string, number>();
    for (const im of this.imgs) {
      imageIds.set(im.name, next++);
      if (im.input.kind === 'pixels' && im.input.alpha) maskIds.set(im.name, next++);
    }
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
    this.pages.forEach((p, n) => {
      const id = pageIds[n];
      const xo = [...p.images].map((name) => `/${name} ${imageIds.get(name)} 0 R`).join(' ');
      obj(id, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${num(p.width)} ${num(p.height)}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >>${xo ? ` /XObject << ${xo} >>` : ''} >> /Contents ${id + 1} 0 R >>`);
      stream(id + 1, '/Filter /FlateDecode', deflateSync(Buffer.from(p.ops.join('\n'), 'latin1')));
    });

    const xref = size;
    const lines = ['xref', `0 ${next}`, '0000000000 65535 f '];
    for (let id = 1; id < next; id++) lines.push(`${String(offsets[id]).padStart(10, '0')} 00000 n `);
    push(`${lines.join('\n')}\ntrailer\n<< /Size ${next} /Root 1 0 R /Info 5 0 R >>\nstartxref\n${xref}\n%%EOF\n`);
    return Buffer.concat(chunks);
  }
}
