import { inflateSync } from 'node:zlib';
import type { PdfImageInput } from './pdf';

/**
 * The report logo (0.131, sec.reports): what may be stored, and how it is
 * turned into a picture for the PDF.
 *
 * A logo is a PNG or a JPEG by its magic bytes only (`sniffLogo`), never by
 * a declared type or a file name, as chat attachments are judged (§44). SVG,
 * GIF, WebP and anything else are refused: SVG is a document that can carry
 * script, and the others PDF cannot draw without decoding. The whole file is
 * decoded when it is uploaded (`decodeLogo`), so a file this module cannot
 * draw is refused then, not when a report is due. It is stored in the
 * database and nothing is ever fetched from a URL.
 *
 * Pure: its imports are node:zlib and a type. No clock, environment or file.
 */

export const LOGO_TYPES = ['image/png', 'image/jpeg'] as const;
export type LogoType = (typeof LOGO_TYPES)[number];
/** At most 256 KB stored (0120's CHECK holds the same number). */
export const LOGO_MAX_BYTES = 262_144;
/** Each side at most 2000 pixels, and at most four million pixels decoded. */
export const LOGO_MAX_SIDE = 2000;
export const LOGO_MAX_PIXELS = 4_000_000;

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/** PNG or JPEG by the file's first bytes, or null. */
export function sniffLogo(b: Buffer): LogoType | null {
  if (b.length >= 8 && b.subarray(0, 8).equals(PNG_SIG)) return 'image/png';
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  return null;
}

export type DecodedLogo = { ok: true; type: LogoType; width: number; height: number; image: PdfImageInput };
export type LogoRefusal = { ok: false; code: string; message: string };

const refuse = (code: string, message: string): LogoRefusal => ({ ok: false, code, message });

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(b: Buffer): number {
  let c = 0xffffffff;
  for (const x of b) c = CRC_TABLE[(c ^ x) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const sideOk = (w: number, h: number) => w >= 1 && h >= 1 && w <= LOGO_MAX_SIDE && h <= LOGO_MAX_SIDE && w * h <= LOGO_MAX_PIXELS;

/** Decode a stored or uploaded logo into a picture the PDF writer can draw, or say why not. */
export function decodeLogo(b: Buffer): DecodedLogo | LogoRefusal {
  if (b.length === 0) return refuse('LOGO_EMPTY', 'The file is empty.');
  if (b.length > LOGO_MAX_BYTES) return refuse('LOGO_TOO_LARGE', `A logo is at most ${LOGO_MAX_BYTES / 1024} KB.`);
  const type = sniffLogo(b);
  if (type === 'image/png') return decodePng(b);
  if (type === 'image/jpeg') return decodeJpeg(b);
  return refuse('LOGO_NOT_AN_IMAGE', 'A logo must be a PNG or JPEG file (SVG, GIF and WebP are not accepted).');
}

// ── JPEG: read the frame header; the data goes into the PDF as it is ────────

function decodeJpeg(b: Buffer): DecodedLogo | LogoRefusal {
  let i = 2;
  while (i + 4 <= b.length) {
    if (b[i] !== 0xff) return refuse('LOGO_UNREADABLE', 'The JPEG file is damaged.');
    const m = b[i + 1];
    if (m === 0xff) { i++; continue; }
    if (m === 0xd8 || m === 0x01 || (m >= 0xd0 && m <= 0xd7)) { i += 2; continue; }
    if (m === 0xd9 || m === 0xda) break;
    const len = b.readUInt16BE(i + 2);
    if (len < 2 || i + 2 + len > b.length) return refuse('LOGO_UNREADABLE', 'The JPEG file is damaged.');
    // Baseline, extended sequential and progressive Huffman frames only (PDF's DCTDecode).
    if (m === 0xc0 || m === 0xc1 || m === 0xc2) {
      if (len < 8) return refuse('LOGO_UNREADABLE', 'The JPEG file is damaged.');
      const precision = b[i + 4], height = b.readUInt16BE(i + 5), width = b.readUInt16BE(i + 7), comps = b[i + 9];
      if (precision !== 8) return refuse('LOGO_UNSUPPORTED', 'Only 8-bit JPEG files are accepted.');
      if (comps !== 1 && comps !== 3) return refuse('LOGO_UNSUPPORTED', 'Only greyscale or RGB JPEG files are accepted (not CMYK).');
      if (!sideOk(width, height)) return refuse('LOGO_TOO_LARGE', `A logo is at most ${LOGO_MAX_SIDE} × ${LOGO_MAX_SIDE} pixels.`);
      return { ok: true, type: 'image/jpeg', width, height, image: { kind: 'jpeg', width, height, colorSpace: comps === 1 ? 'DeviceGray' : 'DeviceRGB', data: b } };
    }
    if ((m >= 0xc3 && m <= 0xcf) && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) return refuse('LOGO_UNSUPPORTED', 'This kind of JPEG (lossless or arithmetic-coded) is not accepted.');
    i += 2 + len;
  }
  return refuse('LOGO_UNREADABLE', 'The JPEG file has no frame header.');
}

// ── PNG: every chunk checked, the pixels decoded ────────────────────────────

function paeth(a: number, b: number, c: number) {
  const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
}

function decodePng(b: Buffer): DecodedLogo | LogoRefusal {
  let i = 8;
  let ihdr: Buffer | null = null;
  let plte: Buffer | null = null;
  let trns: Buffer | null = null;
  const idat: Buffer[] = [];
  let ended = false;
  while (i + 12 <= b.length) {
    const len = b.readUInt32BE(i);
    const type = b.toString('latin1', i + 4, i + 8);
    if (len > b.length || i + 12 + len > b.length) return refuse('LOGO_UNREADABLE', 'The PNG file is damaged.');
    const data = b.subarray(i + 8, i + 8 + len);
    if (crc32(b.subarray(i + 4, i + 8 + len)) !== b.readUInt32BE(i + 8 + len)) return refuse('LOGO_UNREADABLE', 'The PNG file is damaged (a checksum does not match).');
    if (type === 'IHDR') ihdr = data;
    else if (type === 'PLTE') plte = data;
    else if (type === 'tRNS') trns = data;
    else if (type === 'IDAT') idat.push(data);
    else if (type === 'IEND') { ended = true; break; }
    i += 12 + len;
  }
  if (!ihdr || ihdr.length !== 13 || !ended || !idat.length) return refuse('LOGO_UNREADABLE', 'The PNG file is damaged.');
  const width = ihdr.readUInt32BE(0), height = ihdr.readUInt32BE(4);
  const depth = ihdr[8], ct = ihdr[9], interlace = ihdr[12];
  if (ihdr[10] !== 0 || ihdr[11] !== 0) return refuse('LOGO_UNREADABLE', 'The PNG file is damaged.');
  if (!sideOk(width, height)) return refuse('LOGO_TOO_LARGE', `A logo is at most ${LOGO_MAX_SIDE} × ${LOGO_MAX_SIDE} pixels.`);
  if (interlace !== 0) return refuse('LOGO_UNSUPPORTED', 'Interlaced PNG files are not accepted. Save it without interlacing.');
  const channels = ({ 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 } as Record<number, number>)[ct];
  if (channels === undefined) return refuse('LOGO_UNREADABLE', 'The PNG file is damaged.');
  if (ct === 3 ? ![1, 2, 4, 8].includes(depth) : depth !== 8) return refuse('LOGO_UNSUPPORTED', 'Only 8-bit PNG files (or palette PNGs) are accepted.');
  if (ct === 3 && (!plte || plte.length % 3 !== 0 || plte.length === 0)) return refuse('LOGO_UNREADABLE', 'The PNG file has no palette.');

  const bitsPerPixel = depth * channels;
  const stride = Math.ceil((width * bitsPerPixel) / 8);
  const bpp = Math.max(1, bitsPerPixel >> 3);
  const expected = height * (stride + 1);
  let raw: Buffer;
  try { raw = inflateSync(Buffer.concat(idat), { maxOutputLength: expected }); } catch { return refuse('LOGO_UNREADABLE', 'The PNG file is damaged (its pixels do not decompress).'); }
  if (raw.length !== expected) return refuse('LOGO_UNREADABLE', 'The PNG file is damaged (wrong amount of pixel data).');

  // Undo each row's filter (PNG §9).
  const out = Buffer.alloc(height * stride);
  for (let y = 0; y < height; y++) {
    const f = raw[y * (stride + 1)];
    const src = y * (stride + 1) + 1, dst = y * stride, prev = dst - stride;
    if (f > 4) return refuse('LOGO_UNREADABLE', 'The PNG file is damaged (an unknown row filter).');
    for (let x = 0; x < stride; x++) {
      const a = x >= bpp ? out[dst + x - bpp] : 0;
      const up = y > 0 ? out[prev + x] : 0;
      const c = x >= bpp && y > 0 ? out[prev + x - bpp] : 0;
      const v = raw[src + x];
      out[dst + x] = (f === 0 ? v : f === 1 ? v + a : f === 2 ? v + up : f === 3 ? v + ((a + up) >> 1) : v + paeth(a, up, c)) & 0xff;
    }
  }

  const n = width * height;
  const color = ct === 0 || ct === 4 ? 1 : 3;
  const pixels = Buffer.alloc(n * color);
  const alpha = Buffer.alloc(n, 0xff);
  let hasAlpha = false;
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const p = y * width + x;
      const row = y * stride;
      if (ct === 3) {
        const bit = x * depth;
        const idx = (out[row + (bit >> 3)] >> (8 - depth - (bit & 7))) & ((1 << depth) - 1);
        if (idx * 3 + 2 >= plte!.length) return refuse('LOGO_UNREADABLE', 'The PNG file is damaged (a colour outside its palette).');
        plte!.copy(pixels, p * 3, idx * 3, idx * 3 + 3);
        if (trns && idx < trns.length) { alpha[p] = trns[idx]; if (trns[idx] !== 0xff) hasAlpha = true; }
      } else {
        const o = row + x * channels;
        if (color === 1) pixels[p] = out[o];
        else { pixels[p * 3] = out[o]; pixels[p * 3 + 1] = out[o + 1]; pixels[p * 3 + 2] = out[o + 2]; }
        if (ct === 4 || ct === 6) { alpha[p] = out[o + channels - 1]; if (alpha[p] !== 0xff) hasAlpha = true; }
      }
    }
  }
  return {
    ok: true, type: 'image/png', width, height,
    image: { kind: 'pixels', width, height, colorSpace: color === 1 ? 'DeviceGray' : 'DeviceRGB', pixels, alpha: hasAlpha ? alpha : null },
  };
}
