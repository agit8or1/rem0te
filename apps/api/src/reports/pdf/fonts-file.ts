import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { PdfFonts } from './pdf';
import { parseTrueType } from './truetype';

/**
 * The embedded report fonts (0.151, sec.reports-unicode;
 * docs/security-reports.md): DejaVu Sans and DejaVu Sans Bold, committed in
 * ./fonts with their licence (./fonts/LICENSE, Bitstream Vera; DejaVu's
 * changes are public domain).
 *
 * The one place a font file is read. Both files are read once, when this
 * module is first loaded (at start), from beside the compiled module
 * (nest-cli.json copies ./fonts into dist), never from a system font
 * directory, never fetched and never read again. Their SHA-256 is not
 * checked here: they are part of the build, as the code is.
 *
 * If a file is missing or unreadable, `REPORT_FONTS` is null and the reason
 * is in `REPORT_FONTS_ERROR`: reports are still made, with Helvetica, and a
 * character it cannot show prints as "?" (0.131's behaviour). The service
 * logs that once.
 */

export const REPORT_FONT_FILES = { regular: 'DejaVuSans.ttf', bold: 'DejaVuSans-Bold.ttf' } as const;

function load(): { fonts: PdfFonts | null; error: string | null } {
  try {
    const dir = join(__dirname, 'fonts');
    return {
      fonts: {
        regular: parseTrueType(readFileSync(join(dir, REPORT_FONT_FILES.regular))),
        bold: parseTrueType(readFileSync(join(dir, REPORT_FONT_FILES.bold))),
      },
      error: null,
    };
  } catch (e) {
    return { fonts: null, error: e instanceof Error ? e.message : String(e) };
  }
}

const loaded = load();
export const REPORT_FONTS: PdfFonts | null = loaded.fonts;
export const REPORT_FONTS_ERROR: string | null = loaded.error;
