/**
 * The design system's showcase (0.99, UX P0-2): which variables it draws and
 * how a swatch reads its value. Pure: no import, no clock, no request. The
 * values themselves are read from the page's own computed style, so the
 * showcase always shows what shipped, in whichever theme is on.
 */

export type SwatchKind = 'surface' | 'text' | 'line' | 'fill';
export interface Swatch { name: string; label: string; kind: SwatchKind; on?: string }

/** Every colour variable the console uses, grouped as UI_DESIGN_SYSTEM.md describes them. */
export const SWATCH_GROUPS: { title: string; swatches: Swatch[] }[] = [
  {
    title: 'Surfaces',
    swatches: [
      { name: 'background', label: 'Page background', kind: 'surface' },
      { name: 'card', label: 'Card', kind: 'surface' },
      { name: 'popover', label: 'Popover, menu', kind: 'surface' },
      { name: 'muted', label: 'Muted, secondary', kind: 'surface' },
      { name: 'nav-bg', label: 'Navigation', kind: 'surface' },
    ],
  },
  {
    title: 'Text',
    swatches: [
      { name: 'foreground', label: 'Text', kind: 'text', on: 'card' },
      { name: 'muted-foreground', label: 'Muted text', kind: 'text', on: 'card' },
      { name: 'primary', label: 'Link, primary', kind: 'text', on: 'card' },
      { name: 'destructive', label: 'Error text', kind: 'text', on: 'card' },
    ],
  },
  {
    title: 'Lines and focus',
    swatches: [
      { name: 'border', label: 'Divider (decorative)', kind: 'line', on: 'card' },
      { name: 'input', label: 'Input outline', kind: 'line', on: 'card' },
      { name: 'ring', label: 'Focus ring', kind: 'line', on: 'card' },
    ],
  },
  {
    title: 'Fills with ink',
    swatches: [
      { name: 'primary', label: 'Primary button', kind: 'fill', on: 'primary-foreground' },
      { name: 'destructive', label: 'Destructive button', kind: 'fill', on: 'destructive-foreground' },
    ],
  },
];

export const STATUSES = ['info', 'success', 'warning', 'critical', 'pending', 'unknown'] as const;
export type Status = (typeof STATUSES)[number];
export const STATUS_WORD: Record<Status, string> = {
  info: 'Information', success: 'Healthy', warning: 'Needs attention', critical: 'Failed', pending: 'Waiting', unknown: 'Unknown',
};

/** An HSL triple as globals.css writes it ("214.3 46.7% 97.1%"), or a hex colour, to [r, g, b]. Null otherwise. */
export function cssColorToRgb(value: string): [number, number, number] | null {
  const v = value.trim();
  const hsl = /^([\d.]+)\s+([\d.]+)%\s+([\d.]+)%$/.exec(v);
  if (hsl) {
    const h = Number(hsl[1]), s = Number(hsl[2]) / 100, l = Number(hsl[3]) / 100;
    const k = (n: number) => (n + h / 30) % 12, a = s * Math.min(l, 1 - l);
    return [0, 8, 4].map((n) => Math.round(255 * (l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1)))))) as [number, number, number];
  }
  const hex = /^#([0-9a-f]{6})$/i.exec(v);
  if (hex) return [0, 2, 4].map((i) => parseInt(hex[1].slice(i, i + 2), 16)) as [number, number, number];
  return null;
}

export function rgbToHex(rgb: [number, number, number]): string {
  return `#${rgb.map((x) => x.toString(16).padStart(2, '0')).join('').toUpperCase()}`;
}

function lum([r, g, b]: [number, number, number]): number {
  const lin = (c: number) => { const x = c / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

/** WCAG 2.x contrast of two colours, 1 to 21. */
export function contrast(a: [number, number, number], b: [number, number, number]): number {
  const [x, y] = [lum(a), lum(b)].sort((m, n) => n - m);
  return (x + 0.05) / (y + 0.05);
}

/**
 * What a swatch's ratio must reach: text and a fill's ink 4.5:1, the focus
 * ring 3:1. A divider is decorative, and an input's outline is not its only
 * cue (inputs also change background), so neither has a floor.
 */
export function required(s: Swatch): number | null {
  if (s.kind === 'text' || s.kind === 'fill') return 4.5;
  if (s.kind === 'line') return s.name === 'ring' ? 3 : null;
  return null;
}
