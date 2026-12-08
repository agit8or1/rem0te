import type { Config } from 'tailwindcss';

const config: Config = {
  darkMode: ['class'],
  content: [
    './pages/**/*.{js,ts,jsx,tsx,mdx}',
    './components/**/*.{js,ts,jsx,tsx,mdx}',
    './app/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  theme: {
    extend: {
      // 0.101 (UX P0-6): a desktop window big enough for the dashboard to fit
      // without scrolling and still show several rows per panel (a 1080p
      // window). Below it the dashboard's rows take their content's height and
      // the page scrolls, so no panel is squeezed to a line or two (F-6).
      screens: { fit: { raw: '(min-width: 1280px) and (min-height: 1000px)' } },
      colors: {
        border: 'hsl(var(--border))',
        input: 'hsl(var(--input))',
        ring: 'hsl(var(--ring))',
        background: 'hsl(var(--background))',
        foreground: 'hsl(var(--foreground))',
        primary: {
          DEFAULT: 'hsl(var(--primary))',
          foreground: 'hsl(var(--primary-foreground))',
          // 0.138 (ux.button-hover-contrast): a solid hover shade, 4.5:1 with its ink in both themes.
          hover: 'hsl(var(--primary-hover))',
        },
        secondary: {
          DEFAULT: 'hsl(var(--secondary))',
          foreground: 'hsl(var(--secondary-foreground))',
        },
        destructive: {
          DEFAULT: 'hsl(var(--destructive))',
          foreground: 'hsl(var(--destructive-foreground))',
        },
        muted: {
          DEFAULT: 'hsl(var(--muted))',
          foreground: 'hsl(var(--muted-foreground))',
        },
        accent: {
          DEFAULT: 'hsl(var(--accent))',
          foreground: 'hsl(var(--accent-foreground))',
        },
        popover: {
          DEFAULT: 'hsl(var(--popover))',
          foreground: 'hsl(var(--popover-foreground))',
        },
        card: {
          DEFAULT: 'hsl(var(--card))',
          foreground: 'hsl(var(--card-foreground))',
        },
        // One hue per meaning (globals.css). text-status-x: readable words; bg-status-x-soft: the tint behind them;
        // bg-status-x-base: a fill, icon or bar (3:1, non-text). Always with a word or an accessible name.
        status: {
          info: { DEFAULT: 'hsl(var(--status-info))', base: 'hsl(var(--status-info-base))', soft: 'hsl(var(--status-info-soft))' },
          success: { DEFAULT: 'hsl(var(--status-success))', base: 'hsl(var(--status-success-base))', soft: 'hsl(var(--status-success-soft))' },
          warning: { DEFAULT: 'hsl(var(--status-warning))', base: 'hsl(var(--status-warning-base))', soft: 'hsl(var(--status-warning-soft))' },
          critical: { DEFAULT: 'hsl(var(--status-critical))', base: 'hsl(var(--status-critical-base))', soft: 'hsl(var(--status-critical-soft))' },
          pending: { DEFAULT: 'hsl(var(--status-pending))', base: 'hsl(var(--status-pending-base))', soft: 'hsl(var(--status-pending-soft))' },
          unknown: { DEFAULT: 'hsl(var(--status-unknown))', base: 'hsl(var(--status-unknown-base))', soft: 'hsl(var(--status-unknown-soft))' },
        },
      },
      borderRadius: {
        lg: 'var(--radius)',
        md: 'calc(var(--radius) - 2px)',
        sm: 'calc(var(--radius) - 4px)',
      },
    },
  },
  plugins: [],
};

export default config;
