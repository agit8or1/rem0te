/**
 * Playwright for the screen-reader lab (0.159). withGuidepup runs one test at
 * a time in a headed browser: a screen reader is one per machine, and it does
 * not read a headless page. Chromium on both readers: Chrome is a browser
 * NVDA and VoiceOver users run, and it moves Tab through every control on
 * macOS, which Playwright's WebKit does not without Option.
 */
import { devices } from '@playwright/test';
import { withGuidepup } from '@guidepup/playwright';

export default withGuidepup({
  testDir: '.',
  testMatch: /sr\.spec\.mjs$/,
  reportSlowTests: null,
  timeout: 10 * 60 * 1000,
  retries: 0,
  reporter: [['list']],
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 } } }],
});
