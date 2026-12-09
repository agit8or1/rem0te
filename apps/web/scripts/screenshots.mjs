#!/usr/bin/env node
// Rem0te documentation screenshot pipeline.
//
// - Seeds a fresh platform-admin user in the dev DB.
// - Uses Playwright (headless Chromium) against the isolated docs stack (default http://127.0.0.1:4000).
// - Captures in light theme. THEMES below says why dark is not written.
// - Writes to docs/screenshots/{page}-{theme}.png.
// - Cleans up the throwaway user at the end.
//
// Uses fictional demo data only. Redacts any accidentally-visible strings
// matching common credential patterns (ghp_*, rk_*, etc.) via CSS masking
// before capture. Never runs against production.
//
// Usage:  cd apps/web && DATABASE_URL=postgresql://…/reboot_remote_docs WEB_URL=http://127.0.0.1:4000 node scripts/screenshots.mjs
//         ONLY=guide/alerts,guide/docs-index  (optional: capture just these)

import { chromium } from 'playwright';
import { createRequire } from 'module';
import { randomBytes } from 'crypto';
import { mkdir } from 'fs/promises';
import { fileURLToPath } from 'url';
import path from 'path';
import { applyMasks } from './capture-masks.mjs';

// Playwright lives in apps/web; Prisma and argon2 live in apps/api. Rather than
// duplicate either dependency, resolve the API-side ones against the API's own
// package root.
const HERE = path.dirname(fileURLToPath(import.meta.url));
const apiRequire = createRequire(path.resolve(HERE, '../../api/package.json'));
const { PrismaClient } = apiRequire('@prisma/client');
const argon2 = apiRequire('argon2');

const prisma = new PrismaClient();

const WEB = process.env.WEB_URL ?? 'http://127.0.0.1:4000';

// This script seeds a user (and, on an empty database, demo businesses) and
// changes relay settings for the run. Refuse anything that could be live —
// the same guard as capture-media.mjs, plus the database name the demo-data
// module insists on. See docs/screenshots.md ("Regenerating these").
if (/:(3000|443)\b/.test(WEB) || /^https:\/\//.test(WEB)) {
  throw new Error(`Refusing to capture against ${WEB} — point WEB_URL at the isolated demo stack`);
}
if (!(process.env.DATABASE_URL ?? '').includes('reboot_remote_docs')) {
  throw new Error('Refusing to run: DATABASE_URL is not the reboot_remote_docs database');
}
const OUT_DIR = process.env.OUT_DIR ?? path.resolve(HERE, '../../../docs/screenshots');
const VIEWPORT = { width: 1440, height: 900 };
// The Patches tab has two schedule choices (the restart card's and the install
// card's); this is the install card's.
const INSTALL_CHOICE = '[data-testid="schedule-choice"]:has([data-testid="schedule-use-policy-window"])';

// Only pages that docs/*.md actually embed are captured. Everything else was
// being written, committed and shipped into apps/web/public/docs-img without a
// single reference to it — 34 files and 3.6 MB of it. Adding a page back is one
// line here plus the `![...](screenshots/<name>-light.png)` that uses it; a
// capture nobody references is the state this list is meant to prevent.
const PAGES = [
  { path: '/about', name: 'updates' },
];

/**
 * Pages captured with numbered callouts drawn over them.
 *
 * The guide shots were made by hand once and then could not be regenerated,
 * so they went stale the moment the navigation changed — one of them still
 * highlighted a menu entry that had moved. Marking up in the browser means
 * they are rebuilt with everything else.
 *
 * `find` is a CSS selector, or { text } to match an element by its content
 * when there is nothing stable to select on.
 */
const CALLOUT_PAGES = [
  {
    // 0.36: signed out, so it is captured in the clean context below. It had
    // been made by hand in 0.13 and never regenerated, so it still showed
    // white text on the accent band — 3.7:1 on the default blue.
    name: 'guide/tech-01-signin',
    signedOut: true,
    path: '/login',
    before: async (page) => { await page.waitForSelector('[data-accent-band], input[type=email]', { timeout: 15_000 }); await page.waitForTimeout(800); },
    callouts: [
      { find: 'input[type=email]' },
      { find: 'input[type=password]' },
      { find: 'button[type=submit]' },
    ],
  },
  {
    name: 'guide/tech-02-computers',
    path: '/endpoints',
    callouts: [
      { find: 'a[href="/endpoints"]' },
      // Connect is on each row and on the device's own page.
      { find: 'input[aria-label="Search devices"]' },
      { find: 'table' },
      { find: { text: 'Add device', tag: 'a' } },
    ],
  },
  {
    name: 'guide/tech-03-connect',
    path: '/my-computers',
    callouts: [
      { find: 'a[href="/my-computers"]' },
      { find: { text: 'Connect', tag: 'button' } },
    ],
  },
  {
    name: 'guide/tech-04-quick-connect',
    path: '/quick-connect',
    callouts: [
      { find: 'a[href="/quick-connect"]' },
      { find: 'input' },
    ],
  },
  {
    name: 'guide/tech-05-sessions',
    path: '/sessions',
    callouts: [
      { find: 'a[href="/sessions"]' },
      // Exact selectors: text matching is by substring, and "Connect" is
      // inside "Connected" and "Quick Connect".
      { find: '[role="tab"][id$="-trigger-connected"]' },
      { find: '[role="tab"][id$="-trigger-history"]' },
      { find: 'main .grid button' },
      { find: 'a[href="/quick-connect"]:not(nav a):not([data-section-tabs] a)' },
    ],
  },
  {
    name: 'guide/tech-06-updates',
    path: '/about',
    // The RustDesk client panel sits below the server's own version card.
    height: 1900,
    callouts: [
      { find: 'a[href="/about"]' },
      { find: { text: 'Update all outdated', tag: 'button' } },
      { find: 'button[title="Check for a newer RustDesk release"]' },
    ],
  },
  {
    name: 'guide/downloads',
    path: '/downloads',
    callouts: [
      { find: 'a[href="/downloads"]' },
      { find: { text: 'Set up this computer for Connect' } },
      { find: { text: 'RustDesk client, preconfigured' } },
      { find: { text: 'RustDesk client, unconfigured' } },
    ],
  },
  {
    name: 'guide/docs',
    path: '/docs',
    callouts: [
      { find: '[data-testid="nav-docs"]' },
      { find: 'input[aria-label="Search the documentation"]' },
      { find: '[data-testid="docs-index"] section' },
    ],
  },
  // 0.29 — documentation search with highlighted results.
  {
    name: 'guide/docs-search',
    path: '/docs',
    before: async (page) => { await page.fill('[data-testid="docs-search"]', 'maintenance window'); await page.waitForTimeout(400); },
    callouts: [
      { find: '[data-testid="docs-search"]' },
      { find: '[data-testid="docs-results"] a' },
    ],
  },
  {
    name: 'guide/docs-article',
    height: 1100,
    path: '/docs/monitoring',
    callouts: [
      { find: 'nav[aria-label="Documentation"]' },
      { find: '[data-testid="docs-toc"]' },
      { find: { text: 'min read', tag: 'span' } },
    ],
  },
  // 0.29 — monitoring and alerts.
  {
    name: 'guide/alerts',
    height: 1700,
    path: '/alerts',
    before: async (page) => {
      await page.waitForSelector('text=Tacoma warehouse', { timeout: 15_000 });
      await page.click('button:has-text("Tacoma warehouse")');
      await page.waitForSelector('[data-testid="alert-detail"]', { timeout: 10_000 });
      await page.waitForTimeout(500);
    },
    callouts: [
      { find: 'a[href="/alerts"]' },
      { find: '[data-testid="alerts-summary"]' },
      { find: '[data-testid="alerts-filters"]' },
      { find: { text: 'Devices in this outage' } },
      { find: { text: 'Acknowledge', tag: 'button' } },
    ],
  },
  {
    name: 'guide/monitoring-settings',
    path: '/settings/monitoring',
    before: async (page) => {
      await page.waitForSelector('#mon-business', { timeout: 15_000 });
      await page.selectOption('#mon-business', { label: 'Harbor Logistics' });
      await page.waitForSelector('text=Label printing', { timeout: 10_000 });
      await page.waitForTimeout(500);
    },
    callouts: [
      { find: '#mon-business' },
      { find: '[role="tablist"]' },
      { find: { text: 'Add recommended', tag: 'button' } },
      { find: { text: 'overridden below', tag: 'div' } },
      { find: { text: 'Switch off for this customer', tag: 'button' } },
    ],
  },
  {
    name: 'guide/monitoring-notify',
    // 1250 from 0.36: the outbound-email notice (0.34) pushed the ClientSt0r
    // row and Save below a 1000 px window, so callouts 3–4 drew off the page.
    height: 1250,
    path: '/settings/monitoring',
    before: async (page) => {
      await page.waitForSelector('[role="tablist"]', { timeout: 15_000 });
      await page.click('[role="tab"]:has-text("Notifications")');
      await page.waitForSelector('[data-testid="mon-policy"] input', { timeout: 10_000 });
      await page.waitForTimeout(400);
    },
    callouts: [
      { find: { text: 'Level 1', tag: 'div' } },
      { find: { text: 'Level 2', tag: 'div' } },
      { find: { text: 'Offer alerts to ClientSt0r', tag: 'label' } },
      { find: { text: 'Save', tag: 'button', exact: true } },
    ],
  },
  {
    name: 'guide/endpoint-monitoring',
    height: 1500,
    path: '@endpoint:HARB-DISPATCH-01?tab=monitoring',
    before: async (page) => { await page.waitForSelector('[data-testid="endpoint-monitoring"]', { timeout: 15_000 }); await page.waitForTimeout(500); },
    callouts: [
      { find: '[role="tab"][data-state="active"]' },
      { find: '[data-testid="mon-alerts"]' },
      { find: '[data-testid="mon-effect"]' },
      { find: '[data-testid="mon-changes"]' },
    ],
  },
  {
    name: 'guide/api-keys',
    height: 1000,
    path: '/settings/api-keys',
    before: async (page) => {
      await page.waitForSelector('#ak-business', { timeout: 15_000 });
      await page.selectOption('#ak-business', { label: 'Harbor Logistics' });
      await page.fill('#ak-name', 'PSA sync');
      await page.waitForTimeout(400);
    },
    callouts: [
      { find: '#ak-business' },
      { find: '#ak-name' },
      { find: '[data-testid="apikey-create"] fieldset' },
      { find: { text: 'Create key', tag: 'button' } },
      { find: '[data-testid="apikey-list"]' },
    ],
  },
  // ── 0.31–0.33: the workbench ────────────────────────────────────────────
  {
    // From 0.35 the map is in the dashboard's grid; scrollIntoView is a no-op
    // at this height and kept for narrower runs.
    name: 'guide/dashboard-map',
    height: 1000,
    path: '/dashboard',
    before: async (page) => {
      await page.waitForSelector('[data-testid="dashboard-map"]', { timeout: 15_000 });
      await page.evaluate(() => document.querySelector('[data-testid="dashboard-map"]').scrollIntoView({ block: 'end' }));
      await page.waitForTimeout(3000);
    },
    callouts: [
      { find: '[data-testid="dashboard-map"]' },
      { find: { text: 'Hide device locations', tag: 'button' } },
    ],
  },
  {
    name: 'guide/device-list',
    path: '/endpoints',
    before: async (page) => {
      await page.waitForSelector('table', { timeout: 15_000 });
      for (const n of ['ACF-CAD-WS', 'ACF-SHOPFLOOR-1', 'CASC-AUDIT-02']) {
        await page.check(`input[aria-label="Select ${n}"]`).catch(() => {});
      }
      await page.waitForSelector('[aria-label="Bulk actions"]', { timeout: 10_000 });
      // Checking a box scrolls it into view; put every scroller back at the top.
      await page.evaluate(() => { for (const el of document.querySelectorAll('*')) if (el.scrollTop) el.scrollTop = 0; window.scrollTo(0, 0); });
      await page.waitForTimeout(400);
    },
    callouts: [
      { find: 'input[aria-label="Search devices"]' },
      { find: { text: 'Group:', tag: 'button' } },
      { find: { text: 'Views', tag: 'button' } },
      { find: { text: 'Columns', tag: 'button' } },
      { find: 'input[aria-label="Select ACF-CAD-WS"]' },
      { find: '[aria-label="Bulk actions"]' },
    ],
  },
  {
    name: 'guide/device-views',
    height: 1300,
    path: '/endpoints',
    before: async (page) => {
      await page.waitForSelector('table', { timeout: 15_000 });
      await page.click('button:has-text("Views")');
      await page.waitForSelector('[role="menu"]', { timeout: 10_000 });
      await page.waitForTimeout(400);
    },
    callouts: [
      { find: { text: 'Views', tag: 'button' } },
      { find: { text: 'Harbor — offline', tag: '[role="menuitem"]' } },
      { find: { text: 'Save', tag: '[role="menuitem"]' } },
    ],
  },
  {
    name: 'guide/search',
    path: '/dashboard',
    before: async (page) => {
      await page.waitForSelector('text=Work on next', { timeout: 15_000 });
      await page.keyboard.press('Control+k');
      await page.waitForSelector('[data-testid="global-search-input"]', { timeout: 10_000 });
      await page.fill('[data-testid="global-search-input"]', 'harb');
      await page.waitForSelector('#gs-results [role="group"]', { timeout: 10_000 });
      await page.waitForTimeout(600);
    },
    callouts: [
      { find: '[data-testid="global-search-input"]' },
      { find: '#gs-results [role="group"]' },
      { find: '#gs-results [role="group"]:nth-of-type(2)' },
    ],
  },
  {
    name: 'guide/device-overview',
    height: 1300,
    path: '@endpoint:HARB-DISPATCH-01',
    before: async (page) => { await page.waitForSelector('[data-testid="device-header"]', { timeout: 15_000 }); await page.waitForTimeout(1200); },
    callouts: [
      { find: '[data-testid="device-status"]' },
      { find: '[data-testid="device-actions"]' },
      { find: '[data-testid="attention-strip"]' },
      { find: '[role="tablist"]' },
      { find: '[data-testid="overview-patches"]' },
    ],
  },
  {
    name: 'guide/device-performance',
    height: 1000,
    path: '@endpoint:HARB-DISPATCH-01?tab=performance',
    before: async (page) => {
      await page.waitForSelector('[data-testid="performance-tab"]', { timeout: 15_000 });
      await page.click('[data-testid="metric-range-7d"]').catch(() => {});
      await page.waitForTimeout(1800);
    },
    callouts: [
      { find: '[data-testid="metric-range"]' },
      { find: { text: 'Processor', tag: 'div' }, card: true },
      { find: { text: 'Volume C: used', tag: 'div' }, card: true },
      { find: { text: 'Show as a table', tag: 'summary' } },
    ],
  },
  {
    name: 'guide/device-processes',
    height: 1000,
    path: '@endpoint:HARB-DISPATCH-01?tab=processes',
    before: async (page) => { await page.waitForSelector('[data-testid="snapshot-age"]', { timeout: 15_000 }); await page.waitForTimeout(600); },
    callouts: [
      { find: { text: 'Read-only snapshot' } },
      { find: '[data-testid="snapshot-age"]' },
      { find: '[data-testid="snapshot-refresh"]' },
      { find: 'input[aria-label="Filter processes"]' },
      { find: 'main table thead' },
      // 0.45: End process on a row (the docs stack has a signer and a published stand-in agent build).
      { find: { text: 'End process', tag: 'button' } },
    ],
  },
  {
    name: 'guide/device-services',
    height: 1000,
    path: '@endpoint:HARB-DISPATCH-01?tab=services',
    before: async (page) => {
      await page.waitForSelector('input[aria-label="Filter services"]', { timeout: 15_000 });
      await page.fill('input[aria-label="Filter services"]', 'sp');
      await page.waitForTimeout(600);
    },
    callouts: [
      { find: 'input[aria-label="Filter services"]' },
      { find: { text: 'Print Spooler', tag: 'tr' } },
      { find: '[data-testid="snapshot-refresh"]' },
      // 0.45: the row's own buttons — Start and Startup type… on a stopped Spooler.
      { find: { text: 'Startup type', tag: 'button' } },
    ],
  },
  {
    name: 'guide/device-network',
    height: 1000,
    path: '@endpoint:HARB-DISPATCH-01?tab=network',
    before: async (page) => { await page.waitForSelector('[data-testid="adapter"]', { timeout: 15_000 }); await page.waitForTimeout(600); },
    callouts: [
      { find: '[data-testid="adapter"]' },
      { find: { text: 'Disconnected' } },
      { find: '[data-testid="snapshot-refresh"]' },
    ],
  },
  {
    name: 'guide/device-patches',
    height: 1750,
    // A standard-agent computer: the key describes Install updates saying why it
    // is not available, and the Offered card, which a signed computer folds into
    // Install updates (HARB-DISPATCH-01 has a signed scan since the roster seed).
    path: '@endpoint:ACF-CAD-WS?tab=patches',
    before: async (page) => { await page.waitForSelector('[role="tab"][data-state="active"]', { timeout: 15_000 }); await page.waitForTimeout(1500); },
    callouts: [
      { find: '[role="tab"][data-state="active"]' },
      { find: { text: 'Patch status', tag: 'div' }, card: true },
      { find: { text: 'Install updates', tag: 'div' }, card: true },
      { find: { text: 'Scan now', tag: 'button' } },
      { find: { text: 'Offered', tag: 'div' }, card: true },
    ],
  },
  {
    name: 'guide/add-device-1',
    height: 1100,
    path: '/endpoints/enroll',
    before: async (page) => {
      await page.waitForSelector('#ad-business', { timeout: 15_000 });
      await page.selectOption('#ad-business', { label: 'Harbor Logistics' });
      await page.waitForTimeout(800);
      await page.selectOption('#ad-site', { label: 'Tacoma warehouse' });
      await page.check('input[name="ad-access"] >> nth=1');
      await page.waitForTimeout(400);
    },
    callouts: [
      { find: '#ad-business' },
      { find: '#ad-site' },
      { find: '[data-testid="step-place"] fieldset' },
      { find: '[data-testid="place-next"]' },
      { find: '[data-testid="step-wait"]' },
    ],
  },
  {
    name: 'guide/add-device-2',
    height: 1100,
    path: '/endpoints/enroll',
    before: async (page) => {
      await page.waitForSelector('#ad-business', { timeout: 15_000 });
      await page.selectOption('#ad-business', { label: 'Harbor Logistics' });
      await page.waitForTimeout(800);
      await page.selectOption('#ad-site', { label: 'Tacoma warehouse' });
      await page.check('input[name="ad-access"] >> nth=1');
      await page.click('[data-testid="place-next"]');
      await page.check('input[name="ad-os"] >> nth=0');
      await page.waitForTimeout(400);
    },
    callouts: [
      { find: '[data-testid="place-summary"]' },
      { find: '[role="radiogroup"][aria-label="Operating system"]' },
      { find: '[data-testid="create-stepup-note"]' },
      { find: '[data-testid="make-link"]' },
    ],
  },
  {
    // Makes a real, single-use install link in the docs database (masked
    // below), because the step that shows the command only exists once one
    // has been made. It expires unused like any other.
    name: 'guide/add-device-3',
    height: 1300,
    path: '/endpoints/enroll',
    before: async (page) => {
      await page.waitForSelector('#ad-business', { timeout: 15_000 });
      await page.selectOption('#ad-business', { label: 'Harbor Logistics' });
      await page.waitForTimeout(800);
      await page.selectOption('#ad-site', { label: 'Tacoma warehouse' });
      await page.check('input[name="ad-access"] >> nth=1');
      await page.click('[data-testid="place-next"]');
      await page.check('input[name="ad-os"] >> nth=0');
      await page.click('[data-testid="make-link"]');
      // Confirm it is you asks only when the policy says so (off by default from 0.64).
      const asked = await page.waitForSelector('#stepup-value, [data-testid="wait-waiting"]', { timeout: 15_000 });
      if (await asked.evaluate((el) => el.id === 'stepup-value')) {
        await page.fill('#stepup-value', CAPTURE_PASSWORD);
        await page.click('[role="dialog"] button[type="submit"]');
      }
      await page.waitForSelector('[data-testid="wait-waiting"]', { timeout: 15_000 });
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: '[data-testid="step-command"]' },
      { find: '[data-testid="wait-waiting"]' },
      { find: '[data-testid="step-health"]' },
    ],
  },
  {
    name: 'guide/reports',
    height: 1000,
    // /reports opens Device health from 0.104; this shot is Patch compliance.
    path: '/reports/patch-compliance',
    before: async (page) => { await page.waitForSelector('text=Coverage', { timeout: 15_000 }); await page.waitForTimeout(600); },
    callouts: [
      { find: 'main a[href="/reports/patch-compliance"]' },
      { find: 'main a[href="/reports/offline-time"]' },
      { find: { text: 'Customer', tag: 'label' } },
      { find: { text: 'Export CSV', tag: 'button' } },
      { find: { text: 'Compliant', tag: 'div' }, card: true },
    ],
  },
  {
    name: 'guide/reports-offline',
    height: 1000,
    path: '/reports/offline-time',
    before: async (page) => { await page.waitForSelector('text=Export CSV', { timeout: 15_000 }); await page.waitForTimeout(2000); },
    callouts: [
      { find: 'main select' },
      { find: 'main table' },
      { find: { text: 'Export CSV', tag: 'button' } },
    ],
  },
  {
    name: 'guide/script-library',
    height: 900,
    path: '/automation/scripts',
    before: async (page) => { await page.waitForSelector('text=Clear stuck print queue', { timeout: 15_000 }); await page.waitForTimeout(500); },
    callouts: [
      { find: { text: 'How a script runs', tag: 'div' }, card: true },
      { find: 'main select' },
      { find: { text: 'Clear stuck print queue', tag: 'a' } },
      { find: { text: 'New script', tag: 'button' } },
    ],
  },
  {
    name: 'guide/script-review',
    height: 1400,
    path: '@script:Clear stuck print queue',
    before: async (page) => { await page.waitForSelector('text=Version 2', { timeout: 15_000 }).catch(() => {}); await page.waitForTimeout(1200); },
    callouts: [
      { find: { text: 'from v1' }, card: true },
      { find: { text: 'Content SHA-256' } },
      { find: { text: 'Static checks', tag: 'div' }, card: true },
      { find: 'main pre' },
      { find: { text: 'Approve', tag: 'button', exact: true } },
    ],
  },
  {
    name: 'guide/client-updates',
    // 3400 from 0.36: the Device groups card (0.35) pushed the computers'
    // table below a 2250 px window, so callouts 5–6 drew off the page. 4300
    // from 0.50.5: the every-business agent card (0.46) pushed it again.
    height: 4300,
    path: '/settings/client-updates',
    before: async (page) => {
      await page.waitForSelector('#cu-business', { timeout: 15_000 });
      await page.selectOption('#cu-business', { label: 'Harbor Logistics' });
      await page.waitForSelector('text=customer policy', { timeout: 10_000 });
      await page.waitForTimeout(1200);
    },
    callouts: [
      { find: '#cu-business' },
      { find: { text: 'CLIENT_UPDATE_SWEEP=off', tag: 'div' } },
      { find: { text: '— customer policy', tag: 'div' }, card: true },
      { find: { text: 'Override' }, card: true },
      // 0.35: a device-group policy (the docs demo's Remote depots group).
      { find: { text: 'Remote depots', tag: 'div' }, card: true },
      { find: { text: 'Auto, waiting' } },
      { find: { text: 'Not automatic' } },
    ],
  },
  {
    name: 'guide/patch-policies',
    height: 2100,
    path: '/patching',
    before: async (page) => {
      await page.waitForSelector('[data-testid="patching-preflight"]', { timeout: 15_000 });
      await page.selectOption('main select >> nth=0', { label: 'Harbor Logistics' });
      await page.waitForSelector('text=Automatic patch policies', { timeout: 10_000 });
      await page.waitForTimeout(1200);
    },
    callouts: [
      { find: 'main select' },
      { find: '[data-testid="patching-preflight"]' },
      { find: { text: 'Check again', tag: 'button' } },
      { find: { text: 'Company-wide patch policy' } },
      { find: { text: 'active', exact: true } },
      { find: { text: 'New policy', tag: 'button' } },
    ],
  },
  // ── 0.44–0.48 ───────────────────────────────────────────────────────────
  // The docs stack for these runs an approval signer in direct mode, a
  // throwaway signed release whose stand-in agent HARB-DISPATCH-01/02 report
  // (prisma/_docs-demo-dispatch.ts), and loopback stand-ins for the AI
  // provider and the PSA webhook. Nothing here reaches a real service.
  {
    name: 'guide/actions-spooler',
    height: 1000,
    path: '@endpoint:HARB-DISPATCH-01?tab=actions',
    before: async (page) => { await page.waitForSelector('[data-testid="action-service-state"]', { timeout: 15_000 }); await page.waitForTimeout(800); },
    callouts: [
      { find: '[data-testid="action-picker"]' },
      { find: '[data-testid="direct-mode-note"]' },
      { find: '[data-testid="action-service-state"]' },
      { find: '#action-reason' },
      { find: { text: 'Run it', tag: 'button', exact: true } },
    ],
  },
  {
    name: 'guide/actions-nothing-to-do',
    height: 900,
    path: '@endpoint:HARB-DISPATCH-02?tab=actions',
    before: async (page) => { await page.waitForSelector('[data-testid="action-already-running"]', { timeout: 15_000 }); await page.waitForTimeout(800); },
    callouts: [
      { find: '[data-testid="action-service-state"]' },
      { find: '[data-testid="action-already-running"]' },
    ],
  },
  {
    name: 'guide/service-control',
    height: 1250,
    path: '@endpoint:HARB-DISPATCH-01?tab=services',
    before: async (page) => {
      await page.waitForSelector('input[aria-label="Filter services"]', { timeout: 15_000 });
      await page.fill('input[aria-label="Filter services"]', 'sp');
      await page.waitForTimeout(600);
      await page.click('tr:has-text("Print Spooler") button:has-text("Startup type")');
      await page.waitForSelector('[data-testid="control-dialog"]', { timeout: 10_000 });
      await page.waitForTimeout(600);
    },
    callouts: [
      { find: { text: 'in the latest list', tag: 'p' } },
      { find: { text: 'New startup type', tag: 'div' } },
      { find: '[data-testid="control-dialog"] ul' },
      { find: '#dc-reason' },
      { find: { text: 'I understand that this changes', tag: 'label' } },
      { find: '[data-testid="control-submit"]' },
    ],
  },
  {
    name: 'guide/process-stop',
    height: 1000,
    path: '@endpoint:HARB-DISPATCH-01?tab=processes',
    before: async (page) => {
      await page.waitForSelector('[data-testid="snapshot-age"]', { timeout: 15_000 });
      await page.click('tr:has-text("SearchIndexer") button:has-text("End process")');
      await page.waitForSelector('[data-testid="control-dialog"]', { timeout: 10_000 });
      await page.waitForTimeout(600);
    },
    callouts: [
      { find: { text: 'The device ends it only if', tag: 'p' } },
      { find: { text: 'And the processes it started', tag: 'label' } },
      { find: '#dc-reason' },
      { find: { text: 'I understand that the process', tag: 'label' } },
      { find: '[data-testid="control-submit"]' },
    ],
  },
  {
    // Before guide/chat-files: opening the chat marks its replies read.
    name: 'guide/chat-inbox',
    height: 900,
    path: '/dashboard',
    before: async (page) => {
      await page.waitForSelector('[data-testid="chat-inbox-badge"]', { timeout: 20_000 });
      await page.click('[data-testid="chat-inbox-trigger"]');
      await page.waitForSelector('[data-testid="chat-inbox-item"]', { timeout: 10_000 });
      await page.waitForTimeout(600);
    },
    callouts: [
      { find: '[data-testid="chat-inbox-trigger"]' },
      { find: '[data-testid="chat-inbox-item"]' },
      { find: '[data-testid="chat-inbox-sound"]' },
    ],
  },
  {
    name: 'guide/chat-files',
    height: 1100,
    path: '@endpoint:HARB-DISPATCH-01?tab=chat',
    before: async (page) => {
      await page.waitForSelector('[data-testid="chat-attachment-image"]', { timeout: 15_000 });
      await page.waitForTimeout(1200);
      await page.evaluate(() => {
        const t = document.querySelector('[data-testid="chat-transcript"]');
        const a = document.querySelector('[data-testid="chat-attachment"]');
        if (t && a) t.scrollTop = a.getBoundingClientRect().top - t.getBoundingClientRect().top + t.scrollTop - 70;
      });
      await page.waitForTimeout(400);
    },
    callouts: [
      { find: '[data-testid="chat-attachment"][data-kind="image"]' },
      { find: '[data-testid="chat-attachment"][data-kind="file"]' },
      { find: '[data-testid="chat-presence"]' },
      { find: '[data-testid="chat-emoji-open"]' },
      { find: '[data-testid="chat-attach"]' },
    ],
  },
  {
    // Ticks rows and stops: adding reads manifests from winget-pkgs, which a capture never does.
    name: 'guide/winget-browse',
    height: 1300,
    path: '/automation/software',
    before: async (page) => {
      await page.waitForSelector('[data-testid="winget-catalog"] table', { timeout: 15_000 });
      for (const n of ['7-Zip', 'Mozilla Firefox', 'Notepad++']) await page.check(`input[aria-label="Select ${n}"]`).catch(() => {});
      await page.waitForSelector('[data-testid="winget-add-selected"]', { timeout: 10_000 });
      await page.evaluate(() => { for (const el of document.querySelectorAll('*')) if (el.scrollTop) el.scrollTop = 0; window.scrollTo(0, 0); });
      await page.waitForTimeout(400);
    },
    callouts: [
      { find: '#wb-target' },
      { find: 'input[aria-label="Filter the winget catalog"]' },
      { find: '[data-testid="winget-letters"]' },
      { find: 'input[aria-label="Select 7-Zip"]' },
      { find: '[data-testid="winget-add-selected"]' },
    ],
  },
  {
    name: 'guide/ai-settings',
    height: 1000,
    path: '/settings/ai',
    before: async (page) => { await page.waitForSelector('[data-testid="ai-test"]', { timeout: 15_000 }); await page.waitForTimeout(600); },
    callouts: [
      { find: 'a[href="/settings/ai"]' },
      { find: { text: 'Before anything is sent', tag: 'p' } },
      { find: '#ai-provider' },
      { find: '#ai-model-pick' },
      { find: '#ai-key' },
      { find: { text: 'Save', tag: 'button', exact: true } },
      { find: '[data-testid="ai-test"] button' },
    ],
  },
  {
    // The platform default is a webhook to the docs stack's loopback stand-in,
    // so the row names 127.0.0.1; a real one names the PSA's host.
    name: 'guide/psa-settings',
    height: 1000,
    path: '/settings/psa',
    before: async (page) => { await page.waitForSelector('#psa-kind-global', { timeout: 15_000 }); await page.waitForTimeout(600); },
    callouts: [
      { find: 'a[href="/settings/psa"]' },
      { find: { text: 'Now: Webhook', tag: 'div' } },
      { find: '#psa-kind-global' },
      { find: '#psa-url-global' },
      { find: '#psa-secret-global' },
      { find: { text: 'Send tickets through this connector', tag: 'label' } },
    ],
  },
  {
    name: 'guide/event-log-ai',
    height: 1300,
    path: '@endpoint:HARB-DISPATCH-01?tab=events',
    before: async (page) => {
      // One entry already ticketed. The demo seeds none, so send one through the
      // dialog to the docs stack's loopback webhook stand-in (it answers PSA-48213).
      await page.waitForSelector('button:has-text("Create ticket")', { timeout: 15_000 });
      if (!(await page.$('text=Ticket created'))) {
        await page.click('button:has-text("Create ticket") >> nth=1');
        await page.waitForSelector('#ticket-subject', { timeout: 10_000 });
        await page.click('[role="dialog"] button:text-is("Send")');
        await page.waitForSelector('[role="dialog"] >> text=Ticket created', { timeout: 15_000 });
        await page.keyboard.press('Escape');
        await page.reload();
      }
      await page.waitForSelector('text=Ticket created', { timeout: 15_000 });
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: '[data-testid="tab-events"]' },
      { find: { text: 'Ask AI', tag: 'button' } },
      { find: { text: 'Create ticket', tag: 'button' } },
      { find: { text: 'Ticket created' } },
    ],
  },
  {
    name: 'guide/ask-ai',
    height: 1000,
    path: '@endpoint:HARB-DISPATCH-01?tab=events',
    before: async (page) => {
      await page.waitForSelector('button:has-text("Ask AI")', { timeout: 15_000 });
      await page.click('button:has-text("Ask AI") >> nth=0');
      await page.waitForSelector('text=Safe next steps', { timeout: 30_000 });
      await page.waitForTimeout(600);
    },
    callouts: [
      { find: { text: 'Redacted before sending', tag: 'p' } },
      { find: '[role="dialog"] div.break-words' },
      { find: { text: 'Show what was sent', tag: 'button' } },
      { find: { text: 'Copy', tag: 'button' } },
    ],
  },
  {
    name: 'guide/create-ticket',
    height: 1000,
    path: '@endpoint:HARB-DISPATCH-01?tab=events',
    before: async (page) => {
      // Asked about first, so "Include AI explanation" can be ticked (answered from the day's cache).
      await page.waitForSelector('button:has-text("Ask AI")', { timeout: 15_000 });
      await page.click('button:has-text("Ask AI") >> nth=0');
      await page.waitForSelector('text=Safe next steps', { timeout: 30_000 });
      await page.click('[role="dialog"] button:has-text("Close")');
      await page.waitForTimeout(500);
      await page.click('button:has-text("Create ticket") >> nth=0');
      await page.waitForSelector('#ticket-subject', { timeout: 10_000 });
      await page.waitForTimeout(800);
      await page.fill('#ticket-note', 'Dispatch cannot print labels. Spooler restarted remotely; watching for a repeat.');
      await page.check('[role="dialog"] input[type="checkbox"]');
      await page.waitForTimeout(300);
    },
    callouts: [
      { find: { text: 'Sent to', tag: 'p' } },
      { find: '#ticket-subject' },
      { find: '#ticket-note' },
      { find: { text: 'Include AI explanation', tag: 'label' } },
      { find: { text: 'Send', tag: 'button', exact: true } },
    ],
  },
  // ── 0.46–0.50 ───────────────────────────────────────────────────────────
  // prisma/_docs-demo-roster.ts seeds what these show: Harbor's company-wide
  // and assignable patch policies and each computer's setting, the per-
  // computer and per-business agent auto-update values, and a Confirm it is
  // you policy with the everyday functions set to Don't ask.
  {
    name: 'guide/confirm-it-is-you',
    // Tall enough for Devices & enrolment (callout 5).
    height: 2400,
    path: '/settings?tab=confirm',
    before: async (page) => { await page.waitForSelector('[data-testid="confirm-policy"]', { timeout: 15_000 }); await page.waitForTimeout(600); },
    callouts: [
      { find: '[role="tab"][id$="-trigger-confirm"]' },
      { find: { text: "Don't ask for any", tag: 'button' }, within: '[data-testid="confirm-policy"] > div' },
      { find: '[data-testid="confirm-group-Patching & updates"]' },
      { find: '[data-testid="confirm-patching.override"]' },
      { find: '[data-testid="confirm-enrollment.create"]' },
    ],
  },
  {
    name: 'guide/patch-policy-setting',
    height: 1500,
    path: '@endpoint:HARB-DISPATCH-01?tab=patches',
    before: async (page) => {
      await page.waitForSelector('[data-testid="patch-policy-setting"]', { timeout: 15_000 });
      await page.evaluate(() => document.querySelector('[data-testid="patch-policy-setting"]').scrollIntoView({ block: 'center' }));
      await page.waitForTimeout(600);
    },
    callouts: [
      { find: { text: 'Patched automatically', tag: 'div' }, within: '[data-testid="patch-policy-setting"]' },
      { find: { text: 'Open the policy', tag: 'a' } },
      // 0.52: the next opening of the window it patches in, and (0.53) the window in words.
      { find: '[data-testid="policy-next-window"]' },
      { find: '[data-testid="patch-policy-setting"] select' },
      { find: { text: 'Save', tag: 'button', exact: true }, within: '[data-testid="patch-policy-setting"]' },
    ],
  },
  {
    name: 'guide/company-wide-policy',
    height: 1750,
    path: '/patching',
    before: async (page) => {
      await page.waitForSelector('[data-testid="patching-preflight"]', { timeout: 15_000 });
      await page.selectOption('main select >> nth=0', { label: 'Harbor Logistics' });
      await page.waitForSelector('[data-testid="company-policies"] summary', { timeout: 10_000 });
      await page.click('[data-testid="company-policies"] summary:has-text("Left out")');
      await page.click('[data-testid="company-policies"] summary:has-text("Each device")');
      await page.evaluate(() => document.querySelector('[data-testid="company-policies"]').scrollIntoView({ block: 'start' }));
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: { text: 'Assignable policy', tag: 'button' } },
      { find: { text: 'company-wide', tag: 'div', exact: true } },
      { find: { text: 'Next revision would name' } },
      { find: { text: 'Left out: ', tag: 'summary' } },
      { find: { text: 'running', exact: true } },
      { find: 'select[aria-label="Patch policy for harb-warehouse-2"]' },
    ],
  },
  {
    name: 'guide/agent-auto-update-computer',
    height: 1250,
    path: '@endpoint:HARB-DISPATCH-01',
    before: async (page) => {
      await page.waitForSelector('[data-testid="agent-auto-update-select"]', { timeout: 15_000 });
      await page.evaluate(() => document.querySelector('[data-testid="agent-auto-update"]').scrollIntoView({ block: 'center' }));
      await page.waitForTimeout(600);
    },
    callouts: [
      { find: '[data-testid="agent-auto-update"] > div' },
      { find: '[data-testid="agent-auto-update-select"]' },
      { find: '[data-testid="agent-auto-update-effective"]' },
    ],
  },
  {
    name: 'guide/agent-auto-update-business',
    height: 1000,
    path: '@business:Harbor Logistics',
    before: async (page) => {
      await page.waitForSelector('[data-testid="business-agent-auto-update-select"]', { timeout: 15_000 });
      await page.evaluate(() => document.querySelector('[data-testid="business-agent-auto-update-select"]').scrollIntoView({ block: 'center' }));
      await page.waitForTimeout(600);
    },
    callouts: [
      { find: '[data-testid="business-agent-auto-update-select"]' },
      { find: '[data-testid="business-agent-auto-update-effective"]' },
    ],
  },
  {
    name: 'guide/reinstall-menu',
    height: 900,
    path: '@endpoint:HARB-WAREHOUSE-2',
    before: async (page) => {
      await page.waitForSelector('[data-testid="header-reinstall-hint"]', { timeout: 15_000 });
      await page.click('button:has-text("More")');
      await page.waitForSelector('[data-testid="action-reinstall-link"]', { timeout: 10_000 });
      await page.waitForTimeout(500);
    },
    callouts: [
      { find: { text: 'More', tag: 'button' } },
      { find: '[data-testid="action-reinstall-link"]' },
      { find: { text: 'Reinstall agent at next check-in', tag: '[role="menuitem"]' } },
    ],
  },
  {
    name: 'guide/reinstall-hint',
    height: 900,
    path: '@endpoint:HARB-WAREHOUSE-2',
    before: async (page) => { await page.waitForSelector('[data-testid="header-reinstall-hint"]', { timeout: 15_000 }); await page.waitForTimeout(600); },
    callouts: [
      { find: '[data-testid="device-status"]' },
      { find: '[data-testid="header-reinstall-hint"] a' },
    ],
  },
  {
    name: 'guide/reinstall-banner',
    height: 1100,
    path: '@reinstall:HARB-WAREHOUSE-2',
    before: async (page) => { await page.waitForSelector('[data-testid="reinstall-banner"]', { timeout: 15_000 }); await page.waitForTimeout(1500); },
    callouts: [
      { find: '[data-testid="reinstall-banner"]' },
      { find: '[data-testid="step-place"]' },
      { find: { text: 'Who may connect', tag: 'legend' } },
    ],
  },
  // ── 0.51–0.53 ───────────────────────────────────────────────────────────
  // prisma/_docs-demo-almanac.ts seeds what these show: tasks in every state
  // (all requested by Morgan Reyes), HARB-DISPATCH-01's answered install with a
  // restart required, a scheduled install on HARB-DISPATCH-02, a hand-made
  // depots deployment whose canary is not requested yet, and (in the roster
  // module) the depots' monthly window. The tray (0.51, 0.53.1) runs only on
  // Windows and is not captured; docs/tray.md shows its generated icons.
  {
    name: 'guide/device-tasks',
    height: 1000,
    path: '@endpoint:HARB-GATEHOUSE',
    before: async (page) => { await page.waitForSelector('[data-testid="device-tasks"] [data-testid="task-row"]', { timeout: 15_000 }); await page.waitForTimeout(800); },
    callouts: [
      { find: '[data-testid="device-tasks-chip"]' },
      { find: '[data-testid="device-tasks"] [data-testid="task-steps"]' },
      { find: '[data-testid="device-tasks"] [data-testid="task-text"]' },
      { find: '[data-testid="device-tasks"] [data-testid="tasks-checked"]' },
      { find: '[data-testid="device-tasks-toggle"]' },
      { find: { text: 'All tasks', tag: 'a', exact: true }, within: '[data-testid="device-tasks"]' },
    ],
  },
  {
    name: 'guide/tasks-page',
    height: 1500,
    path: '/automation/tasks',
    before: async (page) => { await page.waitForSelector('[data-testid="tasks-list"]', { timeout: 15_000 }); await page.waitForTimeout(800); },
    callouts: [
      { find: '[data-section-tabs] a[href="/automation/tasks"]' },
      { find: '#tasks-state' },
      { find: '#tasks-type' },
      { find: '[data-testid="tasks-in-flight"]' },
      { find: '[data-testid="task-overdue"]' },
      { find: '[data-testid="task-cancel"]' },
      { find: '[data-testid="task-row"][data-state="restart_required"] [data-testid="task-state"]' },
    ],
  },
  {
    name: 'guide/patch-latest-install',
    height: 1500,
    path: '@endpoint:HARB-DISPATCH-01?tab=patches',
    before: async (page) => {
      await page.waitForSelector('[data-testid="patch-after-install"]', { timeout: 15_000 });
      // To the top of the scroller, clear of the sticky top bar.
      await page.evaluate(() => {
        const el = document.querySelector('[data-testid="patch-after-install"]');
        el.scrollIntoView({ block: 'start' });
        let m = el.parentElement; while (m && !(m.scrollHeight > m.clientHeight + 20 && /auto|scroll/.test(getComputedStyle(m).overflowY))) m = m.parentElement;
        (m ?? document.scrollingElement).scrollBy(0, -60);
      });
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: '[data-testid="patch-after-state"]' },
      { find: '[data-testid="patch-after-install"] [data-testid="task-steps"]' },
      { find: '[data-testid="patch-restart-banner"] p' },
      { find: '[data-testid="patch-schedule-restart"]' },
      { find: '[data-testid="patch-after-scan"]' },
      { find: '[data-testid="patch-after-results"]' },
      { find: '[data-testid="patch-installed-waiting"]' },
    ],
  },
  {
    name: 'guide/patch-schedule',
    height: 1100,
    path: '@endpoint:HARB-DISPATCH-01?tab=patches',
    before: async (page) => {
      await page.waitForSelector('[data-testid="schedule-use-policy-window"]', { timeout: 15_000 });
      // The one update still installable (its install failed), then the policy window's next opening.
      await page.click('label:has-text("KB5070112") input[type="checkbox"]');
      await page.click('[data-testid="schedule-use-policy-window"]');
      // The install card's choice: the restart card above it has one too.
      await page.evaluate((sel) => document.querySelector(sel).scrollIntoView({ block: 'center' }), INSTALL_CHOICE);
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: `${INSTALL_CHOICE} [data-testid="schedule-later"]` },
      { find: '[data-testid="schedule-use-policy-window"]' },
      { find: `${INSTALL_CHOICE} [data-testid="schedule-at"]` },
      { find: `${INSTALL_CHOICE} [data-testid="schedule-tz"]` },
      { find: '[data-testid="patch-install-go"]' },
    ],
  },
  {
    name: 'guide/deployment-schedule',
    height: 1100,
    path: '@deployment:Defender and MSRT — depots',
    before: async (page) => {
      // The docs stack's signer is in direct mode (0.40), which has no "Why"
      // box (0.62): the plan is signed when the button is pressed.
      await page.waitForSelector('[data-testid="schedule-choice"]', { timeout: 15_000 });
      await page.click('[data-testid="schedule-later"]');
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: '[data-testid="schedule-later"]' },
      { find: '[data-testid="schedule-at"]' },
      { find: '[data-testid="schedule-tz"]' },
      { find: '[data-testid="ring-request"]' },
    ],
  },
  {
    name: 'guide/policy-window-monthly',
    height: 1200,
    path: '/patching',
    before: async (page) => {
      await page.waitForSelector('[data-testid="patching-preflight"]', { timeout: 15_000 });
      await page.selectOption('main select >> nth=0', { label: 'Harbor Logistics' });
      await page.click('button:has-text("New policy")');
      await page.waitForSelector('[data-testid="pol-monthly"]', { timeout: 10_000 });
      await page.click('[data-testid="pol-monthly"]');
      await page.fill('[data-testid="pol-offset"]', '2');
      await page.waitForSelector('[data-testid="pol-occurrence"] >> nth=2', { timeout: 10_000 });
      await page.evaluate(() => document.querySelector('[data-testid="pol-window"]').scrollIntoView({ block: 'center' }));
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: '[data-testid="pol-monthly"]' },
      { find: '[data-testid="pol-week"]' },
      { find: '[data-testid="pol-offset"]' },
      { find: '[data-testid="pol-monthly-day"]' },
      { find: '[data-testid="pol-preview"]' },
    ],
  },
  {
    name: 'guide/company-policy-monthly',
    height: 1200,
    path: '/patching',
    before: async (page) => {
      await page.waitForSelector('[data-testid="patching-preflight"]', { timeout: 15_000 });
      await page.selectOption('main select >> nth=0', { label: 'Harbor Logistics' });
      await page.click('button:has-text("Assignable policy")');
      await page.waitForSelector('[data-testid="ser-monthly"]', { timeout: 10_000 });
      await page.fill('#ser-name', 'Harbor servers — day 5');
      await page.click('[data-testid="ser-monthly"]');
      await page.click('[data-testid="ser-monthly-day"]');
      await page.fill('[data-testid="ser-day"]', '5');
      await page.waitForSelector('[data-testid="ser-occurrence"] >> nth=2', { timeout: 10_000 });
      await page.evaluate(() => document.querySelector('[data-testid="ser-window"]').scrollIntoView({ block: 'center' }));
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: '[data-testid="ser-monthly"]' },
      { find: '[data-testid="ser-day"]' },
      { find: '#ser-start' },
      { find: '[data-testid="ser-preview"]' },
    ],
  },
  // ── 0.87–0.96: the UX releases (docs refresh, 0.96.1) ─────────────────────
  // 0.96.1: Documentation is pinned under the menu for everyone.
  {
    name: 'guide/sidebar-docs',
    path: '/dashboard',
    callouts: [
      { find: '[data-testid="nav-docs"]' },
      { find: '[data-testid="nav-version"]' },
    ],
  },
  // 0.96: guided setup, opened on an optional step so every part shows.
  {
    name: 'guide/setup-wizard',
    height: 1100,
    path: '/setup?track=advanced&step=notifications',
    before: async (page) => { await page.waitForSelector('[data-testid="setup-current"]', { timeout: 20_000 }); await page.waitForTimeout(800); },
    callouts: [
      { find: '[data-testid="setup-tracks"]' },
      { find: '[data-testid="setup-steps"]' },
      { find: '[data-testid="setup-current"] [data-state]' },
      { find: '[data-testid="setup-summary"]' },
      { find: '[data-testid="setup-unlocks"]' },
      { find: '[data-testid="setup-open"]' },
      { find: '[data-testid="setup-skip"]' },
    ],
  },
  // 0.92: the eight questions every alert answers.
  {
    name: 'guide/alert-questions',
    height: 1200,
    path: '@alert:HARB-DISPATCH-01: service Spooler is Stopped',
    before: async (page) => {
      await page.waitForSelector('[data-testid="alert-questions"]', { timeout: 20_000 });
      await page.evaluate(() => { document.querySelector('[data-testid="alert-questions"]').scrollIntoView({ block: 'start' }); document.querySelector('main')?.scrollBy(0, -90); });
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: '[data-question="what"]' },
      { find: '[data-question="fresh"]' },
      { find: '[data-question="act"]' },
      { find: '[data-question="resolved"]' },
    ],
  },
  // 0.94: the update lifecycle on a device's Patches tab.
  {
    name: 'guide/patch-lifecycle',
    height: 1500,
    path: '@endpoint:HARB-DISPATCH-01?tab=patches',
    before: async (page) => {
      await page.waitForSelector('[data-testid="patch-lifecycle"]', { timeout: 20_000 });
      await page.evaluate(() => { document.querySelector('[data-testid="patch-lifecycle"]').scrollIntoView({ block: 'start' }); document.querySelector('main')?.scrollBy(0, -70); });
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: '[data-testid="lifecycle-scan_completed"]' },
      { find: '[data-testid="lifecycle-downloaded"]' },
      { find: '[data-testid="lifecycle-restart_required"]' },
      { find: '[data-testid="lifecycle-failed"]' },
    ],
  },
  // 0.75 / 0.93: the device's Tools panel.
  {
    name: 'guide/device-tools',
    height: 1100,
    path: '@endpoint:HARB-DISPATCH-01',
    before: async (page) => {
      await page.waitForSelector('[data-testid="action-tools"]', { timeout: 20_000 });
      await page.click('[data-testid="action-tools"]');
      await page.waitForSelector('[data-testid="tools-panel"] [data-testid="tool-state"]', { timeout: 15_000 });
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: '[data-testid="tools-customer"]' },
      { find: '[data-testid^="tool-group-"]' },
      { find: '[data-testid="tools-panel"] [data-testid="tool-state"]' },
      { find: '[data-testid="tools-panel"] [data-testid="tool-note"]' },
    ],
  },
  // 0.95: a catalog entry's details, after a search.
  {
    name: 'guide/catalog-details',
    height: 1100,
    path: '/automation/software',
    before: async (page) => {
      await page.waitForSelector('[data-testid="catalog-search"]', { timeout: 20_000 });
      await page.fill('[data-testid="catalog-search"]', 'Firefox');
      await page.waitForTimeout(400);
      await page.click('[data-software-row] button[data-testid^="catalog-facts-toggle-"]');
      await page.waitForTimeout(600);
    },
    callouts: [
      { find: '[data-testid="catalog-search"]' },
      { find: '[data-testid="catalog-hash"]' },
      { find: '[data-testid="filter-count"]' },
      { find: '[data-testid^="catalog-facts-"]:not([data-testid^="catalog-facts-toggle-"])' },
    ],
  },
  // 0.95: where a script version stands, and how it runs.
  {
    name: 'guide/script-steps',
    height: 1300,
    path: '@script:Clear stuck print queue',
    before: async (page) => {
      await page.waitForSelector('[data-testid="script-steps"]', { timeout: 20_000 });
      await page.click('[data-testid="script-run-facts"] summary').catch(() => {});
      await page.evaluate(() => document.querySelector('[data-testid="script-steps"]').scrollIntoView({ block: 'start' }));
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: '[data-testid="script-steps"]' },
      { find: '[data-testid="script-step-allowlisted"]' },
      { find: '[data-testid="script-run-facts-list"]' },
    ],
  },
  // 0.95: the review above Propose the schedule.
  {
    name: 'guide/schedule-review',
    height: 1500,
    path: '/automation/schedules/new',
    before: async (page) => {
      await page.waitForSelector('[data-testid="schedule-review"]', { timeout: 20_000 });
      await page.selectOption('#new-biz', { label: 'Harbor Logistics' }).catch(() => {});
      await page.waitForTimeout(800);
      const opts = await page.locator('#new-script option').evaluateAll((os) => os.map((o) => o.value).filter(Boolean));
      if (opts[0]) await page.selectOption('#new-script', opts[0]).catch(() => {});
      await page.waitForSelector('[data-testid="schedule-computers"] input[type=checkbox]', { timeout: 10_000 }).catch(() => {});
      const boxes = page.locator('[data-testid="schedule-computers"] input[type=checkbox]');
      for (let i = 0; i < Math.min(3, await boxes.count()); i++) await boxes.nth(i).check().catch(() => {});
      await page.fill('#new-name', 'Clear print queues nightly').catch(() => {});
      await page.waitForTimeout(500);
      await page.evaluate(() => document.querySelector('[data-testid="schedule-review"]').scrollIntoView({ block: 'center' }));
      await page.waitForTimeout(800);
    },
    callouts: [
      { find: '[data-testid="schedule-review"]' },
    ],
  },
];
/**
 * 0.167 (ux.dashboard-images): the technician home, as three people see it,
 * at 1366 × 768 and mostly in the application's own dark theme (the owner
 * asked for dark; one light for comparison). `as` is who is signed in: the
 * throwaway Platform Admin, a throwaway Business Owner of Harbor Logistics,
 * or a throwaway technician restricted to three of its computers. Written as
 * guide/home-<who>[-dark].png; technician-guide.md numbers the callouts.
 */
const HOME_VIEWPORT = { width: 1366, height: 768 };
const homeReady = async (page) => {
  await page.waitForSelector('[data-list="queue"]', { timeout: 20_000 });
  await page.waitForTimeout(2500);
};
const HOME_PAGES = [
  { name: 'guide/home-admin', as: 'admin', themes: ['dark', 'light'], path: '/dashboard', before: homeReady,
    callouts: [
      { find: '[data-testid="dashboard-scope"]' },
      { find: '[data-testid="dashboard-view"]' },
      { find: '[data-testid="dashboard-site"]' },
      { find: '[data-testid="dashboard-tiles"]' },
      { find: '[data-list="queue"] [data-work-row]' },
      { find: '[data-list="queue"] [data-next]' },
      { find: '[data-testid="dashboard-bottom"]' },
    ] },
  { name: 'guide/home-preview', as: 'admin', themes: ['dark'], path: '/dashboard',
    before: async (page) => {
      await homeReady(page);
      await page.locator('[data-list="queue"] [data-testid="queue-preview-toggle"]').first().click();
      await page.waitForSelector('[data-testid="dashboard-preview"]', { timeout: 10_000 });
      await page.waitForTimeout(500);
    },
    callouts: [
      { find: '[data-testid="queue-preview-toggle"][aria-expanded="true"]' },
      { find: '[data-testid="dashboard-preview"]' },
    ] },
  { name: 'guide/home-owner', as: 'owner', themes: ['dark'], path: '/dashboard', before: homeReady,
    callouts: [
      { find: '[data-testid="dashboard-scope-label"]' },
      { find: '[data-list="queue"]' },
    ] },
  { name: 'guide/home-technician', as: 'technician', themes: ['dark'], path: '/dashboard', before: homeReady,
    callouts: [
      { find: '[data-testid="dashboard-scope-label"]' },
      { find: '[data-testid="tile-devices"]' },
      { find: '[data-list="queue"]' },
    ] },
];

// The throwaway admin's password, for the one capture that has to confirm a
// step-up (making an install link). Set in main(); never a real credential.
let CAPTURE_PASSWORD = '';
const ONLY = (process.env.ONLY ?? '').split(',').map((s) => s.trim()).filter(Boolean);

// Captured without signing in — it is the page someone who needs help lands on.
// Light only. Nothing consumes a dark capture: the app has no theme-based image
// swapping, and the generated docs bundle references no -dark.png. Set
// SCREENSHOT_THEMES=light,dark to write them anyway.
const THEMES = (process.env.SCREENSHOT_THEMES ?? 'light').split(',').map((t) => t.trim());

// Signed-out pages. Empty for the same reason PAGES is short: the /quick
// capture was written every run and referenced by nothing. Re-add it here when
// a doc page actually embeds it.
const PUBLIC_PAGES = [];

// Fictional businesses and computers, so the docs show a populated product
// rather than an empty one. Everything here is torn down afterwards.
const DEMO_BUSINESSES = [
  { name: 'ACME Manufacturing', code: 'ACME', city: 'Detroit', email: 'it@acme.example' },
  { name: 'Smith Accounting',   code: 'SMTH', city: 'Boston',  email: 'admin@smith.example' },
  { name: 'Northwind Clinic',   code: 'NWND', city: 'Portland', email: 'ops@northwind.example' },
];
const DEMO_COMPUTERS = [
  ['ACME-RECEPTION', 'Windows', 'Windows 11 Pro 23H2', true],
  ['ACME-CAD-01',    'Windows', 'Windows 11 Pro 23H2', true],
  ['ACME-SERVER',    'Windows', 'Windows Server 2022', false],
  ['SMITH-FRONTPC',  'Windows', 'Windows 11 Home',     true],
  ['NWND-NURSE-02',  'Windows', 'Windows 10 Pro 22H2', false],
];


/**
 * Outline each target and pin a numbered badge to it, then screenshot.
 *
 * Drawn in the page as real DOM so the browser does the layout — an overlay
 * composited afterwards would have to guess at positions and would be wrong
 * the moment anything reflowed.
 */
async function captureWithCallouts(page, spec, outDir, theme) {
  // "@endpoint:<name>?query" resolves to that demo computer's page.
  let target = spec.path;
  const m = /^@endpoint:([^?]+)(\?.*)?$/.exec(target);
  if (m) {
    const e = await prisma.endpoint.findFirst({ where: { name: m[1] }, select: { id: true } });
    if (!e) throw new Error(`demo computer ${m[1]} not found`);
    target = `/endpoints/${e.id}${m[2] ?? ''}`;
  }
  // "@business:<name>" resolves to that business's page.
  const bm = /^@business:(.+)$/.exec(target);
  if (bm) {
    const b = await prisma.customer.findFirst({ where: { name: bm[1] }, select: { id: true } });
    if (!b) throw new Error(`demo business ${bm[1]} not found`);
    target = `/businesses/${b.id}`;
  }
  // "@reinstall:<name>" is Add device bound to that computer, as its
  // "Reinstall manually (download link)" item opens it (0.48.2).
  const rm = /^@reinstall:(.+)$/.exec(target);
  if (rm) {
    const e = await prisma.endpoint.findFirst({ where: { name: rm[1] }, select: { id: true, customerId: true } });
    if (!e) throw new Error(`demo computer ${rm[1]} not found`);
    target = `/endpoints/enroll?endpointId=${e.id}&businessId=${e.customerId}`;
  }
  // "@deployment:<name>" resolves to that patch deployment's page (0.52).
  const dm = /^@deployment:(.+)$/.exec(target);
  if (dm) {
    const d = await prisma.patchDeployment.findFirst({ where: { name: dm[1] }, select: { id: true } });
    if (!d) throw new Error(`demo deployment ${dm[1]} not found`);
    target = `/patching/${d.id}`;
  }
  // "@alert:<title>" opens that demo alert on the alerts page (0.96.1).
  const am = /^@alert:(.+)$/.exec(target);
  if (am) {
    const al = await prisma.monitorAlert.findFirst({ where: { title: am[1] }, select: { id: true } });
    if (!al) throw new Error(`demo alert ${am[1]} not found`);
    target = `/alerts?alert=${al.id}`;
  }
  // "@script:<name>" resolves to that demo script's page.
  const sm = /^@script:(.+)$/.exec(target);
  if (sm) {
    const sc = await prisma.script.findFirst({ where: { name: sm[1] }, select: { id: true } });
    if (!sc) throw new Error(`demo script ${sm[1]} not found`);
    target = `/automation/scripts/${sc.id}`;
  }
  try {
    await page.goto(`${WEB}${target}`, { waitUntil: 'networkidle', timeout: 20_000 });
  } catch { /* long-polling pages never go idle; the waits below are what matter */ }
  await page.waitForTimeout(600);
  if (spec.before) await spec.before(page);
  // The app scrolls inside <main>, so a "full page" screenshot is only ever
  // the viewport. A spec with `height` grows the viewport instead, before the
  // callouts are measured, so targets below the fold are drawn and captured.
  if (spec.height) { await page.setViewportSize({ width: VIEWPORT.width, height: spec.height }); await page.waitForTimeout(400); }
  await applyMasks(page);

  const drawn = await page.evaluate((callouts) => {
    const old = document.getElementById('rem0te-callouts');
    if (old) old.remove();

    const layer = document.createElement('div');
    layer.id = 'rem0te-callouts';
    Object.assign(layer.style, {
      position: 'absolute', inset: '0', pointerEvents: 'none', zIndex: '2147483647',
    });
    document.body.appendChild(layer);

    let n = 0;
    for (const c of callouts) {
      let el = null;
      if (typeof c.find === 'string') {
        el = document.querySelector(c.find);
      } else if (c.find && c.find.text) {
        const tag = c.find.tag || '*';
        const root = c.within ? document.querySelector(c.within) : document;
        const candidates = [...(root ?? document).querySelectorAll(tag)];
        // Deepest match wins: an ancestor also "contains" the text, and
        // outlining the whole card instead of the button is not a callout.
        // `exact` compares the whole text, for short words like "active"
        // that appear inside longer ones.
        const hits = candidates.filter((e) => {
          const t = (e.textContent || '').trim();
          return c.find.exact ? t === c.find.text : t.includes(c.find.text);
        });
        el = hits.find((e) => !hits.some((o) => o !== e && e.contains(o))) || null;
      }
      // `card` outlines the card the match sits in (a chart, a summary tile)
      // rather than the heading that identified it.
      if (el && c.card) el = el.closest('div.rounded-lg,div.rounded-xl,section,[class*="rounded-"][class*="border"]') || el;
      if (!el) continue;

      const r = el.getBoundingClientRect();
      if (!r.width || !r.height) continue;
      // Off the window counts as not found. `main` scrolls on its own, so a
      // target below the fold is never drawn; marking it anyway put a bare
      // box on blank background under the app (0.119.2). Grow the spec's
      // `height` or scroll in `before` instead.
      if (r.top >= window.innerHeight - 8 || r.bottom <= 8) continue;
      n += 1;

      const pad = 4;
      const top = r.top + window.scrollY - pad;
      const left = r.left + window.scrollX - pad;

      const box = document.createElement('div');
      Object.assign(box.style, {
        position: 'absolute',
        top: `${top}px`, left: `${left}px`,
        // Clamped to the window: `main` scrolls on its own, so a target
        // taller than the screen (a 34-row table) would otherwise draw a box
        // that stretches the full-page shot far past the content (0.34).
        width: `${Math.min(r.width + pad * 2, window.innerWidth - left - 4)}px`,
        height: `${Math.min(r.height + pad * 2, window.innerHeight - top - 4)}px`,
        border: '2px solid #e11d48', borderRadius: '8px',
        boxShadow: '0 0 0 3px rgba(225,29,72,0.18)',
      });
      layer.appendChild(box);

      const badge = document.createElement('div');
      badge.textContent = String(n);
      Object.assign(badge.style, {
        position: 'absolute',
        // Kept inside the frame: a target at the top or left edge (a section
        // tab, a sidebar entry) would otherwise lose half its number.
        top: `${Math.max(2, top - 11)}px`, left: `${Math.max(2, left - 11)}px`,
        width: '22px', height: '22px', borderRadius: '11px',
        background: '#e11d48', color: '#fff',
        font: '600 12px/22px ui-sans-serif, system-ui, sans-serif',
        textAlign: 'center', boxShadow: '0 1px 3px rgba(0,0,0,0.3)',
      });
      layer.appendChild(badge);
    }
    return n;
  }, spec.callouts);

  const file = path.join(outDir, `${spec.name}${theme === 'dark' ? '-dark' : ''}.png`);
  await mkdir(path.dirname(file), { recursive: true });
  // The window only: the app scrolls inside <main>, so nothing below it is ever
  // drawn, and a "full page" shot only added blank background under the app.
  await page.screenshot({ path: file, fullPage: false });
  await page.evaluate(() => document.getElementById('rem0te-callouts')?.remove());
  if (spec.height) await page.setViewportSize(VIEWPORT);

  const expected = spec.callouts.length;
  console.log(
    `  ${drawn === expected ? '✓' : '!'} ${spec.name}/${theme} → ${file}` +
    (drawn === expected ? '' : `  (${drawn}/${expected} targets found)`),
  );
  return drawn === expected;
}

async function main() {
  await mkdir(OUT_DIR, { recursive: true });

  const suffix = randomBytes(3).toString('hex');
  const email = `screenshots-${suffix}@test.invalid`;
  const password = 'screenshots-only-1234';
  CAPTURE_PASSWORD = password;

  const admin = await prisma.user.create({
    data: {
      email,
      passwordHash: await argon2.hash(password, { type: argon2.argon2id }),
      firstName: 'Alex',
      lastName: 'Admin',
      isPlatformAdmin: true,
      status: 'ACTIVE',
    },
  });
  console.log(`Seeded ${email}`);
  // 0.167: the dashboard's other two people, throwaway and removed below.
  const homeUsers = [];
  const persona = async (tag, first, last) => {
    const u = await prisma.user.create({ data: { email: `screenshots-${tag}-${suffix}@test.invalid`, passwordHash: await argon2.hash(password, { type: argon2.argon2id }), firstName: first, lastName: last, status: 'ACTIVE' } });
    homeUsers.push(u.id);
    return u;
  };

  // ── Demo data ────────────────────────────────────────────────────────────
  const tenant = await prisma.tenant.findFirst({ where: { isActive: true }, orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('no platform container — run the seed first');

  const demoBusinessIds = [];
  const demoUserIds = [];
  const demoEndpointIds = [];

  // The docs database normally already carries the full demo estate
  // (prisma/_docs-demo-data.ts and _docs-demo-monitoring.ts). Seed the small
  // set below only into an empty one, so the guide images and the gallery
  // show the same businesses.
  const seedDemo = (await prisma.customer.count()) === 0;
  if (!seedDemo) {
    const existing = await prisma.endpoint.findMany({ take: 5, orderBy: { name: 'asc' }, select: { id: true } });
    for (const e of existing) {
      await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: e.id, userId: admin.id, grantedBy: admin.id } });
    }
  }
  if (seedDemo) for (const b of DEMO_BUSINESSES) {
    const biz = await prisma.customer.create({
      data: { ...b, tenantId: tenant.id, isActive: true, quickConnectEnabled: true },
    });
    demoBusinessIds.push(biz.id);
  }

  const ownerRole = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_OWNER' } });
  const userRole  = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_USER' } });
  const harbor = await prisma.customer.findFirst({ where: { name: 'Harbor Logistics' }, select: { id: true } })
    ?? await prisma.customer.findFirst({ orderBy: { name: 'asc' }, select: { id: true } });
  const homeAs = { admin: email };
  if (harbor && ownerRole) {
    const o = await persona('owner', 'Dana', 'Whitfield');
    await prisma.membership.create({ data: { userId: o.id, tenantId: tenant.id, customerId: harbor.id, roleId: ownerRole.id, isActive: true } });
    homeAs.owner = o.email;
    const t = await persona('tech', 'Sam', 'Okoye');
    const three = await prisma.endpoint.findMany({ where: { customerId: harbor.id, status: 'ACTIVE' }, orderBy: { name: 'asc' }, take: 3, select: { id: true } });
    await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: harbor.id, userId: t.id, capabilities: ['computers:view', 'computers:connect', 'monitoring:alerts'], endpointIds: three.map((e) => e.id) } });
    homeAs.technician = t.email;
  }
  const demoPeople = [
    ['dana.owner',  'Dana',  'Whitfield', 0, ownerRole, []],
    ['sam.tech',    'Sam',   'Okoye',     0, userRole,  ['computers:view', 'computers:connect', 'support:quick_connect']],
    ['riley.desk',  'Riley', 'Fernandez', 0, userRole,  ['computers:view', 'computers:connect']],
    ['jo.owner',    'Jo',    'Patel',     1, ownerRole, []],
    ['casey.front', 'Casey', 'Lindqvist', 2, userRole,  ['computers:view']],
  ];
  const stubHash = await argon2.hash(randomBytes(24).toString('hex'), { type: argon2.argon2id });
  for (const [handle, first, last, bizIdx, role, caps] of seedDemo ? demoPeople : []) {
    if (!role) continue;
    const u = await prisma.user.create({
      data: {
        email: `${handle}-${suffix}@example.invalid`,
        passwordHash: stubHash, firstName: first, lastName: last, status: 'ACTIVE',
      },
    });
    demoUserIds.push(u.id);
    await prisma.membership.create({
      data: {
        userId: u.id, tenantId: tenant.id, customerId: demoBusinessIds[bizIdx],
        roleId: role.id, capabilities: caps, isActive: true,
      },
    });
  }

  for (const [name, platform, osVersion, online] of seedDemo ? DEMO_COMPUTERS : []) {
    const bizIdx = name.startsWith('ACME') ? 0 : name.startsWith('SMITH') ? 1 : 2;
    const ep = await prisma.endpoint.create({
      data: {
        tenantId: tenant.id, customerId: demoBusinessIds[bizIdx],
        name, hostname: name.toLowerCase(), platform, osVersion,
        status: 'ACTIVE', isManaged: true, isOnline: online,
        lastSeenAt: new Date(Date.now() - (online ? 30_000 : 3 * 3600_000)),
        accessMode: 'COMPANY_WIDE',
        rustdeskNode: {
          create: {
            tenantId: tenant.id,
            rustdeskId: String(100000000 + Math.floor(Math.random() * 800000000)),
            platform, hostname: name.toLowerCase(), lastSeenAt: new Date(),
          },
        },
      },
    });
    demoEndpointIds.push(ep.id);
    // The screenshot admin needs a grant so "My Computers" is not empty.
    await prisma.computerAccess.create({
      data: { tenantId: tenant.id, endpointId: ep.id, userId: admin.id, grantedBy: admin.id },
    });
  }
  console.log(`Seeded ${demoBusinessIds.length} businesses, ${demoUserIds.length} people, ${demoEndpointIds.length} computers`);

  // The Downloads page and Quick Connect both render an "not configured yet"
  // warning until a RustDesk relay host is set, which is an accurate but
  // useless thing to show in documentation. Fictional host and key — the key
  // is only ever echoed back into a filename here, never used to reach
  // anything.
  const priorSettings = await prisma.tenantSettings.findFirst({
    where: { tenantId: tenant.id },
    select: { id: true, rustdeskRelayHost: true, rustdeskRelayPort: true, rustdeskPublicKey: true },
  });
  const DEMO_RELAY_HOST = 'remote.example.net';
  const DEMO_RELAY_KEY = 'YmFzZTY0ZXhhbXBsZWtleWZvcmRvY3Nvbmx5bm90cmVhbA=';
  if (priorSettings) {
    await prisma.tenantSettings.update({
      where: { id: priorSettings.id },
      data: {
        rustdeskRelayHost: DEMO_RELAY_HOST,
        rustdeskRelayPort: 21116,
        rustdeskPublicKey: DEMO_RELAY_KEY,
      },
    });
  } else {
    await prisma.tenantSettings.create({
      data: {
        tenantId: tenant.id,
        rustdeskRelayHost: DEMO_RELAY_HOST,
        rustdeskRelayPort: 21116,
        rustdeskPublicKey: DEMO_RELAY_KEY,
      },
    });
  }

  // Quick Connect must be on for its pages to render anything useful.
  const priorQuickConnect =
    (await prisma.platformSettings.findUnique({ where: { id: 'singleton' } }))?.quickConnectEnabled ?? false;
  await prisma.platformSettings.upsert({
    where: { id: 'singleton' },
    update: { quickConnectEnabled: true },
    create: { id: 'singleton', quickConnectEnabled: true },
  });

  const calloutMisses = [];

  try {
    const browser = await chromium.launch({ headless: true });
    const context = await browser.newContext({
      viewport: VIEWPORT,
      colorScheme: 'light',
      ignoreHTTPSErrors: true,
      // The demo businesses are in the Pacific Northwest; times on screen
      // (maintenance windows, "next opens") read in their zone.
      timezoneId: 'America/Los_Angeles',
    });

    // ── Login once, reuse the cookie for all page captures ──────────────
    const page = await context.newPage();
    await page.goto(`${WEB}/login`);
    await page.fill('input[type=email]', email);
    await page.fill('input[type=password]', password);
    await Promise.all([
      page.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 15_000 }),
      page.click('button[type=submit]'),
    ]);
    console.log('Logged in.');

    for (const theme of THEMES) {
      // Set the app's theme (Tailwind: html.dark for dark mode).
      await page.emulateMedia({ colorScheme: theme });
      await page.evaluate((t) => {
        try { localStorage.setItem('theme', t); } catch {}
        const html = document.documentElement;
        html.classList.remove('light', 'dark');
        html.classList.add(t);
      }, theme);

      for (const p of ONLY.length ? [] : PAGES) {
        const url = `${WEB}${p.path}`;
        try {
          await page.goto(url, { waitUntil: 'networkidle', timeout: 20_000 });
        } catch {
          console.log(`  · ${p.name}/${theme}: navigation slow, continuing`);
        }
        // Small settle for React query / animations
        await page.waitForTimeout(1200);
        await applyMasks(page);
        // Redact any potentially-secret text that snuck onto the page.
        await page.addStyleTag({ content: `
          :is(code,pre,input[type=password]) { filter: none; }
          [data-secret], [data-sensitive] { filter: blur(6px); }
        `});
        const file = path.join(OUT_DIR, `${p.name}-${theme}.png`);
        await page.screenshot({ path: file, fullPage: true });
        console.log(`  ✓ ${p.name}/${theme} → ${file}`);
      }
      for (const spec of CALLOUT_PAGES) {
        if (spec.signedOut) continue;
        if (ONLY.length && !ONLY.includes(spec.name)) continue;
        try {
          const ok = await captureWithCallouts(page, spec, OUT_DIR, theme);
          if (!ok) calloutMisses.push(`${spec.name}/${theme}`);
        } catch (e) {
          console.log(`  ✗ ${spec.name}/${theme} — ${e.message.split('\n')[0]}`);
          calloutMisses.push(`${spec.name}/${theme}`);
        }
      }
    }


    // ── Public pages, captured signed-OUT in a clean context ──────────────
    for (const theme of THEMES) {
      const anon = await browser.newContext({ viewport: VIEWPORT, colorScheme: theme, ignoreHTTPSErrors: true, timezoneId: 'America/Los_Angeles' });
      const anonPage = await anon.newPage();
      for (const p of ONLY.length ? [] : PUBLIC_PAGES) {
        try {
          await anonPage.goto(`${WEB}${p.path}`, { waitUntil: 'networkidle', timeout: 20_000 });
        } catch {
          console.log(`  · ${p.name}/${theme}: navigation slow, continuing`);
        }
        await anonPage.evaluate((t) => {
          const html = document.documentElement;
          html.classList.remove('light', 'dark');
          html.classList.add(t);
        }, theme);
        await anonPage.waitForTimeout(900);
        const file = path.join(OUT_DIR, `${p.name}-${theme}.png`);
        await anonPage.screenshot({ path: file, fullPage: true });
        console.log(`  ✓ ${p.name}/${theme} → ${file}`);
      }
      // Marked-up signed-out pages (the sign-in page), same zone and theme store.
      for (const spec of CALLOUT_PAGES) {
        if (!spec.signedOut || (ONLY.length && !ONLY.includes(spec.name))) continue;
        await anonPage.addInitScript((t) => { try { localStorage.setItem('theme', t); } catch { /* */ } }, theme);
        try {
          const ok = await captureWithCallouts(anonPage, spec, OUT_DIR, theme);
          if (!ok) calloutMisses.push(`${spec.name}/${theme}`);
        } catch (e) {
          console.log(`  ✗ ${spec.name}/${theme} — ${e.message.split('\n')[0]}`);
          calloutMisses.push(`${spec.name}/${theme}`);
        }
      }
      await anon.close();
    }

    // ── 0.167: the technician home, one fresh context per person and theme ──
    for (const spec of HOME_PAGES) {
      if (ONLY.length && !ONLY.includes(spec.name)) continue;
      const who = homeAs[spec.as];
      if (!who) { calloutMisses.push(`${spec.name} (no ${spec.as})`); continue; }
      for (const theme of spec.themes) {
        const ctx = await browser.newContext({ viewport: HOME_VIEWPORT, colorScheme: theme, ignoreHTTPSErrors: true, timezoneId: 'America/Los_Angeles' });
        // The application's own theme store, before any of its scripts run: never a CSS filter.
        await ctx.addInitScript((t) => { try { localStorage.setItem('theme', t); } catch { /* */ } }, theme);
        const hp = await ctx.newPage();
        try {
          await hp.goto(`${WEB}/login`);
          await hp.fill('input[type=email]', who);
          await hp.fill('input[type=password]', password);
          await Promise.all([hp.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 15_000 }), hp.click('button[type=submit]')]);
          const ok = await captureWithCallouts(hp, spec, OUT_DIR, theme);
          if (!ok) calloutMisses.push(`${spec.name}/${theme}`);
        } catch (e) {
          console.log(`  ✗ ${spec.name}/${theme} — ${e.message.split('\n')[0]}`);
          calloutMisses.push(`${spec.name}/${theme}`);
        }
        await ctx.close();
      }
    }

    await browser.close();
    if (calloutMisses.length) {
      // Loud rather than fatal: a moved selector should be obvious, but it
      // should not throw away the whole run's output.
      console.log(`\n! ${calloutMisses.length} marked-up capture(s) did not find every target:`);
      for (const m of calloutMisses) console.log(`    ${m}`);
      console.log('  Update the selectors in CALLOUT_PAGES.');
    }
    console.log('\n✓ Screenshots regenerated.');
  } finally {
    // Cleanup — remove every throwaway record, in FK-safe order.
    try {
      await prisma.platformSettings.update({
        where: { id: 'singleton' }, data: { quickConnectEnabled: priorQuickConnect },
      });
      // Put the real relay settings back. Leaving a documentation hostname in
      // place would point every generated installer at nowhere.
      if (priorSettings) {
        await prisma.tenantSettings.update({
          where: { id: priorSettings.id },
          data: {
            rustdeskRelayHost: priorSettings.rustdeskRelayHost,
            rustdeskRelayPort: priorSettings.rustdeskRelayPort,
            rustdeskPublicKey: priorSettings.rustdeskPublicKey,
          },
        });
      }
      await prisma.technicianAssignment.deleteMany({ where: { userId: { in: homeUsers } } });
      await prisma.userNavItem.deleteMany({ where: { userId: { in: [admin.id, ...homeUsers] } } });
      const allUsers = [admin.id, ...demoUserIds, ...homeUsers];
      await prisma.computerAccess.deleteMany({ where: { userId: { in: allUsers } } });
      await prisma.connectionGrant.deleteMany({ where: { userId: { in: allUsers } } });
      await prisma.supportSession.deleteMany({ where: { technicianId: { in: allUsers } } });
      await prisma.launcherToken.deleteMany({ where: { userId: { in: allUsers } } });
      await prisma.activityLog.deleteMany({ where: { actorId: { in: allUsers } } });
      await prisma.membership.deleteMany({ where: { userId: { in: allUsers } } });
      await prisma.invitation.deleteMany({ where: { invitedById: { in: allUsers } } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: demoEndpointIds } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: demoEndpointIds } } });
      await prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: demoBusinessIds } } });
      // The install link guide/add-device-3 made, unused.
      await prisma.deviceClaimToken.deleteMany({ where: { createdById: admin.id } });
      await prisma.activityLog.updateMany({
        where: { customerId: { in: demoBusinessIds } }, data: { customerId: null },
      });
      await prisma.customer.deleteMany({ where: { id: { in: demoBusinessIds } } });
      await prisma.user.deleteMany({ where: { id: { in: allUsers } } });
      console.log('Demo data removed.');
    } catch (e) {
      console.error('Cleanup failed — inspect manually:', e.message);
    }
    await prisma.$disconnect();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
