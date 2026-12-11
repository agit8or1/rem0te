#!/usr/bin/env node
/**
 * Rem0te screenshot + video capture.
 *
 * Drives the real UI with Playwright and writes the gallery under
 * docs/images/github/. Themes are set through the application's own theme
 * store (localStorage `theme`, which ThemeProvider reads and turns into
 * `<html class="dark">`) — never a CSS filter, so what is captured is the
 * shipped theme.
 *
 * It refuses to run against anything but an isolated demo stack. See
 * docs/screenshots.md ("Regenerating these") for the full procedure.
 *
 *   WEB_URL=http://127.0.0.1:4000 \
 *   EMAIL=operator@rem0te.example.com PASSWORD=... \
 *   node scripts/capture-media.mjs [--only <name,name>] [--video]
 *
 * Nothing here writes to the application: masking happens in the browser DOM
 * immediately before the shutter, so stored records are untouched.
 */
import { chromium } from 'playwright';
import { mkdir, writeFile, readFile } from 'fs/promises';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { fileURLToPath } from 'url';
import path from 'path';
import { applyMasks } from './capture-masks.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '../../..');
const OUT = process.env.OUT_DIR ?? path.join(ROOT, 'docs/images/github');
const WEB = process.env.WEB_URL ?? 'http://127.0.0.1:4000';
const VIEWPORT = { width: 1440, height: 1000 };
const SCALE = 2;

// A capture run seeds fictional businesses. Refuse anything that looks live.
if (/:(3000|443)\b/.test(WEB) || /https:\/\//.test(WEB)) {
  throw new Error(`Refusing to capture against ${WEB} — point WEB_URL at the isolated demo stack`);
}

// Masking lives in capture-masks.mjs, shared with screenshots.mjs.

/** Kill animation so a capture never lands mid-transition. */
const STILL = `*,*::before,*::after{animation:none!important;transition:none!important;
  animation-duration:0s!important;transition-duration:0s!important;caret-color:transparent!important}
  *{scrollbar-width:none!important}::-webkit-scrollbar{display:none!important}`;

/** Narrow captures: a phone-width viewport, for the responsive layout. */
const NARROW = { width: 390, height: 844 };
/** 0.167: the technician home's own size, 1366 × 768 at 100% zoom. */
const HOME = { width: 1366, height: 768 };

/**
 * 0.52's toast fires when one of your tasks finishes while the console is
 * open. TASK_FINISH_CMD answers the demo's running install (the docs stack's
 * `_docs-demo-almanac.ts finish`, against reboot_remote_docs only); without
 * it the toast shots are skipped. They run only when named in ONLY, because
 * answering the install changes what the other task shots show.
 */
async function finishTask() {
  const cmd = process.env.TASK_FINISH_CMD;
  if (!cmd) throw new Error('TASK_FINISH_CMD is not set');
  await promisify(execFile)('/bin/sh', ['-c', cmd], { timeout: 120000 });
}

/** Scroll the app's own scroller so `sel` sits at the top, clear of the sticky header. */
const toTop = (sel) => (p) => p.evaluate((q) => {
  const el = document.querySelector(q); if (!el) return;
  el.scrollIntoView({ block: 'start' });
  let m = el.parentElement; while (m && !(m.scrollHeight > m.clientHeight + 20 && /auto|scroll/.test(getComputedStyle(m).overflowY))) m = m.parentElement;
  (m ?? document.scrollingElement).scrollBy(0, -80);
}, sel);

/** Pick a business in the page's first <select> (pages that start with "Choose a business…"). */
const pickBusiness = (sel, label) => async (p) => {
  await p.waitForSelector(sel, { timeout: 15000 });
  await p.selectOption(sel, { label });
};

export const SHOTS = [
  // ── Overview and dashboards ────────────────────────────────────────────
  { name: 'dashboard-light', path: '/dashboard', theme: 'light', wait: 'text=Work on next', settle: 3000 },
  { name: 'dashboard-dark', path: '/dashboard', theme: 'dark', wait: 'text=Work on next', settle: 3000 },
  { name: 'dashboard-narrow-light', path: '/dashboard', theme: 'light', viewport: 'narrow', wait: 'text=Work on next', settle: 3000 },
  // 0.36: the phone dashboard in dark too, now that it has its own layout (0.34–0.35).
  { name: 'dashboard-narrow-dark', path: '/dashboard', theme: 'dark', viewport: 'narrow', wait: 'text=Work on next', settle: 3000 },
  // 0.167 (ux.dashboard-images): the technician home at 1366 × 768, as three people see it, mostly dark.
  // `as` signs in with OWNER_EMAIL or TECH_EMAIL (PERSONA_PASSWORD) instead of EMAIL; none means EMAIL.
  { name: 'home-1366-dark', path: '/dashboard', theme: 'dark', viewport: 'home', wait: '[data-list="queue"]', settle: 3000 },
  { name: 'home-1366-light', path: '/dashboard', theme: 'light', viewport: 'home', wait: '[data-list="queue"]', settle: 3000 },
  { name: 'home-preview-dark', path: '/dashboard', theme: 'dark', viewport: 'home', wait: '[data-list="queue"]', settle: 1500,
    before: async (p) => { await p.waitForTimeout(1500); await p.locator('[data-list="queue"] [data-testid="queue-preview-toggle"]').first().click(); await p.waitForSelector('[data-testid="dashboard-preview"]', { timeout: 10000 }); } },
  { name: 'home-mine-dark', path: '/dashboard?view=mine', theme: 'dark', viewport: 'home', wait: '[data-list="queue"]', settle: 3000 },
  { name: 'home-owner-dark', as: 'owner', path: '/dashboard', theme: 'dark', viewport: 'home', wait: '[data-list="queue"]', settle: 3000 },
  { name: 'home-technician-dark', as: 'technician', path: '/dashboard', theme: 'dark', viewport: 'home', wait: '[data-list="queue"]', settle: 3000 },
  { name: 'home-narrow-dark', path: '/dashboard', theme: 'dark', viewport: 'narrow', wait: '[data-list="queue"]', settle: 2000,
    before: async (p) => { await p.waitForTimeout(1500); await p.locator('[data-list="queue"] [data-testid="queue-preview-toggle"]').first().click().catch(() => {}); await p.waitForTimeout(600); } },
  { name: 'search-dark', path: '/dashboard', theme: 'dark', wait: 'text=Work on next', settle: 800,
    before: async (p) => {
      await p.keyboard.press('Control+k');
      await p.fill('[data-testid="global-search-input"]', 'harb');
      await p.waitForSelector('#gs-results [role="group"]', { timeout: 10000 });
    } },
  { name: 'businesses-light', path: '/businesses', theme: 'light', wait: 'text=Northwind Dental' },
  { name: 'business-overview-dark', maxHeight: 700, path: '@business', theme: 'dark', wait: 'text=Quick Connect' },

  // ── Visual insights and monitoring ─────────────────────────────────────
  { name: 'client-map-dark', path: '/dashboard', theme: 'dark', wait: '[data-testid="dashboard-map"]', settle: 4000,
    clip: '@element', element: '[data-testid="dashboard-map"]' },
  { name: 'alerts-dark', path: '/alerts', theme: 'dark', wait: 'text=Tacoma warehouse', settle: 2000 },
  { name: 'sessions-live-dark', path: '/sessions', theme: 'dark', wait: 'text=Connected' },
  { name: 'session-history-light', path: '/sessions', theme: 'light', click: ['[role="tab"]:has-text("History")'], settle: 3000 },
  { name: 'audit-timeline-dark', path: '/audit', theme: 'dark', settle: 3500 },
  { name: 'audit-timeline-light', path: '/audit', theme: 'light', settle: 3500 },
  { name: 'system-status-dark', path: '/admin/status', theme: 'dark', settle: 4000 },
  { name: 'security-overview-light', maxHeight: 620, path: '/admin/security', theme: 'light', settle: 4000 },

  // ── Device inventory ───────────────────────────────────────────────────
  { name: 'computers-inventory-light', path: '/endpoints', theme: 'light', wait: 'table' },
  { name: 'computers-inventory-dark', path: '/endpoints', theme: 'dark', wait: 'table' },
  { name: 'device-list-narrow-dark', path: '/endpoints', theme: 'dark', viewport: 'narrow', wait: 'main', settle: 3000 },
  { name: 'device-bulk-dark', path: '/endpoints', theme: 'dark', wait: 'table', settle: 800,
    before: async (p) => {
      for (const n of ['ACF-CAD-WS', 'ACF-SHOPFLOOR-1', 'CASC-AUDIT-02']) await p.check(`input[aria-label="Select ${n}"]`).catch(() => {});
      await p.evaluate(() => { for (const el of document.querySelectorAll('*')) if (el.scrollTop) el.scrollTop = 0; });
    } },
  { name: 'device-views-light', path: '/endpoints', theme: 'light', wait: 'table', settle: 800,
    before: async (p) => { await p.click('button:has-text("Views")'); await p.waitForSelector('[role="menu"]', { timeout: 10000 }); } },
  { name: 'business-computers-dark', path: '@business', theme: 'dark', click: ['button:has-text("Devices (")'], settle: 2500 },
  { name: 'device-detail-light', maxHeight: 1100, path: '@endpoint', theme: 'light', settle: 3500 },
  { name: 'device-overview-narrow-light', path: '@endpoint', theme: 'light', viewport: 'narrow', settle: 3500 },
  { name: 'device-resources-light', path: '@endpoint', theme: 'light', settle: 3500,
    clip: '@resources' },
  { name: 'device-specs-dark', path: '@endpoint', theme: 'dark', settle: 3500,
    clip: '@specs' },
  { name: 'device-performance-light', path: '@endpoint?tab=performance', theme: 'light', wait: '[data-testid="performance-tab"]', settle: 2500,
    before: async (p) => { await p.click('[data-testid="metric-range-7d"]').catch(() => {}); } },
  { name: 'device-performance-dark', path: '@endpoint?tab=performance', theme: 'dark', wait: '[data-testid="performance-tab"]', settle: 2500 },
  { name: 'device-processes-dark', path: '@endpoint?tab=processes', theme: 'dark', wait: '[data-testid="snapshot-age"]', settle: 1500 },
  { name: 'device-services-light', path: '@endpoint?tab=services', theme: 'light', wait: '[data-testid="snapshot-age"]', settle: 1500 },
  { name: 'device-network-dark', path: '@endpoint?tab=network', theme: 'dark', wait: '[data-testid="adapter"]', settle: 1500 },
  { name: 'device-patches-light', path: '@endpoint?tab=patches', theme: 'light', settle: 3000 },
  { name: 'device-event-log-dark', maxHeight: 1000, path: '@endpoint?tab=events', theme: 'dark', settle: 3000 },
  { name: 'device-linux-dark', path: '@endpoint:CASC-FILESRV', theme: 'dark', settle: 3500 },
  // 0.36: the 0.35 states. Reachable through RustDesk with the agent silent for three days (amber), and a
  // computer whose offline monitor comes from its device group (Remote depots), not from its business.
  { name: 'device-agent-silent-light', maxHeight: 900, path: '@endpoint:NWD-BILLING-RMT', theme: 'light', wait: '[data-testid="device-status"]', settle: 3000 },
  { name: 'device-group-monitor-dark', maxHeight: 1100, path: '@endpoint:HARB-DEPOT-BOI?tab=monitoring', theme: 'dark', wait: '[data-testid="endpoint-monitoring"]', settle: 2500 },
  // 0.45–0.48: the device tabs that act or ask. The docs stack has an approval signer in direct
  // mode, a throwaway signed release the demo agents report, and loopback stand-ins for the AI
  // provider and PSA webhook (prisma/_docs-demo-dispatch.ts, docs/screenshots.md).
  { name: 'ask-ai-dark', path: '@endpoint:HARB-DISPATCH-01?tab=events', theme: 'dark', settle: 1200,
    before: async (p) => {
      await p.waitForSelector('button:has-text("Ask AI")', { timeout: 15000 });
      await p.click('button:has-text("Ask AI") >> nth=0');
      await p.waitForSelector('text=Safe next steps', { timeout: 30000 });
    } },
  { name: 'create-ticket-light', path: '@endpoint:HARB-DISPATCH-01?tab=events', theme: 'light', settle: 1200,
    before: async (p) => {
      await p.waitForSelector('button:has-text("Create ticket")', { timeout: 15000 });
      await p.click('button:has-text("Create ticket") >> nth=0');
      await p.waitForSelector('#ticket-subject', { timeout: 10000 });
      await p.waitForTimeout(800);
      await p.fill('#ticket-note', 'Dispatch cannot print labels. Spooler restarted remotely; watching for a repeat.');
    } },
  { name: 'actions-spooler-light', maxHeight: 900, path: '@endpoint:HARB-DISPATCH-01?tab=actions', theme: 'light', wait: '[data-testid="action-service-state"]', settle: 1500 },
  { name: 'service-control-dark', height: 1500, path: '@endpoint:HARB-DISPATCH-01?tab=services', theme: 'dark', settle: 1000,
    before: async (p) => {
      await p.waitForSelector('input[aria-label="Filter services"]', { timeout: 15000 });
      await p.fill('input[aria-label="Filter services"]', 'sp');
      await p.waitForTimeout(600);
      await p.click('tr:has-text("Print Spooler") button:has-text("Startup type")');
      await p.waitForSelector('[data-testid="control-dialog"]', { timeout: 10000 });
    } },
  { name: 'process-stop-light', path: '@endpoint:HARB-DISPATCH-01?tab=processes', theme: 'light', settle: 1000,
    before: async (p) => {
      await p.waitForSelector('[data-testid="snapshot-age"]', { timeout: 15000 });
      await p.click('tr:has-text("SearchIndexer") button:has-text("End process")');
      await p.waitForSelector('[data-testid="control-dialog"]', { timeout: 10000 });
    } },
  // Light runs before dark: opening the chat (chat-files-dark) marks its replies read.
  { name: 'chat-inbox-light', maxHeight: 500, path: '/dashboard', theme: 'light', wait: '[data-testid="chat-inbox-badge"]', settle: 1000,
    before: async (p) => {
      await p.waitForSelector('[data-testid="chat-inbox-badge"]', { timeout: 20000 });
      await p.click('[data-testid="chat-inbox-trigger"]');
      await p.waitForSelector('[data-testid="chat-inbox-item"]', { timeout: 10000 });
    } },
  { name: 'chat-files-dark', path: '@endpoint:HARB-DISPATCH-01?tab=chat', theme: 'dark', wait: '[data-testid="chat-attachment-image"]', settle: 1500,
    before: async (p) => {
      await p.waitForSelector('[data-testid="chat-attachment-image"]', { timeout: 15000 });
      await p.waitForTimeout(1000);
      await p.evaluate(() => {
        const t = document.querySelector('[data-testid="chat-transcript"]');
        const a = document.querySelector('[data-testid="chat-attachment"]');
        if (t && a) t.scrollTop = a.getBoundingClientRect().top - t.getBoundingClientRect().top + t.scrollTop - 70;
      });
    } },
  { name: 'my-computers-dark', path: '/my-computers', theme: 'dark', settle: 3000 },
  { name: 'unassigned-light', maxHeight: 620, path: '/admin/unassigned', theme: 'light', settle: 2500 },

  // ── Everyday workflows ─────────────────────────────────────────────────
  // Add Device, up to the operating-system step. The next step makes a real
  // single-use install link; the in-app guide (screenshots.mjs) captures it.
  { name: 'add-device-light', path: '/endpoints/enroll', theme: 'light', settle: 1000,
    before: async (p) => {
      await p.waitForSelector('#ad-business', { timeout: 15000 });
      await p.selectOption('#ad-business', { label: 'Harbor Logistics' });
      await p.waitForTimeout(800);
      await p.selectOption('#ad-site', { label: 'Tacoma warehouse' });
      await p.check('input[name="ad-access"] >> nth=1');
      await p.click('[data-testid="place-next"]');
      await p.check('input[name="ad-os"] >> nth=0');
    } },
  { name: 'add-device-dark', path: '/endpoints/enroll', theme: 'dark', settle: 1000,
    before: async (p) => {
      await p.waitForSelector('#ad-business', { timeout: 15000 });
      await p.selectOption('#ad-business', { label: 'Cascade Accounting' });
      await p.waitForTimeout(800);
    } },
  { name: 'downloads-dark', path: '/downloads', theme: 'dark', settle: 3000 },
  { name: 'quick-connect-light', path: '/quick-connect', theme: 'light', settle: 2500 },
  // What a Tactical RMM URL Action lands on when a hostname is ambiguous. The
  // demo data carries a deliberate cross-business collision on "reception-pc"
  // for exactly this, because the refusal to guess is the point of the feature.
  // No `client` on purpose. Passing one would narrow the two candidates to a
  // single business, and a single match does not show a picker — it connects,
  // which during a capture means a credential issued and a .cmd download. The
  // shot needs the ambiguous case, which is the hostname alone.
  { name: 'trmm-match-dark', maxHeight: 900, theme: 'dark', settle: 2500,
    path: '/trmm?host=reception-pc&agent=demo-agent-0001' },
  { name: 'help-dark', path: '/help', theme: 'dark', settle: 3000 },

  // ── Automation, patching and reports ───────────────────────────────────
  { name: 'reports-patch-light', path: '/reports', theme: 'light', wait: 'text=By business', settle: 1500 },
  { name: 'reports-offline-dark', path: '/reports/offline-time', theme: 'dark', wait: 'text=Export CSV', settle: 2500 },
  { name: 'reports-alerts-light', path: '/reports/alert-frequency', theme: 'light', wait: 'text=Export CSV', settle: 2500 },
  { name: 'script-library-dark', path: '/automation/scripts', theme: 'dark', wait: 'text=Clear stuck print queue', settle: 1500 },
  { name: 'script-review-light', path: '@script:Clear stuck print queue', theme: 'light', wait: 'text=Static checks', settle: 1500 },
  // 0.111: the master catalog — the starter set Rem0te ships, each in review, and who enables (L3 and above).
  { name: 'master-catalog-light', path: '/automation/scripts', theme: 'light', height: 1500, wait: '[data-testid="script-starter"]', settle: 1500 },
  // 0.111.1 (UX P1-18): pages added since the gallery was last regenerated.
  { name: 'security-centre-light', path: '/security', theme: 'light', height: 1400, settle: 2500 },
  { name: 'templates-light', path: '/settings/templates', theme: 'light', height: 1400, settle: 1500 },
  { name: 'guided-setup-light', path: '/setup', theme: 'light', height: 1400, wait: '[data-testid="setup-steps"]', settle: 2000 },
  { name: 'alert-quality-light', path: '/alerts/quality', theme: 'light', height: 1300, settle: 2500 },
  { name: 'device-health-report-light', path: '/reports/endpoint-health', theme: 'light', height: 1400, wait: '[data-testid="health-totals"]', settle: 2000 },
  // 0.43: browsing the winget index and ticking packages. Never presses Add: that reads manifests from winget-pkgs.
  { name: 'winget-browse-light', path: '/automation/software', theme: 'light', settle: 1200,
    before: async (p) => {
      await p.waitForSelector('[data-testid="winget-catalog"] table', { timeout: 15000 });
      for (const n of ['7-Zip', 'Mozilla Firefox', 'Notepad++']) await p.check(`input[aria-label="Select ${n}"]`).catch(() => {});
      // Ticking scrolls the table; frame its top (target, filter, letters, Add N selected).
      await p.evaluate(() => {
        const n = document.querySelector('[data-testid="winget-catalog"]');
        n?.scrollIntoView({ block: 'start' });
        // The content pane scrolls, not the window; leave room for the sticky header.
        for (let el = n?.parentElement; el; el = el.parentElement) {
          if (el.scrollHeight > el.clientHeight && /auto|scroll/.test(getComputedStyle(el).overflowY)) { el.scrollBy(0, -110); return; }
        }
        window.scrollBy(0, -110);
      });
    } },
  { name: 'client-updates-light', path: '/settings/client-updates', theme: 'light', settle: 2000,
    before: pickBusiness('#cu-business', 'Harbor Logistics') },
  { name: 'patch-policies-dark', path: '/patching', theme: 'dark', settle: 2000,
    before: pickBusiness('main select', 'Harbor Logistics') },
  // 0.50: the business's company-wide and assignable policies, and each
  // computer's Patch policy (prisma/_docs-demo-roster.ts).
  ...['light', 'dark'].map((theme) => ({ name: `company-policy-${theme}`, path: '/patching', theme, height: 1500, settle: 1200,
    before: async (p) => {
      await pickBusiness('main select', 'Harbor Logistics')(p);
      await p.waitForSelector('[data-testid="company-policies"] summary', { timeout: 10000 });
      await p.click('[data-testid="company-policies"] summary:has-text("Left out")');
      await p.click('[data-testid="company-policies"] summary:has-text("Each device")');
      await p.evaluate(() => document.querySelector('[data-testid="company-policies"]').scrollIntoView({ block: 'start' }));
    } })),
  ...['light', 'dark'].map((theme) => ({ name: `patch-policy-setting-${theme}`, path: '@endpoint:HARB-DISPATCH-01?tab=patches', theme, settle: 1000,
    before: async (p) => {
      await p.waitForSelector('[data-testid="patch-policy-setting"]', { timeout: 15000 });
      await p.evaluate(() => document.querySelector('[data-testid="patch-policy-setting"]').scrollIntoView({ block: 'center' }));
    } })),
  // 0.52: task progress — Automation → Tasks, a computer's Tasks panel, and the
  // Patches tab's Latest install card; scheduled installs. 0.53: a monthly
  // policy window. prisma/_docs-demo-almanac.ts seeds what these show.
  ...['light', 'dark'].map((theme) => ({ name: `tasks-${theme}`, path: '/automation/tasks', theme, height: 1300, wait: '[data-testid="tasks-list"]', settle: 1500 })),
  ...['light', 'dark'].map((theme) => ({ name: `device-tasks-${theme}`, path: '@endpoint:HARB-GATEHOUSE', theme, settle: 1200, clip: '@element', element: '[data-testid="device-tasks"]',
    before: async (p) => {
      await p.waitForSelector('[data-testid="device-tasks"] [data-testid="task-row"]', { timeout: 15000 });
      await p.click('[data-testid="device-tasks-toggle"]');
    } })),
  ...['light', 'dark'].map((theme) => ({ name: `latest-install-${theme}`, path: '@endpoint:HARB-DISPATCH-01?tab=patches', theme, height: 1200, settle: 1200, clip: '@element', element: '[data-testid="patch-after-install"]',
    before: async (p) => { await p.waitForSelector('[data-testid="patch-after-install"]', { timeout: 15000 }); await toTop('[data-testid="patch-after-install"]')(p); } })),
  ...['light', 'dark'].map((theme) => ({ name: `schedule-install-${theme}`, path: '@endpoint:HARB-DISPATCH-01?tab=patches', theme, height: 1400, settle: 1200, clip: '@element',
    element: 'div.rounded-xl:has(> div [data-testid="schedule-choice"]), div.rounded-lg:has(> div [data-testid="schedule-choice"])',
    before: async (p) => {
      await p.waitForSelector('[data-testid="schedule-use-policy-window"]', { timeout: 15000 });
      await p.click('label:has-text("KB5070112") input[type="checkbox"]');
      await p.click('[data-testid="schedule-use-policy-window"]');
      await p.fill('#inst-reason', 'November .NET update again, in the dispatch desk\'s window');
    } })),
  ...['light', 'dark'].map((theme) => ({ name: `monthly-window-${theme}`, path: '/patching', theme, height: 1300, settle: 1500, clip: '@element', element: '[data-testid="pol-window"]',
    before: async (p) => {
      await pickBusiness('main select', 'Harbor Logistics')(p);
      await p.click('button:has-text("New policy")');
      await p.waitForSelector('[data-testid="pol-monthly"]', { timeout: 10000 });
      await p.click('[data-testid="pol-monthly"]');
      await p.fill('[data-testid="pol-offset"]', '2');
      await p.waitForSelector('[data-testid="pol-occurrence"] >> nth=2', { timeout: 10000 });
      await toTop('[data-testid="pol-window"]')(p);
    } })),
  // The toast: run only when named (see finishTask).
  ...['light', 'dark'].map((theme) => ({ name: `task-toast-${theme}`, path: '/automation/tasks', theme, height: 1000, wait: '[data-testid="tasks-list"]', settle: 800, explicit: true,
    before: async (p) => {
      await p.waitForTimeout(6000); // the watcher's first answer sets where it reads from
      await finishTask();
      await p.waitForSelector('[data-testid="task-toast"]', { timeout: 90000 }); // the watcher polls every 15–60 s (0.108)
    } })),
  // 0.49: Settings → Confirm it is you.
  ...['light', 'dark'].map((theme) => ({ name: `confirm-it-is-you-${theme}`, path: '/settings?tab=confirm', theme, height: 1300, wait: '[data-testid="confirm-policy"]', settle: 1200 })),
  // 0.48.2: the reinstall link, from the More menu, and Add device bound to the computer.
  { name: 'reinstall-menu-dark', maxHeight: 700, path: '@endpoint:HARB-WAREHOUSE-2', theme: 'dark', wait: '[data-testid="header-reinstall-hint"]', settle: 800,
    before: async (p) => {
      await p.waitForSelector('[data-testid="header-reinstall-hint"]', { timeout: 15000 });
      await p.click('button:has-text("More")');
      await p.waitForSelector('[data-testid="action-reinstall-link"]', { timeout: 10000 });
    } },
  { name: 'reinstall-banner-light', path: '@reinstall:HARB-WAREHOUSE-2', theme: 'light', wait: '[data-testid="reinstall-banner"]', settle: 1500 },
  // 0.46: automatic agent updates per computer (the Agent card) and per business.
  { name: 'agent-auto-update-light', path: '@endpoint:HARB-DISPATCH-01', theme: 'light', settle: 1200, clip: '@element',
    element: 'div.rounded-xl:has([data-testid="agent-auto-update"]), div.rounded-lg:has([data-testid="agent-auto-update"])',
    before: async (p) => { await p.waitForSelector('[data-testid="agent-auto-update-select"]', { timeout: 15000 }); } },
  { name: 'business-agent-auto-update-dark', maxHeight: 960, path: '@business', theme: 'dark', wait: '[data-testid="business-agent-auto-update"]', settle: 1200 },

  // ── Access and administration ──────────────────────────────────────────
  { name: 'access-model-light', path: '/admin/access', theme: 'light', settle: 3000 },
  { name: 'access-users-dark', path: '/admin/access', theme: 'dark',
    click: ['button:has-text("Business Users")'], settle: 3000 },
  { name: 'access-admins-light', maxHeight: 660, path: '/admin/access', theme: 'light',
    click: ['button:has-text("Platform Admins")'], settle: 2500 },
  { name: 'users-dark', path: '/users', theme: 'dark', settle: 2500 },
  { name: 'account-security-light', path: '/account', theme: 'light', settle: 3000 },

  // ── Configuration ──────────────────────────────────────────────────────
  { name: 'settings-dark', maxHeight: 820, path: '/settings', theme: 'dark',
    click: ['button:has-text("RustDesk")'], settle: 3000 },
  { name: 'branding-light', maxHeight: 760, path: '/settings/branding', theme: 'light', settle: 3000 },
  // 0.48: the AI provider (a plainly fake key, answered by a loopback stand-in) and the PSA connector.
  { name: 'settings-ai-light', maxHeight: 940, path: '/settings/ai', theme: 'light', wait: '[data-testid="ai-test"]', settle: 1500 },
  { name: 'settings-psa-dark', maxHeight: 820, path: '/settings/psa', theme: 'dark', wait: '#psa-kind-global', settle: 1500 },
  { name: 'release-history-dark', path: '/about', theme: 'dark', settle: 3000 },
  { name: 'documentation-light', path: '/docs', theme: 'light', settle: 3500 },

  // ── 0.191.2: the README's flagship sections (mostly dark, a phone view each) ──
  { name: 'technician-access-dark', path: '/admin/technicians', theme: 'dark', click: ['[role="tab"]:has-text("Assignments")'], settle: 3000 },
  { name: 'technician-approvals-dark', maxHeight: 900, path: '/technician-approvals', theme: 'dark', settle: 2500 },
  { name: 'remote-access-policy-dark', path: '/settings/security/remote-access', theme: 'dark', settle: 2500 },
  { name: 'containment-dark', path: '/settings/security/containment', theme: 'dark', settle: 2500 },
  { name: 'deploy-agents-dark', path: '/admin/deploy', theme: 'dark', settle: 2500 },
  { name: 'automation-schedules-dark', path: '/automation/schedules', theme: 'dark', settle: 2500 },
  { name: 'software-catalog-dark', path: '/automation/software', theme: 'dark', settle: 2500 },
  { name: 'patch-compliance-dark', path: '/reports/patch-compliance', theme: 'dark', settle: 3000 },
  { name: 'security-compliance-dark', path: '/security/compliance', theme: 'dark', settle: 3500 },
  { name: 'integrations-dark', path: '/settings/integrations', theme: 'dark', settle: 3000 },
  { name: 'device-actions-dark', maxHeight: 1000, path: '@endpoint:HARB-DISPATCH-01?tab=actions', theme: 'dark', wait: '[data-testid="action-service-state"]', settle: 1500 },
  { name: 'device-patches-dark', path: '@endpoint:HARB-DISPATCH-01?tab=patches', theme: 'dark', settle: 3000 },
  { name: 'device-diagnostics-dark', path: '@endpoint:HARB-DISPATCH-01?tab=diagnostics', theme: 'dark', settle: 3000 },
  { name: 'device-overview-dark', maxHeight: 1100, path: '@endpoint:HARB-DISPATCH-01', theme: 'dark', settle: 3500 },
  { name: 'businesses-dark', path: '/businesses', theme: 'dark', wait: 'text=Northwind Dental' },
  { name: 'device-overview-narrow-dark', path: '@endpoint:HARB-DISPATCH-01', theme: 'dark', viewport: 'narrow', settle: 3500 },
  { name: 'alerts-narrow-dark', path: '/alerts', theme: 'dark', viewport: 'narrow', settle: 2500 },
];

async function signIn(ctx, as = null) {
  const page = await ctx.newPage();
  await page.goto(`${WEB}/login`, { waitUntil: 'networkidle' });
  const email = as === 'owner' ? process.env.OWNER_EMAIL : as === 'technician' ? process.env.TECH_EMAIL : process.env.EMAIL;
  if (!email) throw new Error(`no sign-in for ${as ?? 'the operator'} (OWNER_EMAIL / TECH_EMAIL)`);
  await page.fill('input[type="email"]', email);
  await page.fill('input[type="password"]', as ? process.env.PERSONA_PASSWORD : process.env.PASSWORD);
  await page.click('button[type="submit"]');
  await page.waitForURL((u) => !u.pathname.includes('/login'), { timeout: 30000 });
  return page;
}

async function makeContext(browser, theme, viewport = VIEWPORT) {
  const ctx = await browser.newContext({
    viewport, deviceScaleFactor: SCALE,
    colorScheme: theme, reducedMotion: 'reduce',
    // The demo businesses are in the Pacific Northwest; times on screen read
    // in their zone rather than the capture host's.
    timezoneId: 'America/Los_Angeles',
  });
  // The app reads localStorage.theme on mount — set it before any script runs
  // so the first paint is already the right theme.
  await ctx.addInitScript((t) => { try { localStorage.setItem('theme', t); } catch {} }, theme);
  return ctx;
}

async function run() {
  await mkdir(OUT, { recursive: true });
  const only = process.env.ONLY?.split(',').map((s) => s.trim()).filter(Boolean);
  const shots = only?.length ? SHOTS.filter((s) => only.includes(s.name)) : SHOTS.filter((s) => !s.explicit);

  const browser = await chromium.launch();
  const manifest = [];
  let businessId = null, endpointId = null;

  const groups = [];
  for (const as of [null, 'owner', 'technician']) for (const [theme, vpName] of [['light', 'desktop'], ['dark', 'desktop'], ['light', 'narrow'], ['dark', 'narrow'], ['light', 'home'], ['dark', 'home']]) groups.push([as, theme, vpName]);
  for (const [as, theme, vpName] of groups) {
    const themeShots = shots.filter((s) => s.theme === theme && (s.viewport ?? 'desktop') === vpName && (s.as ?? null) === as);
    if (!themeShots.length) continue;
    const vp = vpName === 'narrow' ? NARROW : vpName === 'home' ? HOME : VIEWPORT;

    const ctx = await makeContext(browser, theme, vp);
    const page = await signIn(ctx, as);

    // Resolve one business and one endpoint id for the @-placeholders.
    if (!businessId) {
      const r = await page.evaluate(async () => {
        // The API wraps lists under a named key (data.customers / data.endpoints),
        // not a generic `items` — pick whichever array comes back.
        const arr = (d) => d?.data?.customers ?? d?.data?.endpoints ?? d?.data?.items
          ?? (Array.isArray(d?.data) ? d.data : []);
        const b = await fetch('/api/v1/customers?limit=50').then((x) => x.json()).catch(() => null);
        const list = arr(b);
        const harbor = list.find((c) => /Harbor/.test(c.name)) ?? list[0];
        const e = await fetch('/api/v1/endpoints?limit=50').then((x) => x.json()).catch(() => null);
        const eps = arr(e);
        // HARB-DISPATCH-01 by name: it carries every 0.31–0.33 demo record
        // (history, snapshots, the open alert), so the device shots agree.
        const online = eps.find((x) => x.name === 'HARB-DISPATCH-01') ?? eps.find((x) => x.isOnline && /HARB/.test(x.name ?? '')) ?? eps.find((x) => x.isOnline) ?? eps[0];
        return { businessId: harbor?.id ?? null, endpointId: online?.id ?? null };
      });
      businessId = r.businessId; endpointId = r.endpointId;
    }

    for (const s of themeShots) {
      let target = s.path;
      // "@endpoint:<name>" and "@script:<name>" resolve by name through the API.
      const named = /^@(endpoint|script):([^?]+)(\?.*)?$/.exec(target);
      if (named) {
        const [, kind, name, q] = named;
        const id = await page.evaluate(async ([k, n]) => {
          if (k === 'endpoint') {
            const r = await fetch(`/api/v1/endpoints?search=${encodeURIComponent(n)}&pageSize=25`).then((x) => x.json()).catch(() => null);
            const l = r?.data?.endpoints ?? r?.data?.items ?? [];
            return l.find((x) => x.name === n)?.id ?? null;
          }
          const r = await fetch('/api/v1/scripts').then((x) => x.json()).catch(() => null);
          const l = r?.data?.scripts ?? r?.data?.items ?? (Array.isArray(r?.data) ? r.data : []);
          return l.find((x) => x.name === n)?.id ?? null;
        }, [kind, name]);
        target = `${kind === 'endpoint' ? '/endpoints' : '/automation/scripts'}/${id}${q ?? ''}`;
      }
      const ri = /^@reinstall:(.+)$/.exec(target);
      if (ri) {
        const r = await page.evaluate(async (n) => {
          const x = await fetch(`/api/v1/endpoints?search=${encodeURIComponent(n)}&pageSize=25`).then((y) => y.json()).catch(() => null);
          const e = (x?.data?.endpoints ?? x?.data?.items ?? []).find((y) => y.name === n);
          return e ? { id: e.id, businessId: e.customerId ?? e.business?.id ?? null } : null;
        }, ri[1]);
        target = `/endpoints/enroll?endpointId=${r?.id}&businessId=${r?.businessId}`;
      }
      target = target
        .replace('@business', `/businesses/${businessId}`)
        .replace('@endpoint', `/endpoints/${endpointId}`);
      const p = s.anon ? await (await makeContext(browser, theme)).newPage() : page;
      // A dialog taller than the window (the service and process dialogs)
      // would be cut off with its buttons below the fold: a taller window.
      if (s.height) await p.setViewportSize({ width: vp.width, height: s.height });
      try {
        await p.goto(`${WEB}${target}`, { waitUntil: 'networkidle', timeout: 40000 });
        await p.addStyleTag({ content: STILL });
        if (s.wait) await p.waitForSelector(s.wait, { timeout: 15000 }).catch(() => {});
        if (s.before) await s.before(p);
        for (const c of s.click ?? []) {
          await p.click(c, { timeout: 8000 }).catch(() => console.log(`    (click missed: ${c})`));
          await p.waitForTimeout(900);
        }
        await p.waitForTimeout(s.settle ?? 2500);
        await p.evaluate(() => document.fonts?.ready);
        await applyMasks(p);
        await p.waitForTimeout(250);

        const file = path.join(OUT, `${s.name}.png`);
        if (s.clip === '@element') {
          await p.locator(s.element).first().screenshot({ path: file });
        } else if (s.clip === '@map') {
          // The first <svg> on the page is the sidebar logo. Take the largest
          // one instead — that is the map — and frame its surrounding card.
          const box = await p.evaluate(() => {
            const svgs = [...document.querySelectorAll('svg')];
            if (!svgs.length) return null;
            const biggest = svgs.map((el) => ({ el, r: el.getBoundingClientRect() }))
              .sort((a, b) => b.r.width * b.r.height - a.r.width * a.r.height)[0];
            const card = biggest.el.closest('div.rounded-lg,div.rounded-xl,section') ?? biggest.el;
            const r = card.getBoundingClientRect();
            return { x: Math.max(0, r.x - 4), y: Math.max(0, r.y - 4),
                     width: Math.min(r.width + 8, window.innerWidth - r.x),
                     height: Math.min(r.height + 8, window.innerHeight - r.y) };
          });
          await p.screenshot({ path: file, clip: box ?? undefined });
        } else if (s.clip === '@resources') {
          // The live-sample gauges, on their own. Anchored on the card's own
          // heading: it sits above the specs grid rather than inside it, so
          // the @specs anchor below deliberately does not include it.
          const found = await p.evaluate(() => {
            // The heading is the card's <h3> (CardTitle); its row also holds
            // the sample's age, so only the h3 itself reads exactly this.
            const head = [...document.querySelectorAll('h3,div,section')]
              .find((el) => /^Resources$/.test((el.textContent ?? '').trim()));
            const card = head?.closest('div.rounded-lg,div.rounded-xl,section');
            if (!card) return false;
            card.setAttribute('data-capture-resources', '');
            return true;
          });
          if (found) {
            await p.locator('[data-capture-resources]').screenshot({ path: file });
          } else {
            console.log('    (resources card not found — full page instead)');
            await p.screenshot({ path: file });
          }
        } else if (s.clip === '@specs') {
          // The collected-inventory grid on a device page, on its own.
          //
          // Taken as an ELEMENT screenshot, not a clip. A clip is bounded by
          // the viewport, and this grid is taller than one — the first attempt
          // produced an image that stopped halfway through the Hardware card,
          // mid-row, which looks like a rendering fault rather than a crop.
          // Playwright scrolls an element into view and captures all of it.
          //
          // Anchored on the Hardware card's heading rather than a position or
          // a class: the grid re-flows between one and two columns with the
          // window, so anything geometric breaks at the next viewport change.
          const found = await p.evaluate(() => {
            const heads = [...document.querySelectorAll('h3,div,section')]
              .filter((el) => /^Hardware$/.test((el.textContent ?? '').trim()));
            const card = heads[0]?.closest('div.rounded-lg,div.rounded-xl,section');
            const grid = card?.parentElement?.closest('div.grid') ?? card?.parentElement;
            if (!grid) return false;
            grid.setAttribute('data-capture-specs', '');
            return true;
          });
          if (found) {
            // The grid is taller than the viewport and the top bar is sticky:
            // an element shot then has the search bar printed over its first
            // row (0.34). Give the page room and hide what sticks.
            await p.setViewportSize({ width: vp.width, height: 2000 });
            await p.evaluate(() => {
              for (const el of document.querySelectorAll('body *')) {
                const pos = getComputedStyle(el).position;
                if (pos === 'sticky' || pos === 'fixed') el.style.visibility = 'hidden';
              }
            });
            await p.locator('[data-capture-specs]').screenshot({ path: file });
            await p.setViewportSize(vp);
          } else {
            // No cards at all is what an endpoint that has never reported
            // looks like; fall back rather than failing the whole run.
            console.log('    (specs grid not found — full page instead)');
            await p.screenshot({ path: file });
          }
        } else if (s.maxHeight) {
          // Pages whose content ends well above the fold would otherwise be
          // half empty, which reads badly at GitHub's display width.
          await p.screenshot({ path: file,
            clip: { x: 0, y: 0, width: vp.width, height: s.maxHeight } });
        } else {
          await p.screenshot({ path: file });
        }
        manifest.push({ name: s.name, route: target, theme, viewport: `${vp.width}x${s.height ?? vp.height}@${SCALE}x` });
        console.log(`  ✓ ${s.name}  [${theme}]  ${target}`);
      } catch (e) {
        console.log(`  ✗ ${s.name} — ${e.message.split('\n')[0]}`);
      }
      if (s.height && !s.anon) await p.setViewportSize(vp);
      if (s.anon) await p.context().close();
    }
    await ctx.close();
  }

  // A partial run (ONLY=...) must not throw away the rest of the manifest.
  // It did once: re-shooting three images rewrote the file with three entries,
  // and the gallery page then referenced thirty images the manifest denied
  // existed. Merge by name, keeping this run's entries and preserving the
  // order already recorded.
  const manifestPath = path.join(OUT, 'manifest.json');
  let merged = manifest;
  if (only?.length) {
    let existing = [];
    try {
      existing = JSON.parse(await readFile(manifestPath, 'utf8')).shots ?? [];
    } catch { /* no manifest yet - this run's entries are the whole of it */ }
    const fresh = new Map(manifest.map((m) => [m.name, m]));
    merged = [
      ...existing.map((e) => fresh.get(e.name) ?? e),
      ...manifest.filter((m) => !existing.some((e) => e.name === m.name)),
    ];
  }

  await writeFile(manifestPath,
    JSON.stringify({ viewport: VIEWPORT, deviceScaleFactor: SCALE,
      demoData: 'apps/api/prisma/_docs-demo-data.ts, _docs-demo-monitoring.ts, _docs-demo-workbench.ts, _docs-demo-dispatch.ts, _docs-demo-roster.ts and _docs-demo-almanac.ts against reboot_remote_docs',
      shots: merged }, null, 2) + '\n');
  console.log(`\n${manifest.length} captured -> ${OUT}`);
  await browser.close();
}

run();
