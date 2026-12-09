#!/usr/bin/env node
// The dashboard's work queue and fit arithmetic (0.129, roadmap
// ux.dashboard-work-queue): apps/web/lib/dashboard-layout.ts, pure,
// transpiled here.
//
//   node apps/web/scripts/unit-dashboard-layout.mjs
//
// Whole rows only; paging reaches every record and never shows an empty
// page; one row per device with every issue kept; urgent first; the layout
// tightens before it drops rows and keeps the queue; the saved tab.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const read = (...p) => readFileSync(join(...p), 'utf8');

function load(path, name) {
  const js = ts.transpileModule(read(path), { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  if (/\brequire\s*\(/.test(js)) throw new Error(`${name} imports a module: it must stay pure`);
  const mod = { exports: {} };
  new Function('module', 'exports', js)(mod, mod.exports);
  return mod.exports;
}
const L = load(join(WEB, 'lib', 'dashboard-layout.ts'), 'dashboard-layout.ts');
const P = load(join(WEB, 'lib', 'dashboard-panels.ts'), 'dashboard-panels.ts');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// ── Whole rows ──────────────────────────────────────────────────────────────
check('rowsThatFit: 2.9 rows of room is two rows, never a partial third', L.rowsThatFit(2.9 * 50, 50) === 2);
check('rowsThatFit: exact room fits exactly, a fractional box still counts', L.rowsThatFit(150, 50) === 3 && L.rowsThatFit(149.6, 50) === 3 && L.rowsThatFit(149, 50) === 2);
check('rowsThatFit: gaps between rows only', L.rowsThatFit(3 * 40 + 2 * 8, 40, 8) === 3 && L.rowsThatFit(3 * 40 + 2 * 8 - 1, 40, 8) === 2);
check('rowsThatFit: no room, no rows, never negative or NaN', L.rowsThatFit(0, 50) === 0 && L.rowsThatFit(-20, 50) === 0 && L.rowsThatFit(NaN, 50) === 0 && L.rowsThatFit(100, 0) === 0);

// ── Paging ──────────────────────────────────────────────────────────────────
check('pageOf: "Showing 1–5 of 18"', L.pageOf(18, 5, 0).label === 'Showing 1–5 of 18' && L.pageOf(18, 5, 0).pages === 4);
check('pageOf: the last page ends at the last record', same([L.pageOf(18, 5, 3).start, L.pageOf(18, 5, 3).end, L.pageOf(18, 5, 3).label], [15, 18, 'Showing 16–18 of 18']));
{
  let seen = 0;
  const per = 5, total = 18;
  for (let p = 0; p < L.pageOf(total, per, 0).pages; p++) { const g = L.pageOf(total, per, p); seen += g.end - g.start; }
  check('pageOf: paging through every page reaches every record exactly once', seen === 18);
}
check('pageOf: a page past the end is clamped to the last (a list that shrank on refresh)', L.pageOf(6, 5, 7).page === 1 && L.pageOf(6, 5, 7).label === 'Showing 6–6 of 6');
check('pageOf: an empty list says None, not "Showing 1–0"', L.pageOf(0, 5, 0).label === 'None' && L.pageOf(0, 5, 2).page === 0);
// 0.132: Previous to page 1 of two disabled the focused button and focus dropped to <body>.
check('focusAfterPage: Previous onto the first page moves focus to Next', L.focusAfterPage('prev', 0, 2) === 'next' && L.focusAfterPage('prev', 0, 4) === 'next');
check('focusAfterPage: Next onto the last page moves focus to Previous', L.focusAfterPage('next', 1, 2) === 'prev' && L.focusAfterPage('next', 3, 4) === 'prev');
check('focusAfterPage: a control still enabled keeps focus', L.focusAfterPage('prev', 1, 3) === null && L.focusAfterPage('next', 1, 3) === null && L.focusAfterPage('next', 0, 2) === null && L.focusAfterPage('prev', 1, 2) === null);
check('focusAfterPage: with one page (a list that shrank) focus goes to the list region', L.focusAfterPage('prev', 0, 1) === 'region' && L.focusAfterPage('next', 0, 1) === 'region' && L.focusAfterPage('next', 0, 0) === 'region');
check('focusAfterPage: nothing focused, nothing moved', L.focusAfterPage(null, 0, 2) === null && L.focusAfterPage(null, 0, 1) === null);
check('pageOf: a zero or fractional page size is at least one', L.pageOf(4, 0, 0).end === 1 && L.pageOf(4, 2.7, 0).end === 2);

// ── One row per device ─────────────────────────────────────────────────────
const dev = (id, name = id.toUpperCase()) => ({ id, name });
const biz = { id: 'b1', name: 'Jacksonville Family Dental' };
const q = (key, kind, severity, rank, device, since, title = key) => ({ key, kind, severity, title, reason: `${title} because`, business: biz, device, since, href: `/x/${key}`, rank });
const queue = [
  q('alert:1', 'alert', 'critical', 90, dev('srv'), '2026-12-04T10:00:00Z', 'C: drive below 5% free'),
  q('target:2', 'action_failed', 'warning', 70, dev('ops', 'JAX-OPS-02'), '2026-12-04T08:00:00Z', 'Install Windows updates: failed'),
  q('alert:3', 'alert', 'warning', 60, dev('front'), '2026-12-04T06:00:00Z', 'Print Spooler service stopped'),
  q('restart:ops', 'restart_pending', 'info', 30, dev('ops', 'JAX-OPS-02'), '2026-12-04T09:00:00Z', 'JAX-OPS-02: restart pending'),
  q('alert:4', 'site_outage', 'critical', 100, null, '2026-12-04T11:00:00Z', 'HQ is dark'),
];
const attention = [
  { device: dev('ops', 'JAX-OPS-02'), business: biz, reasons: ['Restart pending (update scan 2 h old)', 'Action failed'], connectivity: 'online', lastSeenAt: '2026-12-04T11:59:00Z' },
  { device: dev('pc9'), business: biz, reasons: ['Offline, last seen 3 h ago'], connectivity: 'offline', lastSeenAt: '2026-12-04T09:00:00Z' },
  { device: dev('pc8'), business: biz, reasons: ['Agent silent for 2 h: reachable'], connectivity: 'agent_silent', lastSeenAt: '2026-12-04T10:00:00Z' },
];
const rows = L.groupWork(queue, attention);
const ops = rows.find((r) => r.key === 'device:ops');
check('a failed update and a pending restart on one device are one row', rows.filter((r) => r.device?.id === 'ops').length === 1 && ops.issues.length === 2);
check('each issue keeps its own title, reason, link and age', same(ops.issues.map((i) => [i.kind, i.href, i.since]), [['action_failed', '/x/target:2', '2026-12-04T08:00:00Z'], ['restart_pending', '/x/restart:ops', '2026-12-04T09:00:00Z']]) && ops.issues.every((i) => /because$/.test(i.reason)));
check('a title that repeats the device name drops it inside the row', ops.issues[1].title === 'Restart pending');
check('the row takes its worst severity and its oldest age', ops.severity === 'warning' && ops.since === '2026-12-04T08:00:00Z');
check('urgent first: the outage, then the critical alert, then the failed action', same(rows.slice(0, 3).map((r) => r.key), ['alert:4', 'device:srv', 'device:ops']));
check('an issue with no device (a site outage) is its own row', rows[0].device === null && rows[0].issues[0].kind === 'site_outage');
check('offline and silent devices from the attention list join, ranked under a warning alert and above a pending restart',
  rows.findIndex((r) => r.key === 'device:pc9') > rows.findIndex((r) => r.key === 'device:front')
    && rows.findIndex((r) => r.key === 'device:pc8') < rows.length
    && rows.find((r) => r.key === 'device:pc9').issues[0].reason === 'Offline, last seen 3 h ago'
    && rows.find((r) => r.key === 'device:pc8').issues[0].kind === 'agent_silent');
check('attention reasons the queue already carries are not repeated (restart, failed action)', ops.issues.length === 2);
check('every queue item is reachable from exactly one row', rows.flatMap((r) => r.issues).filter((i) => !/^(offline|agent_silent):/.test(i.key)).length === queue.length);
check('no input, no rows', same(L.groupWork([], []), []));
{
  const two = L.groupWork([q('a', 'alert', 'warning', 60, dev('x'), '2026-12-04T10:00:00Z'), q('b', 'alert', 'warning', 60, dev('y'), '2026-12-04T10:00:00Z'), q('c', 'restart_pending', 'info', 30, dev('y'), '2026-12-04T10:00:00Z')], []);
  check('at the same rank and severity, the device with more issues first', two[0].key === 'device:y');
}
check('customersIn: the queue\'s customers, worst first', same(L.customersIn(rows).map((c) => [c.name, c.rows, c.critical]), [['Jacksonville Family Dental', rows.length, 2]]));

// ── Layout ──────────────────────────────────────────────────────────────────
const plan = (w, h) => L.planLayout(w, h);
check('1920 × 1080 (about 1030 under the top bar) fits, roomy, with the tabs', same([plan(1920, 1032).mode, plan(1920, 1032).compact, plan(1920, 1032).bottom], ['fit', false, 'tabs']) && plan(1920, 1032).bottomHeight === 300);
check('1440 × 900 fits with the tabs', plan(1440, 852).mode === 'fit' && plan(1440, 852).bottom === 'tabs' && !plan(1440, 852).compact);
check('1366 × 768 and 1280 × 720 fit, padding tightened first, tabs kept', ['fit', true, 'tabs'].every((v, i) => [plan(1366, 720), plan(1280, 672)].every((p) => [p.mode, p.compact, p.bottom][i] === v)));
check('shorter still: the bottom turns into buttons and the queue keeps the room', plan(1280, 580).mode === 'fit' && plan(1280, 580).bottom === 'links');
check('a phone, 200% zoom (720 × 450) or a tiny window flows and scrolls', plan(390, 796).mode === 'flow' && plan(720, 402).mode === 'flow' && plan(1280, 400).mode === 'flow');
check('nothing measured yet is flow, never a guess', plan(0, 0).mode === 'flow' && plan(NaN, NaN).mode === 'flow');
check('the bottom panel never takes more than 300 or less than 196', [600, 700, 900, 1400].every((h) => { const p = plan(1440, h); return p.bottom === 'links' || (p.bottomHeight >= 196 && p.bottomHeight <= 300); }));

// ── The tab ─────────────────────────────────────────────────────────────────
check('four tabs, in order; Activity by default', same([...L.BOTTOM_TABS], ['activity', 'alerts', 'devices', 'locations']) && L.DEFAULT_TAB === 'activity');
check('chooseTab: the saved tab when still available', L.chooseTab('locations', ['activity', 'locations']) === 'locations');
check('chooseTab: a saved tab no longer offered falls back to Activity, then the first', L.chooseTab('locations', ['activity', 'alerts']) === 'activity' && L.chooseTab('bogus', ['alerts', 'devices']) === 'alerts' && L.chooseTab(null, []) === null);

// ── The panel picker over the stored ids ───────────────────────────────────
check('Work on next shows for any of the three stored panels it absorbed', P.workQueueShown(['attention']) && P.workQueueShown(['customers']) && P.workQueueShown(['queue']) && !P.workQueueShown(['patch']));
check('ticking Work on next stores all three; unticking removes all three', same(P.togglePicker(['patch'], 'queue', true), ['queue', 'attention', 'customers', 'patch']) && same(P.togglePicker(['queue', 'attention', 'patch'], 'queue', false), ['patch']));
check('the owner set names it for what it shows them', P.workQueueTitle(['attention', 'customers']) === 'Devices needing attention' && P.workQueueTitle(['queue']) === 'Work on next');
check('every picker entry names only stored panel ids, and every stored id has an entry', P.PICKER_ENTRIES.every((e) => e.panels.every((p) => P.DASHBOARD_PANELS.includes(p)))
  && P.DASHBOARD_PANELS.every((p) => P.PICKER_ENTRIES.some((e) => e.panels.includes(p))));

// ── 0.167 (§158, ux.home-layout, ux.home-selection, ux.home-preview) ───────────
{
  // A measured 1366 × 768 window: the shell leaves about 700 × 1366, and the header and figures take about 150.
  const plain = L.planLayout(1366, 700);
  const home = L.planLayout(1366, 700, 150);
  const room = L.queueRoomBelow(700, 150, true);
  check('planLayout with nothing measured above is unchanged', same(plain, L.planLayout(1366, 700, 0)));
  check('the tabs give up height until Work on next has five whole rows', home.mode === 'fit' && (home.bottom === 'links' || home.bottomHeight <= room) && (home.bottom === 'links' || home.bottomHeight <= plain.bottomHeight),
    JSON.stringify({ plain, home, room }));
  check('five rows of 50 and the queue chrome fit beside a bottom of that height', home.bottom === 'links' || 700 - 150 - 8 - 8 - home.bottomHeight >= L.QUEUE_MIN_ROWS * L.QUEUE_ROW + L.QUEUE_CHROME);
  const tight = L.planLayout(1366, 640, 200);
  check('too little room for tabs: the bottom becomes links (the queue keeps its rows)', tight.bottom === 'links' && tight.bottomHeight === 0, JSON.stringify(tight));
  const roomy = L.planLayout(1920, 1000, 150);
  check('a tall window keeps its full bottom panel', roomy.bottom === 'tabs' && roomy.bottomHeight === L.planLayout(1920, 1000).bottomHeight, JSON.stringify(roomy));
  check('queueRoomBelow is plain arithmetic', L.queueRoomBelow(1000, 100, false) === 1000 - 100 - 16 - 12 - 5 * 50 - 94 && L.queueRoomBelow(700, 100, true) === 700 - 100 - 8 - 8 - 5 * 50 - 94);
  check('the phone row is taller than the desktop row (four stacked lines)', L.QUEUE_ROW_MOBILE > L.QUEUE_ROW * 2);

  // fitQueue: the measured card corrects the estimate, and only lowers the bottom.
  const tabs = { mode: 'fit', compact: true, bottom: 'tabs', bottomHeight: 230 };
  const m = { extra: 560, chrome: 50 }; // card + bottom = 560; the card's own chrome 50
  const fq = L.fitQueue(tabs, m, 12);
  check('fitQueue: the bottom keeps what leaves five rows, the headings and the footer', fq.bottom === 'tabs' && fq.bottomHeight === 560 - (50 + L.QUEUE_HEADER + 5 * L.QUEUE_ROW + L.QUEUE_FOOTER), JSON.stringify(fq));
  check('fitQueue: the same answer from either side of the correction (the sum does not move)', same(L.fitQueue(fq, m, 12), fq));
  check('fitQueue: with three rows it reserves three, without a footer', L.fitQueue(tabs, m, 3).bottomHeight === 230);
  check('fitQueue: too little room for tabs turns them into links', same(L.fitQueue(tabs, { extra: 420, chrome: 50 }, 12), { ...tabs, bottom: 'links', bottomHeight: 0 }));
  check('fitQueue: never raises the bottom, and leaves flow, links and an unmeasured page alone', same(L.fitQueue(tabs, { extra: 2000, chrome: 50 }, 12), tabs)
    && same(L.fitQueue({ ...tabs, mode: 'flow' }, m, 12), { ...tabs, mode: 'flow' }) && same(L.fitQueue(tabs, null, 12), tabs) && same(L.fitQueue(tabs, m, 0), tabs));
  check('the lib\'s footer is the list\'s', /export const FOOTER_H = 30;/.test(read(WEB, 'components', 'dashboard', 'paged-list.tsx')) && L.QUEUE_FOOTER === 30);
  const gw = L.groupWork([], [{ device: { id: 'x', name: 'X' }, business: null, reasons: ['Offline, last seen 2 d ago'], connectivity: 'offline', lastSeenAt: '2026-12-07T00:00:00Z' },
    { device: { id: 'y', name: 'Y' }, business: null, reasons: [], connectivity: 'agent_silent', lastSeenAt: null }]);
  check('an offline or silent row names its owner, priority (the server\'s ranks) and evidence in words, never fresh',
    gw.every((r) => r.issues[0].owner?.name === 'Unassigned') && gw.find((r) => r.key === 'device:x').issues[0].priority === 'High' && gw.find((r) => r.key === 'device:x').issues[0].evidence.state === 'stale'
      && gw.find((r) => r.key === 'device:y').issues[0].priority === 'Normal' && gw.find((r) => r.key === 'device:y').issues[0].evidence.state === 'unknown', JSON.stringify(gw.map((r) => r.issues[0])));
  const rows = [{ key: 'device:a' }, { key: 'device:b' }];
  check('keepSelection keeps a row still in the queue', L.keepSelection(rows, 'device:b') === 'device:b');
  check('keepSelection drops a row that has gone, never picking another', L.keepSelection(rows, 'device:z') === null && L.keepSelection(rows, null) === null && L.keepSelection([], 'device:a') === null);

  const issue = (o) => ({ key: 'k1', kind: 'alert', title: 'Spooler stopped', reason: 'The service is not running.', href: '/alerts/1', severity: 'critical', at: null, ...o });
  const row = { key: 'device:a', device: { id: 'a', name: 'WS-01' }, business: { id: 'b', name: 'Alder' }, site: { id: 's', name: 'HQ' }, severity: 'critical', since: null, affected: 1,
    issues: [issue({ priority: 'Urgent', owner: { kind: 'person', name: 'Ann' }, evidence: { state: 'stale', text: 'Stale: last report 3 days ago' }, next: { label: 'Open', href: '/x' } }), issue({ key: 'k2', severity: 'warning' })] };
  const pv = L.previewOf(row, [{ device: { id: 'a', name: 'WS-01' }, isOnline: true, connectivity: 'agent_silent' }]);
  check('previewOf: the title, where and device are the row\'s', pv.title === 'WS-01' && pv.where === 'Alder · HQ' && pv.device.id === 'a' && pv.affected === 1, JSON.stringify(pv));
  check('previewOf: connectivity in words from the attention list, agent silent never "online"', /^Agent silent/.test(pv.connectivity ?? ''), String(pv.connectivity));
  check('previewOf: no attention entry → no connectivity line, never a guess', L.previewOf(row, []).connectivity === null);
  check('previewOf: every issue keeps its reason, owner, evidence and next step; missing ones are said, never invented',
    pv.issues.length === 2 && pv.issues[0].owner === 'Ann' && pv.issues[0].evidence === 'Stale: last report 3 days ago' && pv.issues[0].next?.href === '/x'
      && pv.issues[1].owner === 'Unassigned' && pv.issues[1].evidence === null && pv.issues[1].next === null && pv.issues[1].priority === 'High', JSON.stringify(pv.issues));
  const group = { ...row, key: 'group:x', device: null, site: null, business: null, affected: 3 };
  check('previewOf: a row with no device names what it covers', L.previewOf(group, []).where === '3 devices' && L.previewOf(group, []).device === null);
}

// ── The page and its pieces ────────────────────────────────────────────────
const lib = read(WEB, 'lib', 'dashboard-layout.ts');
const page = read(WEB, 'app', '(app)', 'dashboard', 'page.tsx');
const paged = read(WEB, 'components', 'dashboard', 'paged-list.tsx');
const tabs = read(WEB, 'components', 'dashboard', 'bottom-tabs.tsx');
check('dashboard-layout.ts reads no clock, DOM or network', !/Date\.now|new Date\(|fetch\(|window\.|document\./.test(lib));
check('the fit is measured from the shell (ResizeObserver on <main> and what sits above), never assumed', /closest\('main'\)/.test(page) && /new ResizeObserver/.test(page) && /new ResizeObserver/.test(paged));
check('no faking the fit: no zoom, transform, scale or overflow-hidden on the document', !/\bzoom\s*:|transform\s*:|\bscale-\d|scale\(|document\.(?:body|documentElement)\.style|overflow\s*=\s*['"]hidden/.test(page + paged + tabs));
check('the tab choice is kept in localStorage behind try/catch, and only in bottom-tabs.tsx', /try \{ return window\.localStorage\.getItem/.test(tabs) && /try \{ window\.localStorage\.setItem/.test(tabs) && !/localStorage/.test(page));
check('the tabs are Radix tabs (tablist, tab, tabpanel, arrow keys)', /@\/components\/ui\/tabs/.test(tabs) && /<TabsList/.test(tabs) && /<TabsTrigger/.test(tabs) && /<TabsContent/.test(tabs));
check('the paging controls are named buttons', /aria-label=\{`Previous page of \$\{label\}`\}/.test(paged) && /aria-label=\{`Next page of \$\{label\}`\}/.test(paged));
check('the preview makes no request: QueuePreview and previewOf only read what the overview sent', (() => {
  const body = page.slice(page.indexOf('function QueuePreview('), page.indexOf('function PatchStatus('));
  return body.length > 100 && !/api\.|useQuery|fetch\(|useMutation/.test(body);
})());
check('the view and site live in the URL, so a reload keeps them', /params\.get\('site'\)/.test(page) && /params\.get\('view'\) === 'mine'/.test(page) && /router\.replace\(qs \?/.test(page));
check('the overview is asked with the view and site, and they are in its query key', /queryKey: \['dashboard-overview', scope \?\? 'all', site \?\? '', view\]/.test(page));
check('the selection survives a refresh only while its row is there (keepSelection)', /const selected = keepSelection\(rows, selectedRaw\);/.test(page));
check('the preview is a ScrollRegion and every priority is a StatusBadge with a word', /<ScrollRegion label=\{`Issues of/.test(page) && /<StatusBadge tone=\{PRIORITY_TONE\[/.test(page));
check('a phone row is its own component at QUEUE_ROW_MOBILE', /rowHeight=\{narrow \? QUEUE_ROW_MOBILE : ROW\.queue\}/.test(page) && /function MobileWorkRow\(/.test(page) && /data-mobile-row/.test(page));
check('"All permitted customers" names the unscoped view', /<SelectItem value="all">All permitted customers<\/SelectItem>/.test(page));
check('the page: no hex colour, no amber/yellow/orange/emerald, no text under 12px', !/#[0-9a-fA-F]{6}\b/.test(page) && !/\b(?:amber|yellow|orange|emerald)-\d/.test(page) && !/text-\[(?:[0-9]|1[01])px\]/.test(page));
for (const [name, src] of [['dashboard-layout.ts', lib], ['paged-list.tsx', paged], ['bottom-tabs.tsx', tabs]]) {
  check(`${name}: no hex colour`, !/#[0-9a-fA-F]{3,8}\b/.test(src));
  check(`${name}: no amber/yellow/orange/emerald`, !/\b(?:amber|yellow|orange|emerald)-\d/.test(src));
  check(`${name}: no text under 12px`, !/text-\[(?:[0-9]|1[01])px\]/.test(src));
  check(`${name}: no window.confirm`, !/window\.confirm|\bconfirm\(/.test(src));
}

console.log(`unit-dashboard-layout: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
