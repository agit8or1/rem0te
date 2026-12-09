#!/usr/bin/env node
// The dashboard (0.101, UX P0-6; directive §8; audit F-6; acceptance U-3, U-6):
// apps/web/lib/dashboard-panels.ts, pure, transpiled here.
//
//   node apps/web/scripts/unit-dashboard.mjs
//
// Every panel and tile has a definition and (but the map) a link to its
// records; the technician and owner sets; the stored choice is
// presentation only and agrees with the API's model and migration 0108;
// unknown is never drawn as healthy; the page draws a panel only when the
// server sent it and the person's set includes it; the one-screen layout is
// gated on a tall window and the full set.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const ROOT = join(WEB, '..', '..');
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
const D = load(join(WEB, 'lib', 'dashboard-panels.ts'), 'dashboard-panels.ts');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// ── Definitions (U-6) ───────────────────────────────────────────────────────
for (const p of D.DASHBOARD_PANELS) {
  const d = D.PANEL_DEFINITIONS[p];
  check(`panel ${p}: a title and a definition of one or two sentences`, !!d && d.title.length > 3 && d.counts.length > 40 && d.counts.split(/\. /).length <= 3, d?.counts);
  check(`panel ${p}: links to its records (the map has none: it is the records)`, p === 'map' ? !d.href : (/^\/[a-z]/.test(d.href ?? '') && !!d.hrefLabel));
}
check('every definition is for a known panel', same(Object.keys(D.PANEL_DEFINITIONS).sort(), [...D.DASHBOARD_PANELS].sort()));
for (const t of D.TILE_IDS) {
  const d = D.TILE_DEFINITIONS[t];
  check(`tile ${t}: a title, a definition and a link to its records`, !!d && d.counts.length > 40 && /^\/[a-z]/.test(d.href ?? '') && !!d.hrefLabel);
}
check('every tile definition is for a known tile', same(Object.keys(D.TILE_DEFINITIONS).sort(), [...D.TILE_IDS].sort()));
check('links are console paths, never another site', [...Object.values(D.PANEL_DEFINITIONS), ...Object.values(D.TILE_DEFINITIONS)].every((d) => !d.href || (/^\/[^/]/.test(d.href) && !/:\/\//.test(d.href))));

// ── Who sees which panels ───────────────────────────────────────────────────
check('nine panels, in reading order', same([...D.DASHBOARD_PANELS], ['queue', 'attention', 'customers', 'in-progress', 'patch', 'recent-alerts', 'activity', 'recent-devices', 'map']));
check('four layouts: role (the default), technician, owner, custom', same([...D.DASHBOARD_LAYOUTS], ['role', 'technician', 'owner', 'custom']));
check('a technician sees everything', same(D.panelsFor('technician', [], 'owner'), [...D.DASHBOARD_PANELS]));
check('an owner reads how things stand: no work queue, work in hand or own sessions', same(D.panelsFor('owner', [], 'technician'), ['attention', 'customers', 'patch', 'recent-alerts', 'activity', 'map']));
check('role follows the role', same(D.panelsFor('role', [], 'owner'), D.panelsFor('owner', [], 'technician')) && same(D.panelsFor('role', [], 'technician'), [...D.DASHBOARD_PANELS]));
check('custom is exactly the stored list, in reading order, unknown ids ignored', same(D.panelsFor('custom', ['map', 'queue', 'nonsense', 'patch'], 'technician'), ['queue', 'patch', 'map']));
check('custom with nothing ticked shows nothing (never falls back to everything)', same(D.panelsFor('custom', [], 'technician'), []));
check('an unknown layout falls back to the role', same(D.panelsFor('bogus', [], 'owner'), D.panelsFor('owner', [], 'owner')));
check('canonicalPanels: distinct, ordered, known only', same(D.canonicalPanels(['map', 'queue', 'queue', 'x']), ['queue', 'map']));
check('the owner default: a Business Owner who is not a technician or Platform Admin',
  D.roleLayout({ isPlatformAdmin: false, isBusinessOwner: true, technician: false }) === 'owner'
    && D.roleLayout({ isPlatformAdmin: true, isBusinessOwner: true, technician: false }) === 'technician'
    && D.roleLayout({ isPlatformAdmin: false, isBusinessOwner: true, technician: true }) === 'technician'
    && D.roleLayout({ isPlatformAdmin: false, isBusinessOwner: false, technician: false }) === 'technician');

// The API's closed lists and migration 0108 agree with the web's, in order.
const model = read(ROOT, 'apps', 'api', 'src', 'navigation', 'model.ts');
const list = (src, name) => [...((src.match(new RegExp(`export const ${name} = \\[([^\\]]*)\\] as const;`)) ?? ['', ''])[1]).matchAll(/'([^']+)'/g)].map((m) => m[1]);
const sql = read(ROOT, 'apps', 'api', 'prisma', 'migrations', '0108_dashboard_panels', 'migration.sql');
const sqlList = (re) => [...((sql.match(re) ?? ['', ''])[1]).matchAll(/'([^']+)'/g)].map((m) => m[1]);
check('model.ts DASHBOARD_PANELS = the web\'s', same(list(model, 'DASHBOARD_PANELS'), [...D.DASHBOARD_PANELS]));
check('model.ts DASHBOARD_LAYOUTS = the web\'s', same(list(model, 'DASHBOARD_LAYOUTS'), [...D.DASHBOARD_LAYOUTS]));
check('0108 CHECKs name the same panels and layouts, in order; at most nine; default role',
  same(sqlList(/"dashboardLayout" IN \(([^)]*)\)/), [...D.DASHBOARD_LAYOUTS]) && same(sqlList(/<@ ARRAY\[([^\]]*)\]/), [...D.DASHBOARD_PANELS])
    && /cardinality\("dashboardPanels"\), 0\) <= 9/.test(sql) && /DEFAULT 'role'/.test(sql));

// ── Unknown is not healthy (U-3) ────────────────────────────────────────────
check('no monitors: the critical figure is "No monitors", not 0', same(D.alertsFigure(0, 0), { value: 'No monitors', unknown: true }));
check('monitors configured: the count stands', same(D.alertsFigure(3, 4), { value: 3, unknown: false }) && same(D.alertsFigure(0, 4), { value: 0, unknown: false }));
check('alerts not visible (monitors unknown): the count stands as sent', same(D.alertsFigure(2, null), { value: 2, unknown: false }));
check('restart: never-scanned devices are named, since they cannot report a restart', D.restartLine(false, 4) === 'from scans and alerts · 4 never scanned' && D.restartLine(true, 0) === 'some from old scans' && D.restartLine(false, null) === 'from scans and alerts');
check('queue: "nothing needs you" only when every source was read',
  D.queueEmptyText({ alertsVisible: true, monitors: 3, devices: 5 }) === 'Nothing needs you right now.'
    && /not visible to you/.test(D.queueEmptyText({ alertsVisible: false, monitors: null, devices: 5 }))
    && /no monitor is configured/.test(D.queueEmptyText({ alertsVisible: true, monitors: 0, devices: 5 }))
    && /no devices yet/.test(D.queueEmptyText({ alertsVisible: true, monitors: 3, devices: 0 })));
check('attention: no devices is not "every device is fine"', /no devices/.test(D.attentionEmptyText(0)) && /Every device/.test(D.attentionEmptyText(3)));

// ── The page ────────────────────────────────────────────────────────────────
const page = read(WEB, 'app', '(app)', 'dashboard', 'page.tsx');
const lib = read(WEB, 'lib', 'dashboard-panels.ts');
check('dashboard-panels.ts reads no clock and makes no request', !/Date\.now|new Date|fetch\(|api\./.test(lib));
// 0.129 (Lookout): the stored ids are unchanged; queue, attention and customers
// draw one "Work on next" panel, and the last four are bottom tabs.
check('every panel is drawn only when the person\'s set includes it',
  ['patch', 'in-progress', 'activity', 'recent-alerts', 'recent-devices'].every((p) => page.includes(`on('${p}')`))
    && /const queueOn = workQueueShown\(shown\);/.test(page) && /\{queueOn && \(/.test(page)
    && /const showMap = on\('map'\);/.test(page) && /if \(showMap && d\.devices\) \{/.test(page));
check('a panel the server sent as null is still never drawn (devices, patch, alerts, activity, recent devices)',
  /groupWork\(data\.queue\.items, data\.devices \? data\.attention : \[\]\)/.test(page) && /const patchOn = !!d\.patch && on\('patch'\);/.test(page)
    && /if \(d\.recentAlerts && on\('recent-alerts'\)\)/.test(page) && /if \(d\.activity && on\('activity'\)\)/.test(page)
    && /if \(d\.recentDevices && on\('recent-devices'\)\)/.test(page));
check('every panel, tab and tile draws its definition', /<Definition d=\{\{ \.\.\.def, title \}\} testId=\{defId\} \/>/.test(page) && /<Definition d=\{def\} testId=\{`definition-\$\{id\}`\}/.test(page)
  && /<Definition d=\{t\.def\} testId=\{t\.defId\} \/>/.test(read(WEB, 'components', 'dashboard', 'bottom-tabs.tsx')));
check('the one-screen layout is decided from the measured shell (planLayout), never a fixed breakpoint or calc height (F-6)',
  // 0.167: with what sits above the grid measured too (useAbove), so the queue keeps five rows before the tabs take height.
  /const firstPlan = planLayout\(space\?\.w \?\? 0, space\?\.h \?\? 0, above\);/.test(page) && /const plan = fitQueue\(firstPlan, queueRoom, rows\.length\);/.test(page) && /const above = useAbove\(root, gridRef, !!data\);/.test(page) && /const fit = plan\.mode === 'fit';/.test(page)
    && !/\blg:h-\[calc/.test(page) && !/\bfit:[a-z]/.test(page) && !/\blg:overflow-y-auto/.test(page));
check('a tile\'s line wraps instead of being cut off', !/line-clamp/.test(page));
check('the panel choice is saved with the navigation preferences, never localStorage', /setPrefs\(\{ dashboardLayout: 'custom', dashboardPanels: togglePicker\(/.test(page) && /canonicalPanels\(/.test(lib) && !/localStorage/.test(page));
for (const [name, src] of [['page.tsx', page], ['dashboard-panels.ts', lib], ['definition.tsx', read(WEB, 'components', 'dashboard', 'definition.tsx')]]) {
  check(`${name}: no hex colour`, !/#[0-9a-fA-F]{3,8}\b/.test(src.replace(/href=|&#\d+;/g, '')));
  check(`${name}: no amber/yellow/orange/emerald`, !/\b(?:amber|yellow|orange|emerald)-\d/.test(src));
  check(`${name}: no text under 12px`, !/text-\[(?:[0-9]|1[01])px\]/.test(src));
  check(`${name}: no window.confirm`, !/window\.confirm|\bconfirm\(/.test(src));
}

console.log(`unit-dashboard: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
