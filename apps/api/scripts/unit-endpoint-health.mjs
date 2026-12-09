#!/usr/bin/env node
/**
 * Unit tests for the endpoint health report (0.106, UX P1-15; §105):
 * src/reports/endpoint-health.ts and the rules around it. No database, no
 * network, no build: the module is pure, so it is transpiled here.
 *
 *   node apps/api/scripts/unit-endpoint-health.mjs
 */
import { createRequire } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const WEB = join(API, '..', 'web');
const require = createRequire(join(API, 'package.json'));
const ts = require('typescript');
const src = readFileSync(join(API, 'src', 'reports', 'endpoint-health.ts'), 'utf8');
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
if (/\brequire\s*\(/.test(js)) throw new Error('src/reports/endpoint-health.ts imports a module: it must stay pure');
const mod = { exports: {} };
new Function('module', 'exports', js)(mod, mod.exports);
const H = mod.exports;
const read = (...p) => readFileSync(join(...p), 'utf8');

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

const MIN = 60_000, DAY = 86_400_000;
const LIM = { reportingMs: 30 * MIN, silentDays: 7 };
const good = { sinceSeenMs: MIN, agent: 'signed', windows: true, patch: 'up_to_date', pendingCount: 0, rebootRequired: false, diskFreePercent: 40, alerts: { critical: 0, warning: 0, info: 0 } };
const h = (over, lim = LIM) => H.endpointHealth({ ...good, ...over }, lim);
const codes = (over, lim) => h(over, lim).reasons.map((r) => r.code);

// ── The states ──────────────────────────────────────────────────────────────
check('four states, worst first', same([...H.HEALTH_STATES], ['unhealthy', 'attention', 'unknown', 'healthy']));
check('every fact present and fine: healthy, no reasons', same(h({}), { state: 'healthy', reasons: [] }));
check('the low-disk threshold is the recommended monitor\'s 10%', H.LOW_DISK_PERCENT === 10 && /key: 'disk-free', kind: 'DISK_FREE', name: 'System disk nearly full', severity: 'WARNING', params: \{ minFreePercent: 10 \}/.test(read(API, 'src', 'monitoring', 'engine.ts')));

// ── Healthy only from facts ─────────────────────────────────────────────────
check('never reported: unknown, not healthy', h({ sinceSeenMs: null }).state === 'unknown' && same(codes({ sinceSeenMs: null }), ['never_reported']));
check('no scan on Windows: unknown', h({ patch: 'no_scan' }).state === 'unknown');
check('disk not reported: unknown', h({ diskFreePercent: null }).state === 'unknown');
check('alerts not visible: unknown, never "no alerts"', h({ alerts: null }).state === 'unknown' && same(codes({ alerts: null }), ['alerts_hidden']));
check('not Windows: no scan is expected, and a Linux device can be healthy', h({ windows: false, patch: 'no_scan', rebootRequired: null }).state === 'healthy');
check('not Windows: pending updates and restarts are not read', same(codes({ windows: false, patch: 'needs_updates', pendingCount: 4, rebootRequired: true }), []));

// ── Attention ───────────────────────────────────────────────────────────────
check('no heartbeat in 30 minutes: attention', h({ sinceSeenMs: 31 * MIN }).state === 'attention' && same(codes({ sinceSeenMs: 31 * MIN }), ['not_reporting']));
check('exactly 30 minutes is still reporting', h({ sinceSeenMs: 30 * MIN }).state === 'healthy');
check('updates waiting: attention, with the count', (() => { const x = h({ patch: 'needs_updates', pendingCount: 3 }); return x.state === 'attention' && /3 updates waiting/.test(x.reasons[0].text); })());
check('stale scan: attention', same(codes({ patch: 'stale_scan' }), ['scan_stale']));
check('restart pending: attention', same(codes({ rebootRequired: true }), ['restart_pending']));
check('a restart flag with no scan is not read', same(codes({ patch: 'no_scan', rebootRequired: true }), ['no_scan']));
check('a warning alert: attention', same(codes({ alerts: { critical: 0, warning: 2, info: 0 } }), ['warning_alert']));
check('an info alert is no reason', h({ alerts: { critical: 0, warning: 0, info: 5 } }).state === 'healthy');
check('no agent: attention', same(codes({ agent: 'none' }), ['no_agent']));
check('disk under 10%: attention; exactly 10% is fine', h({ diskFreePercent: 9.9 }).state === 'attention' && h({ diskFreePercent: 10 }).state === 'healthy');

// ── Unhealthy ───────────────────────────────────────────────────────────────
check('a critical alert: unhealthy', h({ alerts: { critical: 1, warning: 0, info: 0 } }).state === 'unhealthy');
check('disk under 5%: unhealthy', h({ diskFreePercent: 4.9 }).state === 'unhealthy' && h({ diskFreePercent: 5 }).state === 'attention');
check('silent past the period: unhealthy, and not also "not reporting"', same(codes({ sinceSeenMs: 8 * DAY }), ['silent']) && h({ sinceSeenMs: 8 * DAY }).state === 'unhealthy');
check('the silent period is the report\'s', h({ sinceSeenMs: 8 * DAY }, { ...LIM, silentDays: 14 }).state === 'attention');

// ── Worst wins, reasons ordered ─────────────────────────────────────────────
const mixed = h({ sinceSeenMs: null, patch: 'needs_updates', pendingCount: 1, alerts: { critical: 1, warning: 0, info: 0 } });
check('the worst level decides', mixed.state === 'unhealthy');
check('reasons listed worst level first', same(mixed.reasons.map((r) => r.level), ['unhealthy', 'attention', 'unknown']));
check('attention outranks unknown', h({ diskFreePercent: null, agent: 'none' }).state === 'attention');
check('every reason has words', h({ sinceSeenMs: null, agent: 'none', patch: 'no_scan', diskFreePercent: null, alerts: null }).reasons.every((r) => r.text.length > 8));
check('the definition says a missing fact is never healthy', /never counted as healthy/.test(H.HEALTH_DEFINITION));

// ── Source rules ────────────────────────────────────────────────────────────
check('endpoint-health.ts is pure: no import, no clock', !/^import /m.test(src) && !/Date\.now|new Date|process\./.test(src));
const svc = read(API, 'src', 'reports', 'reports.service.ts');
const rows = svc.slice(svc.indexOf('private async healthRows('), svc.indexOf('async endpointHealth('));
check('devices through the reports\' own devicesWhere', /where: this\.devicesWhere\(actor, q\)/.test(rows));
// 0.152 (§144): the open alerts are counted in the database (fleet-sql's openAlerts), behind alertsWhere's refusal and alertScope's limits.
const inputs = svc.slice(svc.indexOf('private async healthInputs('), svc.indexOf('private async judgeHealth('));
const fleet = read(API, 'src', 'reports', 'fleet-sql.ts');
check('alerts only with monitoring:alerts, through alertsWhere and alertScope, open or acknowledged', /const seeAlerts = this\.acl\.can\(actor, CAP\.ALERTS_VIEW\);/.test(inputs) && /if \(seeAlerts\) \{\s*this\.alertsWhere\(actor, q\);\s*const sc = this\.monitoring\.alertScope\(actor, q\.businessId\);/.test(inputs) && /WHERE x\.state IN \('OPEN', 'ACKNOWLEDGED'\)/.test(fleet) && /alerts \? await openAlertCounts\(this\.prisma, ids, alerts\) : null/.test(svc));
check('the reporting window is HEARTBEAT_STALE_MS', /reportingMs: HEARTBEAT_STALE_MS/.test(rows));
check('it writes nothing', !/\.(create|update|upsert|delete)\w*\(/.test(rows));
check('it is a report key with an export, and not schedulable (0054\'s CHECK is unchanged)',
  /REPORT_KEYS = \[[^\]]*'endpoint-health'\]/.test(svc) && /report === 'endpoint-health'/.test(svc)
  && !/'endpoint-health'/.test(read(API, 'src', 'reports', 'report-schedules.service.ts')));
const ctl = read(API, 'src', 'reports', 'reports.controller.ts');
check('both routes need computers:view; the export is rate-limited', /@Get\('endpoint-health'\)\s*@RequireCapability\(CAP\.COMPUTERS_VIEW\)/.test(ctl) && /@Get\('endpoint-health\/export\.csv'\)\s*@RequireCapability\(CAP\.COMPUTERS_VIEW\)\s*@RateLimit\(10\)/.test(ctl));

// ── The console ─────────────────────────────────────────────────────────────
const page = read(WEB, 'app', '(app)', 'reports', 'endpoint-health', 'page.tsx');
check('the page exists and asks the report route', existsSync(join(WEB, 'app', '(app)', 'reports', 'endpoint-health', 'page.tsx')) && /useReport<Data>\('endpoint-health'/.test(page));
check('every state is drawn with a word', /unknown: \{ tone: 'unknown', label: 'Unknown' \}/.test(page) && /<StatusBadge tone=\{HEALTH\[r\.state\]\.tone\} label=\{HEALTH\[r\.state\]\.label\}/.test(page));
const reasonCodes = [...(src.match(/export type ReasonCode =([\s\S]*?);/)?.[1] ?? '').matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
check('every reason code has a label on the page', reasonCodes.length === 14 && reasonCodes.every((c) => new RegExp(`\\b${c}: '`).test(page)), reasonCodes.filter((c) => !new RegExp(`\\b${c}: '`).test(page)).join(', '));
check('the page: no hex colour, no amber/yellow/orange/emerald, no text under 12 px, no window.confirm',
  !/#[0-9a-fA-F]{3,8}\b/.test(page) && !/\b(?:amber|yellow|orange|emerald)-\d/.test(page) && !/text-\[(?:[0-9]|1[01])px\]/.test(page) && !/window\.confirm/.test(page));
const nav = read(WEB, 'components', 'layout', 'nav-model.ts');
const reports = nav.slice(nav.indexOf("id: 'reports'"));
check('Reports opens it: it is the first entry in the Reports menu (B10)', reports.indexOf("href: '/reports/endpoint-health'") > 0 && reports.indexOf("href: '/reports/endpoint-health'") < reports.indexOf("href: '/reports/"+"patch-compliance'"));

console.log(`unit-endpoint-health: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
