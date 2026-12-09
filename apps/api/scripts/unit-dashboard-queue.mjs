#!/usr/bin/env node
// Tests for the work queue's pure module (0.165, §156; roadmap
// ux.queue-grouping, ux.queue-row-fields, ux.queue-links), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-dashboard-queue.mjs
//
// dashboard/queue.ts: the closed kind list and the ladder (every kind ranked,
// the 0.31 order kept, the 0.165 causes placed), priority in words, evidence
// freshness (never fresh without a time, stale past the window), grouping by
// cause and site (two or more items, one row with the devices it covers, the
// worst severity, the oldest start, the least current evidence, the owner only
// when shared, the group's own link and next step, the same input in any
// order giving the same rows), ranking, and scopedHref (keeps the scope,
// never drops a filter). Then the module's purity, the service's can-act
// gates and the web's copy of the row fields. No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const Q = require(join(here, '..', 'dist', 'dashboard', 'queue.js'));
const src = (...p) => readFileSync(join(here, '..', 'src', ...p), 'utf8');
const web = (...p) => readFileSync(join(here, '..', '..', 'web', ...p), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const now = new Date('2026-12-09T12:00:00Z');
const H = 3_600_000;
const iso = (msAgo) => new Date(now.getTime() - msAgo).toISOString();
let n = 0;
const item = (o = {}) => ({
  key: `k${n++}`, kind: 'restart_pending', severity: 'info', title: 'PC: restart pending', reason: 'r',
  business: { id: 'biz-a', name: 'A' }, site: { id: 'site-1', name: 'HQ' }, device: { id: `dev${n}`, name: `PC${n}` }, affected: 1,
  since: iso(2 * H), evidence: Q.evidenceOf(iso(H), 36 * H, now), owner: Q.UNASSIGNED, next: null, href: '/x', ...o,
});

// ── Kinds and the ladder ────────────────────────────────────────────────────
const KINDS = ['site_outage', 'alert', 'action_uncertain', 'action_failed', 'rollout_failed', 'approval_waiting', 'restart_pending',
  'kev_exposure', 'ring_blocked', 'policy_drift', 'rotation_overdue', 'exception_expiring', 'reboot_overdue', 'coverage_stale'];
check('kinds: the closed list, in order', j(Q.QUEUE_KINDS) === j(KINDS), j(Q.QUEUE_KINDS));
for (const k of KINDS) {
  if (k === 'alert') continue;
  check(`rank: ${k} is ranked`, typeof Q.RANK[k] === 'number' && Q.RANK[k] > 0);
}
for (const s of ['critical', 'warning', 'info']) check(`rank: alert:${s} is ranked`, Q.RANK[`alert:${s}`] > 0);
const order = ['site_outage', 'alert:critical', 'action_uncertain', 'action_failed', 'alert:warning', 'rollout_failed', 'approval_waiting', 'restart_pending', 'alert:info'];
check('rank: the 0.31 order is kept', order.every((k, i) => i === 0 || Q.RANK[order[i - 1]] > Q.RANK[k]), j(order.map((k) => Q.RANK[k])));
check('rank: KEV exposure under an uncertain action, over a failure', Q.RANK.kev_exposure < Q.RANK.action_uncertain && Q.RANK.kev_exposure > Q.RANK.action_failed);
check('rank: an overdue reboot outranks a pending one', Q.RANK.reboot_overdue > Q.RANK.restart_pending);
check('rank: stale coverage is above a pending restart and below an approval', Q.RANK.coverage_stale > Q.RANK.restart_pending && Q.RANK.coverage_stale < Q.RANK.approval_waiting);
check('rank: a blocked ring above a warning alert', Q.RANK.ring_blocked > Q.RANK['alert:warning']);
const values = Object.values(Q.RANK);
check('rank: no two kinds share a rank', new Set(values).size === values.length);
// The web's own ranks sit between, never on, the server's.
const layout = web('lib', 'dashboard-layout.ts');
const webRank = (name) => Number(new RegExp(`export const ${name} = (\\d+);`).exec(layout)?.[1]);
check('rank: the web\'s offline and agent-silent ranks are not server ranks', !values.includes(webRank('OFFLINE_RANK')) && !values.includes(webRank('AGENT_SILENT_RANK')),
  `${webRank('OFFLINE_RANK')} ${webRank('AGENT_SILENT_RANK')}`);
check('rankOf: an alert ranks by severity', Q.rankOf({ kind: 'alert', severity: 'critical' }) === 90 && Q.rankOf({ kind: 'alert', severity: 'info' }) === 20);

// ── Priority in words ───────────────────────────────────────────────────────
check('priority: four words', j(Q.PRIORITIES) === j(['Urgent', 'High', 'Normal', 'Low']));
check('priority: an outage is Urgent', Q.priorityOf(Q.RANK.site_outage) === 'Urgent');
check('priority: KEV is High', Q.priorityOf(Q.RANK.kev_exposure) === 'High');
check('priority: an approval is Normal', Q.priorityOf(Q.RANK.approval_waiting) === 'Normal');
check('priority: a pending restart is Low', Q.priorityOf(Q.RANK.restart_pending) === 'Low');
check('priority: every ranked kind has a word', values.every((v) => Q.PRIORITIES.includes(Q.priorityOf(v))));

// ── Evidence ────────────────────────────────────────────────────────────────
const fresh = Q.evidenceOf(iso(2 * H), 36 * H, now);
check('evidence: inside the window is fresh, with its age in words', fresh.state === 'fresh' && fresh.text === 'Observed 2 h ago' && fresh.at === iso(2 * H), j(fresh));
const stale = Q.evidenceOf(iso(40 * H), 36 * H, now);
check('evidence: past the window is Stale, in words', stale.state === 'stale' && stale.text.startsWith('Stale: last observed'), j(stale));
for (const v of [null, undefined, '', 'not a date']) {
  const u = Q.evidenceOf(v, 36 * H, now);
  check(`evidence: ${j(v)} is Unknown, never fresh`, u.state === 'unknown' && u.at === null && u.text.startsWith('Unknown'), j(u));
}
check('evidence: the states are a closed list', j(Q.EVIDENCE_STATES) === j(['fresh', 'stale', 'unknown']));
check('evidence: a record is observed when written', Q.recordedAt(iso(H), now).state === 'fresh' && Q.recordedAt(iso(H), now).text === 'Recorded 1 h ago');
check('owner: Unassigned is the default, in words', Q.UNASSIGNED.kind === 'unassigned' && Q.UNASSIGNED.name === 'Unassigned');

// ── Grouping ────────────────────────────────────────────────────────────────
const solo = item({ key: 'solo' });
check('group: an item without a group key is unchanged', j(Q.groupQueue([solo])) === j([solo]));
const one = item({ key: 'one', group: 'restart:biz-a:site-1', groupHref: '/list' });
check('group: one item alone keeps its own row and device', (() => { const g = Q.groupQueue([one]); return g.length === 1 && g[0].key === 'one' && g[0].device; })());
const thirty = Array.from({ length: 30 }, (_, i) => item({
  key: `r${i}`, group: 'restart:biz-a:site-1', groupHref: '/endpoints?restartPending=true&siteId=site-1', groupNext: { label: 'Open the devices', href: '/endpoints?restartPending=true&siteId=site-1' },
  since: iso((i + 1) * H), severity: i === 7 ? 'warning' : 'info', evidence: i === 3 ? Q.evidenceOf(null, 36 * H, now) : Q.evidenceOf(iso(H), 36 * H, now),
}));
const g30 = Q.groupQueue(thirty);
check('group: one site\'s 30 restarts are one row', g30.length === 1, String(g30.length));
const row = g30[0];
check('group: the row counts the devices it covers', row.affected === 30, String(row.affected));
check('group: the row names no single device', row.device === null);
check('group: the shared site and customer are kept', row.site?.id === 'site-1' && row.business?.id === 'biz-a');
check('group: the worst severity wins', row.severity === 'warning');
check('group: the oldest start is the row\'s age', row.since === iso(30 * H), row.since);
check('group: the least current evidence is the row\'s (unknown beats fresh)', row.evidence.state === 'unknown');
check('group: the group\'s own link and next step', row.href === '/endpoints?restartPending=true&siteId=site-1' && row.next?.label === 'Open the devices');
check('group: the words count the devices and name the site', /30 devices/.test(row.title) && /at HQ/.test(row.reason), row.title);
check('group: the key says it is a group', row.key === 'group:restart:biz-a:site-1');
const shuffled = [...thirty].reverse();
check('group: the same items in another order give the same row', j(Q.groupQueue(shuffled)[0]) === j(row));
const mixed = Q.groupQueue([
  item({ key: 'a1', group: 'g', site: { id: 'site-1', name: 'HQ' }, owner: { kind: 'person', name: 'Ann' } }),
  item({ key: 'a2', group: 'g', site: { id: 'site-2', name: 'Branch' }, owner: { kind: 'person', name: 'Bob' } }),
]);
check('group: sites that differ leave the site empty', mixed.length === 1 && mixed[0].site === null);
check('group: owners that differ are Unassigned', mixed[0].owner.kind === 'unassigned');
const sameOwner = Q.groupQueue([item({ group: 'h', owner: { kind: 'person', name: 'Ann' } }), item({ group: 'h', owner: { kind: 'person', name: 'Ann' } })]);
check('group: a shared owner is kept', sameOwner[0].owner.name === 'Ann');
const noNext = Q.groupQueue([item({ group: 'i' }), item({ group: 'i' })]);
check('group: no group next step means none, never a guess', noNext[0].next === null);
const dupDev = Q.groupQueue([item({ group: 'd', device: { id: 'same', name: 'X' } }), item({ group: 'd', device: { id: 'same', name: 'X' } })]);
check('group: one device counted once', dupDev[0].affected === 1);
const two = Q.groupQueue([...thirty.slice(0, 2), item({ key: 'other', group: 'restart:biz-a:site-2', site: { id: 'site-2', name: 'Branch' } })]);
check('group: another site is another row', two.length === 2 && two.some((x) => x.key === 'other'));

// ── Ranking ─────────────────────────────────────────────────────────────────
const ranked = Q.rankQueue([
  item({ key: 'restart', kind: 'restart_pending' }),
  item({ key: 'kev', kind: 'kev_exposure', severity: 'critical' }),
  item({ key: 'out', kind: 'site_outage', severity: 'critical', device: null, affected: 12 }),
  item({ key: 'old-alert', kind: 'alert', severity: 'warning', since: iso(10 * H) }),
  item({ key: 'new-alert', kind: 'alert', severity: 'warning', since: iso(1 * H) }),
], 100);
check('rank: the ladder, then oldest first', j(ranked.items.map((x) => x.key)) === j(['out', 'kev', 'old-alert', 'new-alert', 'restart']), j(ranked.items.map((x) => x.key)));
check('rank: every row carries its rank and priority', ranked.items.every((x) => typeof x.rank === 'number' && Q.PRIORITIES.includes(x.priority)));
check('rank: the group fields never leave', ranked.items.every((x) => !('group' in x) && !('groupHref' in x) && !('groupNext' in x)));
const limited = Q.rankQueue(thirty.map((x, i) => ({ ...x, group: undefined, key: `u${i}` })), 12);
check('rank: limited, with the total', limited.items.length === 12 && limited.total === 30);
check('rank: grouping happens before the limit', Q.rankQueue(thirty, 1).total === 1);

// ── scopedHref ──────────────────────────────────────────────────────────────
check('href: no scope, no parameter', Q.scopedHref('/alerts', null) === '/alerts');
check('href: the scope is kept', Q.scopedHref('/alerts', 'biz-a') === '/alerts?businessId=biz-a');
check('href: filters and the scope together', Q.scopedHref('/alerts', 'biz-a', { state: 'open', severity: 'critical' }) === '/alerts?state=open&severity=critical&businessId=biz-a');
check('href: an existing query is kept', Q.scopedHref('/endpoints?sort=health', 'b', { dir: 'desc' }) === '/endpoints?sort=health&dir=desc&businessId=b');
check('href: empty values are left out', Q.scopedHref('/x', null, { a: null, b: undefined, c: '' }) === '/x');
check('href: values are encoded', Q.scopedHref('/x', null, { q: 'a b&c' }) === '/x?q=a+b%26c');

// ── Purity and the can-act gates (static) ───────────────────────────────────
const qs = src('dashboard', 'queue.ts');
check('pure: queue.ts imports nothing', !/^\s*import\s/m.test(qs) && !/require\(/.test(qs));
check('pure: queue.ts reads no clock, environment or database', !/Date\.now\(|new Date\(\)|process\.env|prisma/i.test(qs.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '')));
const causes = src('dashboard', 'queue-causes.service.ts');
const body = causes.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
check('read-only: no create, update, upsert, delete or raw SQL in the causes', !/\.(create|createMany|update|updateMany|upsert|delete|deleteMany)\(|\$executeRaw|\$queryRaw/.test(body));
check('read-only: no audit or log in the causes', !/audit\.|logOrFail|Logger|console\./.test(body));
check('scope: the security causes start in the Center\'s scope()', /this\.center\.scope\(/.test(causes));
check('kev: only a fresh feed, and a hold is not a row', /if \(feed !== 'fresh'\) return \[\]/.test(causes) && /kevHold\(feed, exposure\) !== null\) continue/.test(causes));
check('kev: only where the viewer may request the install', /const can = await this\.requestable\(c\.actor/.test(causes) && /if \(!can\.has\(e\.id\)\) continue;/.test(causes));
check('drift: §125\'s own verdict, breach only', /driftAlertVerdict\(/.test(causes) && /if \(v\.verdict !== 'breach'\) continue/.test(causes));
check('drift and exceptions: security:configure first', (causes.match(/if \(!this\.acl\.can\(c\.actor, CAP\.SECURITY_CONFIGURE\)\) return \[\]/g) ?? []).length === 2);
check('exceptions: configurable for a computer, mayWiden for wider', /this\.exceptions\.configurable\(c\.actor, epIds\)/.test(causes) && /this\.exceptions\.mayWiden\(c\.actor, r\.customerId\)/.test(causes));
check('rotation: Offboarding\'s own read, overdue only, then computers:edit', /this\.offboarding\.unresolvedRotations\(c\.actor, c\.scope \?\? undefined, \{ overdue: true \}\)/.test(causes) && /this\.editable\(c\.actor, ids\)/.test(causes));
check('rings: read-only blockedRings, for who may manage the deployment', /this\.patching\.blockedRings\(manageable/.test(causes) && /d\.createdById === c\.actor\.userId/.test(causes));
check('approvals: every queue, only where mayAct, inside the scope', /this\.approvals\.forQueue\(/.test(causes) && /if \(!mayAct\) continue;/.test(causes) && /if \(c\.scope && item\.business\?\.id !== c\.scope\) continue;/.test(causes));
const patching = src('patching', 'patching.service.ts');
const br = patching.slice(patching.indexOf('async blockedRings('), patching.indexOf('/** What the signer is told about ring'));
check('rings: blockedRings never writes (no lazy pause or completion)', br.length > 100 && !/\.update\(|updateMany|audit\./.test(br));
const pa = src('pending-approvals', 'pending-approvals.service.ts');
check('approvals: pending() never hands out who asked', /items: r\.items\.slice\(0, PENDING_ITEM_CAP\)\.map\(\(\{ by: _by, \.\.\.i \}\) => i\)/.test(pa));
const ov = src('dashboard', 'overview.service.ts');
check('overview: the old actions-only approval loop is gone (every queue goes through forQueue)', !/kind: 'approval_waiting'/.test(ov));
check('overview: links keep the scope', /links: \{/.test(ov) && (ov.match(/scopedHref\('\/[a-z/-]+', scope/g) ?? []).length >= 10);

// ── The web's copy of the row fields ────────────────────────────────────────
check('web: the row facts are optional fields of the queue input', /export interface RowFacts \{/.test(layout) && /export interface QueueInput extends RowFacts/.test(layout));
for (const f of ['site?', 'affected?', 'priority?', 'evidence?', 'owner?', 'next?']) check(`web: RowFacts has ${f}`, layout.includes(`  ${f}:`));
// ── 0.167 (§158, ux.home-views): narrowing by site and by My devices ─────────
{
  const d1 = item({ device: { id: 'd1', name: 'A' } }), d2 = item({ device: { id: 'd2', name: 'B' }, site: { id: 'site-2', name: 'Branch' } });
  const appr = item({ kind: 'approval_waiting', device: null, site: null });
  const grpHere = item({ kind: 'reboot_overdue', device: null, site: { id: 'site-1', name: 'HQ' }, affected: 2 });
  const grpThere = item({ kind: 'reboot_overdue', device: null, site: { id: 'site-2', name: 'Branch' }, affected: 2 });
  const wide = item({ kind: 'exception_expiring', device: null, site: null, affected: 0 });
  const all = [d1, d2, appr, grpHere, grpThere, wide];
  check('narrowQueue: no filter keeps every row, in order', j(Q.narrowQueue(all, { siteId: null, deviceIds: null }).map((i) => i.key)) === j(all.map((i) => i.key)));
  const site = Q.narrowQueue(all, { siteId: 'site-1', deviceIds: new Set(['d1']) }).map((i) => i.key);
  check('narrowQueue by site: its devices, its device-less rows and approvals; nothing of another site or customer-wide', j(site) === j([d1.key, appr.key, grpHere.key]), j(site));
  const mine = Q.narrowQueue(all, { siteId: null, deviceIds: new Set(['d2']) }).map((i) => i.key);
  check('narrowQueue by My devices: the favourites\' rows and approvals only', j(mine) === j([d2.key, appr.key]), j(mine));
  check('narrowQueue never adds: an empty favourite set leaves only approvals', j(Q.narrowQueue(all, { siteId: null, deviceIds: new Set() }).map((i) => i.kind)) === j(['approval_waiting']));
  check('narrowParams: the site and the view, and nothing when neither', j(Q.narrowParams({ siteId: 's1', view: 'mine' })) === j({ siteId: 's1', mine: 'favorite' }) && j(Q.narrowParams({ siteId: null, view: 'all' })) === '{}');
  check('DASHBOARD_VIEWS is exactly all and mine', j(Q.DASHBOARD_VIEWS) === j(['all', 'mine']));
  const ov = src('dashboard', 'overview.service.ts');
  check('overview: My devices is read only through myDeviceIds and AND-ed with visibility', /myDeviceIds\(this\.prisma, actor, 'favorite'\)/.test(ov) && /baseVisible/.test(ov));
  check('overview: siteId and view are checked before anything is read', ov.indexOf("throw new BadRequestException") < ov.indexOf('this.prisma.'));
  const ts = src('tasks', 'tasks.service.ts');
  check('tasks: siteId and mine narrow inside endpointVisibilityWhere', /endpointVisibilityWhere\(actor, q\.businessId \?\? null\)/.test(ts) && /\{ AND: \[where, /.test(ts) && /myDeviceIds\(this\.prisma, actor, q\.mine as/.test(ts));
}

const page = web('app', '(app)', 'dashboard', 'page.tsx');
// 0.167: the row is redrawn (rowFacts); a next step is still only one the server sent.
check('web: a next step is drawn only when the server sent one', /const next = r\.issues\.find\(\(i\) => i\.next\)\?\.next \?\? null;/.test(page) && /\{f\.next\s*\n?\s*\? <Link href=\{f\.next\.href\}/.test(page) && /\{i\.next && <Link href=\{i\.next\.href\}/.test(page));
check('web: evidence in words (Current, Stale, Unknown)', /const EVIDENCE_WORD = \{ fresh: 'Current', stale: 'Stale', unknown: 'Unknown' \} as const;/.test(page));
const sp = web('lib', 'scope-param.ts');
check('web: scope-param is pure', !/^\s*import\s/m.test(sp));

if (failures.length) {
  console.error(`unit-dashboard-queue: ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  FAIL ${f}`);
  process.exit(1);
}
console.log(`unit-dashboard-queue: ${passed} passed`);
