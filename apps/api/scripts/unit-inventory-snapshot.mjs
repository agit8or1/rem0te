#!/usr/bin/env node
// 0.285 (dm.inventory-snapshots, dm.inventory-reconciliation-api, §292): an
// inventory snapshot's members, counts, digest and changes, without a database.
//
//   cd apps/api && npx nest build && node scripts/unit-inventory-snapshot.mjs
//
// What can be proved here:
//   - the digest is deterministic: the same computers in any order give the
//     same members and the same digest, and it is sha256 over exactly the
//     documented canonical JSON (a reader re-computes it from the served
//     members); any change to any member field moves it;
//   - members are P24's fields in P24's order, with no hostname, address,
//     user, serial, secret or note; the closed values agree with migration
//     0232's CHECKs and the OpenAPI document;
//   - inventory_state is the device list's own rule (inventoryStateOf), so
//     offline and stale stay apart; retired members keep their reason; a
//     replacement link only inside the same snapshot;
//   - counts and totals add up to the members; replay over stored rows
//     (memberRow → memberFromRow) reproduces digest, counts and totals,
//     including after JSONB reorders their keys;
//   - changes: added, removed, retired and state moves, exact counts, capped
//     lists;
//   - the retention entry is the owner's 400 days and the sweep is a
//     monitoring sweep step with a test-only off switch.
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const ROOT = join(API, '..', '..');
const require = createRequire(join(API, 'package.json'));
const dist = (...p) => require(join(API, 'dist', ...p));
const S = dist('inventory', 'inventory-snapshot.js');
const I = dist('common', 'inventory-state.js');
const R = dist('retention', 'retention-policy.js');
const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');
const J = JSON.stringify;

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failures.push(`${name}${detail ? ` — ${detail}` : ''}`); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ''}`); } };
const section = (t) => console.log(`\n${t}`);

const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const now = Date.UTC(2026, 11, 24, 0, 5, 0);
const staleMs = I.inventoryStaleMs(14);
let n = 0;
const ep = (o = {}) => ({
  id: `c${String(++n).padStart(4, '0')}x`, siteId: null, platform: 'Windows', status: 'ACTIVE', isOnline: true, lastSeenAt: new Date(now - 5 * MIN),
  createdAt: new Date(now - 90 * DAY), deviceClass: 'WORKSTATION', updateChannel: 'signed', agentVersion: '0.285.0', retiredAt: null, retiredReason: null,
  replacedById: null, billingExclusion: 'none', serialNumber: null, inventory: { osCaption: 'Microsoft Windows 11 Pro', osBuild: '22631', serialNumber: 'SN1' },
  enrollment: { status: 'ACTIVE' }, ...o,
});
const shuffle = (a, seed) => { const x = [...a]; let s = seed; for (let i = x.length - 1; i > 0; i--) { s = (s * 1103515245 + 12345) & 0x7fffffff; const j = s % (i + 1); [x[i], x[j]] = [x[j], x[i]]; } return x; };

section('Members: P24\'s fields, in order, facts only');
const one = S.membersOf([ep({ siteId: 'site1', hostname: 'SECRET-HOST', ipAddress: '10.0.0.9', billingExclusionNote: 'password=hunter2' })], staleMs, now)[0];
const KEYS = ['rem0te_endpoint_id', 'site_id', 'platform', 'os', 'device_class', 'agent', 'enrolment', 'connectivity', 'inventory_state', 'last_check_in_at', 'retired_at', 'retired_reason', 'replaced_by', 'replaces', 'exclusion', 'serial_present'];
check('a member has exactly P24\'s keys, in P24\'s order', J(Object.keys(one)) === J(KEYS), J(Object.keys(one)));
check('no hostname, address, note or serial value reaches a member', !/SECRET-HOST|10\.0\.0\.9|hunter2|SN1/.test(J(one)) && one.serial_present === true, J(one));
check('values: windows, workstation, signed agent, enrolment active, online, active, site kept',
  one.platform === 'windows' && one.device_class === 'workstation' && one.agent.type === 'signed' && one.agent.version === '0.285.0' && one.enrolment === 'active'
    && one.connectivity === 'online' && one.inventory_state === 'active' && one.site_id === 'site1' && one.exclusion === 'none' && one.retired_reason === null);
check('platform families', ['Windows 11 Pro', 'linux', 'Ubuntu', 'macOS', 'darwin', null, '', 'FreeBSD'].map(S.platformFamilyOf).join() === 'windows,linux,other,macos,macos,unknown,unknown,other');
check('agent type is the reports\' rule', S.agentTypeOf({ updateChannel: 'signed', agentVersion: null }) === 'signed' && S.agentTypeOf({ updateChannel: 'standard', agentVersion: '1' }) === 'standard' && S.agentTypeOf({ updateChannel: null, agentVersion: null }) === 'none');
check('an unknown device class or enrolment reads unknown / none, never an invented value',
  S.membersOf([ep({ deviceClass: 'TOASTER', enrollment: null })], staleMs, now)[0].device_class === 'unknown' && S.membersOf([ep({ enrollment: null })], staleMs, now)[0].enrolment === 'none');

section('States: the device list\'s rule; offline and stale are different');
const offline = S.membersOf([ep({ isOnline: false, lastSeenAt: new Date(now - 2 * HOUR) })], staleMs, now)[0];
const stale = S.membersOf([ep({ isOnline: true, lastSeenAt: new Date(now - 20 * DAY) })], staleMs, now)[0];
const silent = S.membersOf([ep({ isOnline: true, lastSeenAt: new Date(now - 2 * HOUR) })], staleMs, now)[0];
check('switched off two hours ago: offline, not stale', offline.inventory_state === 'offline' && offline.connectivity === 'offline');
check('silent for 20 days though RustDesk reaches it: stale, not active', stale.inventory_state === 'stale');
check('agent silent two hours, still reachable: active, connectivity agent_silent', silent.inventory_state === 'active' && silent.connectivity === 'agent_silent');
const retired = S.membersOf([ep({ status: 'ARCHIVED', retiredAt: new Date(now - DAY), retiredReason: 'decommissioned' })], staleMs, now)[0];
const oldArchive = S.membersOf([ep({ status: 'ARCHIVED', retiredAt: null, retiredReason: null })], staleMs, now)[0];
check('retired keeps its reason and date', retired.inventory_state === 'retired' && retired.retired_reason === 'decommissioned' && retired.retired_at === new Date(now - DAY).toISOString());
check('archived before reasons were recorded: retired, reason archived', oldArchive.inventory_state === 'retired' && oldArchive.retired_reason === 'archived');
check('pending enrolment is pending', S.membersOf([ep({ status: 'PENDING_ENROLLMENT', lastSeenAt: null })], staleMs, now)[0].inventory_state === 'pending');
for (const st of ['active', 'offline', 'stale', 'retired', 'pending']) check(`inventory_state ${st} is one of common/inventory-state.ts's states`, I.INVENTORY_STATES.includes(st));

section('Replacement: one active member, one retired member that names it; never an outside id');
n = 100;
const newer = ep();
const older = ep({ status: 'ARCHIVED', retiredReason: 'replaced', retiredAt: new Date(now - DAY), replacedById: newer.id });
const outside = ep({ status: 'ARCHIVED', retiredReason: 'replaced', retiredAt: new Date(now - DAY), replacedById: 'zz-other-customer' });
const rm = S.membersOf([newer, older, outside], staleMs, now);
const m = Object.fromEntries(rm.map((x) => [x.rem0te_endpoint_id, x]));
check('the replaced device is retired as replaced and names its replacement', m[older.id].inventory_state === 'retired' && m[older.id].retired_reason === 'replaced' && m[older.id].replaced_by === newer.id);
check('the replacement lists what it replaces', J(m[newer.id].replaces) === J([older.id]) && m[newer.id].inventory_state === 'active');
check('a link to a device outside the snapshot is not served (no other customer\'s id)', m[outside.id].replaced_by === null && !J(rm).includes('zz-other-customer'));
check('one device counted active, not two', S.totalsOf(rm).active === 1 && S.totalsOf(rm).retired === 2);

section('Digest: deterministic and exactly the documented canonical JSON');
n = 200;
const fleet = [
  ...Array.from({ length: 40 }, () => ep()),
  ...Array.from({ length: 5 }, () => ep({ isOnline: false, lastSeenAt: new Date(now - 3 * HOUR), platform: 'linux', deviceClass: 'SERVER', updateChannel: null, agentVersion: null })),
  ...Array.from({ length: 3 }, () => ep({ lastSeenAt: new Date(now - 30 * DAY), billingExclusion: 'lab' })),
  ...Array.from({ length: 2 }, () => ep({ status: 'ARCHIVED', retiredReason: 'decommissioned', retiredAt: new Date(now - 2 * DAY), platform: 'macOS', inventory: null })),
];
const a = S.membersOf(fleet, staleMs, now);
const b = S.membersOf(shuffle(fleet, 7), staleMs, now);
const c = S.membersOf([...fleet].reverse(), staleMs, now);
check('the same devices in any order give the same members', J(a) === J(b) && J(a) === J(c));
check('…and the same digest', S.digestOf(a) === S.digestOf(b) && S.digestOf(a) === S.digestOf(shuffle(a, 99)) && /^[0-9a-f]{64}$/.test(S.digestOf(a)));
check('members are in code-unit order of their ids', a.every((x, i) => i === 0 || a[i - 1].rem0te_endpoint_id < x.rem0te_endpoint_id));
check('the digest is sha256 over JSON.stringify of the member array as served (a reader re-computes it)',
  S.digestOf(a) === createHash('sha256').update(J(a), 'utf8').digest('hex'));
const ids = ['b', 'B', 'a-1', 'a_1', 'a1', '0', 'Z'];
const sorted = S.membersOf(ids.map((id) => ep({ id })), staleMs, now).map((x) => x.rem0te_endpoint_id);
check('ordering is code-unit, not locale (upper case before lower, digits first, punctuation by code)', J(sorted) === J(['0', 'B', 'Z', 'a-1', 'a1', 'a_1', 'b']), J(sorted));
const flip = (f) => { const x = JSON.parse(J(a)); f(x[3]); return S.digestOf(x); };
const base = S.digestOf(a);
const moved = [
  flip((x) => { x.inventory_state = 'stale'; }), flip((x) => { x.exclusion = 'spare'; }), flip((x) => { x.agent.version = '0.284.0'; }),
  flip((x) => { x.last_check_in_at = new Date(now).toISOString(); }), flip((x) => { x.site_id = 'other'; }), flip((x) => { x.os.build = '1'; }),
  flip((x) => { x.serial_present = false; }), flip((x) => { x.replaces = ['q']; }), flip((x) => { x.device_class = 'server'; }),
];
check('any change to any member field moves the digest', moved.every((d) => d !== base) && new Set(moved).size === moved.length);
check('removing or adding a member moves it', S.digestOf(a.slice(1)) !== base && S.digestOf([...a, S.membersOf([ep()], staleMs, now)[0]]) !== base);
check('no members: the digest of []', S.digestOf([]) === createHash('sha256').update('[]').digest('hex'));
const reordered = a.map((x) => { const o = {}; for (const k of [...KEYS].reverse()) o[k] = x[k]; return o; });
check('a member whose keys arrive in another order hashes the same (canonicalMember)', S.digestOf(reordered) === base);

section('Counts and totals add up to the members');
const counts = S.countsOf(a), totals = S.totalsOf(a);
check('totals by state', J(totals) === J({ active: 40, offline: 5, stale: 3, retired: 2, pending: 0 }), J(totals));
check('cells sum to the member count', counts.reduce((s, x) => s + x.count, 0) === a.length);
check('the excluded lab devices are their own cell (stale, excluded)', counts.some((x) => x.inventory_state === 'stale' && x.excluded && x.count === 3));
check('the 40 active Windows workstations not excluded are one cell of 40', counts.some((x) => x.inventory_state === 'active' && x.device_class === 'workstation' && x.platform === 'windows' && !x.excluded && x.count === 40));
check('cells are sorted and stable', J(S.countsOf(b)) === J(counts) && J(Object.keys(counts[0])) === J(['inventory_state', 'device_class', 'platform', 'excluded', 'count']));

section('Replay: stored rows reproduce the digest, counts and totals');
const rows = a.map((x, i) => S.memberRow('snap1', i, x));
check('a stored row carries no hostname, serial or note column', rows.every((r) => !('hostname' in r) && !('serialNumber' in r) && !('billingExclusionNote' in r)));
const back = shuffle(rows, 3).sort((p, q) => p.ord - q.ord).map((r) => ({ ...r, lastCheckInAt: r.lastCheckInAt, retiredAt: r.retiredAt })).map(S.memberFromRow);
check('rows read back give the same members', J(back) === J(a));
const scrambled = (cells) => cells.map((x) => ({ count: x.count, platform: x.platform, excluded: x.excluded, device_class: x.device_class, inventory_state: x.inventory_state }));
const rp = S.replay({ digest: base, counts: scrambled(counts), totals: { stale: 3, retired: 2, active: 40, pending: 0, offline: 5 }, memberCount: a.length }, back);
check('replay matches, after JSONB reordered the stored keys', rp.digestMatches && rp.countsMatch && rp.totalsMatch && rp.memberCountMatches, J(rp));
const tampered = back.map((x, i) => (i === 0 ? { ...x, inventory_state: 'retired', retired_reason: 'archived' } : x));
const rt = S.replay({ digest: base, counts, totals, memberCount: a.length }, tampered);
check('a changed member is caught by the replay', !rt.digestMatches && !rt.countsMatch && !rt.totalsMatch);
check('a missing member is caught', !S.replay({ digest: base, counts, totals, memberCount: a.length }, back.slice(1)).memberCountMatches);

section('Changes since the previous snapshot');
const prevMembers = a.map((x) => ({ rem0te_endpoint_id: x.rem0te_endpoint_id, inventory_state: x.inventory_state }));
const next = JSON.parse(J(a)).slice(2);
next[0].inventory_state = 'retired';
next[1].inventory_state = 'stale';
next.push(S.membersOf([ep({ id: 'zzz-new' })], staleMs, now)[0]);
const ch = S.changesOf({ id: 'prev1', members: prevMembers }, next);
check('added, removed, retired and moved are exact', ch.previous_snapshot_id === 'prev1' && ch.added === 1 && ch.removed === 2 && ch.retired === 1 && ch.moved === 2 && !ch.truncated, J(ch).slice(0, 300));
check('the lists name them', J(ch.added_ids) === J(['zzz-new']) && J(ch.removed_ids) === J(a.slice(0, 2).map((x) => x.rem0te_endpoint_id))
  && ch.retired_ids[0] === next[0].rem0te_endpoint_id && ch.moves.some((x) => x.from === 'active' && x.to === 'stale'));
check('the first snapshot: every member is added', S.changesOf(null, a).added === a.length && S.changesOf(null, a).previous_snapshot_id === null);
const big = Array.from({ length: S.CHANGE_LIST_MAX + 5 }, (_, i) => ({ rem0te_endpoint_id: `id${String(i).padStart(6, '0')}`, inventory_state: 'active' }));
const cb = S.changesOf(null, big);
check('a list keeps its first CHANGE_LIST_MAX ids; the count stays exact', cb.added === big.length && cb.added_ids.length === S.CHANGE_LIST_MAX && cb.truncated);
check('the UTC day', S.utcDay(Date.UTC(2026, 11, 31, 23, 59, 59)) === '2026-12-31' && S.utcDay(Date.UTC(2027, 0, 1, 0, 0, 0)) === '2027-01-01');

section('Closed values agree: code, migration 0232, OpenAPI');
const mig = read('apps/api/prisma/migrations/0232_inventory_snapshots/migration.sql');
const inList = (col, list) => new RegExp(`"${col}" IN \\(${list.map((v) => `'${v}'`).join(', ')}\\)`).test(mig);
check('platform', inList('platform', S.PLATFORM_FAMILIES));
check('device class', inList('deviceClass', S.DEVICE_CLASSES));
check('enrolment', inList('enrolment', S.ENROLMENTS));
check('inventory state', inList('inventoryState', I.INVENTORY_STATES));
check('retired reason', /"retiredReason" IN \('archived', 'decommissioned', 'replaced', 'agent_removed'\)/.test(mig) && J(I.RETIRED_REASONS) === J(['archived', 'decommissioned', 'replaced', 'agent_removed']));
check('exclusion', inList('exclusion', I.BILLING_EXCLUSIONS));
check('trigger', /CHECK \("trigger" IN \('daily', 'on_demand'\)\)/.test(mig) && J(S.SNAPSHOT_TRIGGERS) === J(['daily', 'on_demand']));
check('a retired member has a reason, and only a retired one', /\("inventoryState" = 'retired'\) = \("retiredReason" IS NOT NULL\)/.test(mig));
check('rule version 1', S.SNAPSHOT_RULE_VERSION === 1);
const meta = read('apps/api/src/public-api/openapi-meta.ts');
check('the OpenAPI member is P24\'s keys', KEYS.every((k) => meta.includes(`${k}:`)));

section('Immutable, scoped, retained 400 days; the sweep is a monitoring step with a test switch');
check('UPDATE and TRUNCATE refused on both tables', /BEFORE UPDATE ON "InventorySnapshot"/.test(mig) && /BEFORE UPDATE ON "InventorySnapshotMember"/.test(mig)
  && /BEFORE TRUNCATE ON "InventorySnapshot"/.test(mig) && /BEFORE TRUNCATE ON "InventorySnapshotMember"/.test(mig));
check('DELETE only with the customer, or by the prune past 400 days with a newer one; a member only with its snapshot',
  /IF NOT EXISTS \(SELECT 1 FROM "Customer" c WHERE c\."id" = OLD\."customerId"\) THEN\s+RETURN OLD;/.test(mig)
    && /current_setting\('rem0te\.security_prune', true\) = 'on'\s+AND OLD\."takenAt" < \(now\(\) AT TIME ZONE 'UTC'\) - interval '400 days'\s+AND EXISTS/.test(mig)
    && /IF NOT EXISTS \(SELECT 1 FROM "InventorySnapshot" s WHERE s\."id" = OLD\."snapshotId"\) THEN\s+RETURN OLD;/.test(mig));
check('a member must be a computer of the snapshot\'s customer when written', /JOIN "Endpoint" e ON e\."customerId" = s\."customerId"\s+WHERE s\."id" = NEW\."snapshotId" AND e\."id" = NEW\."endpointId"/.test(mig));
check('the endpoint id is not a foreign key (a snapshot outlives the row)', !/InventorySnapshotMember_endpointId_fkey/.test(mig));
const T = R.RETENTION_TABLES.find((t) => t.table === 'InventorySnapshot');
check('retention: InventorySnapshot is history swept at the fixed 400 days, members with it', T?.sweep === 'retention' && T?.fixedDays === 400 && T?.class === 'history' && R.SWEPT_TABLES.includes('InventorySnapshotMember') && /newest snapshot at any age/.test(T?.rule ?? ''));
const svc = read('apps/api/src/inventory/inventory-snapshots.service.ts');
check('the sweep is a step of the monitoring sweep, not a timer; INVENTORY_SNAPSHOT_SWEEP=off leaves it out',
  /this\.monitoring\.addSweepStep\('inventory-snapshots'/.test(svc) && !/setInterval|setTimeout|@Cron|@Interval/.test(svc) && /process\.env\.INVENTORY_SNAPSHOT_SWEEP === 'off'/.test(svc));
check('the service never updates or deletes a snapshot', !/inventorySnapshot(Member)?\.(update|updateMany|upsert|delete|deleteMany)\(/.test(svc));
// Integration of stack-1237 (disclosed in 0.285's changelog): contract.ts is read without R0's not-agreed P24–P33
// proposals (0.278.1) and their lines of PROPOSED_SCHEMAS, the same cut §292 makes; P24's shapes name snapshots by design.
{
  const ct = read('apps/api/src/integration/contract.ts');
  const a = ct.indexOf('// ── PROPOSED, P24–P33'), b = ct.indexOf('export const PROPOSED_SCHEMAS = {');
  const c = ct.indexOf('  // P24–P33 (0.278.1', b), d = ct.indexOf('} as const;', c);
  const agreed = a > 0 && b > a && c > b && d > c ? ct.slice(0, a) + ct.slice(b, c) + ct.slice(d) : ct;
  check('no ticket-rmm-v1 or Connect file reads snapshots outside the not-agreed P24–P33 proposals (P24 is not agreed)', !/inventory-snapshot|InventorySnapshot/.test(agreed));
}

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
