#!/usr/bin/env node
// 0.279 (dm.inventory-state, dm.billing-exclusion, §286): a computer's
// inventory state, its retirement reason and its billing exclusion, without a
// database.
//
//   cd apps/api && npx nest build && node scripts/unit-inventory-state.mjs
//
// What can be proved here:
//   - inventoryStateOf (common/inventory-state.ts) over every combination of
//     status, isOnline and heartbeat age, at and around both thresholds: the
//     precedence retired > pending > stale > offline > active, stale never
//     reachable before the heartbeat window (offline ≠ stale), a computer
//     never seen counted from its creation;
//   - the threshold: whole days 1–3650, default 14, never shorter than
//     HEARTBEAT_STALE_MS, refused (not clamped) when out of range;
//   - the SQL twin (reports/fleet-sql.ts inventoryStateSql) states the same
//     rule in the same order with bound values only (its equality row by row
//     is e2e-fleet-aggregates.mjs's, against a database);
//   - the closed values are the same in the API, migration 0226's CHECKs and
//     the web's words, and the device list parses the two filters, sends
//     "retired" to the archive, and refuses both in a rule group;
//   - the billing note's redaction removes credentials and addresses.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const ROOT = join(API, '..', '..');
const require = createRequire(join(API, 'package.json'));
const dist = (...p) => require(join(API, 'dist', ...p));
const I = dist('common', 'inventory-state.js');
const C = dist('common', 'connectivity.js');
const F = dist('reports', 'fleet-sql.js');
const Q = dist('endpoints', 'list-query.js');
const G = dist('device-views', 'group-rule.js');
const T = dist('integration', 'timeline.js');
const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');
const J = JSON.stringify;

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failures.push(`${name}${detail ? ` — ${detail}` : ''}`); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ''}`); } };

const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const now = Date.UTC(2026, 11, 24, 12, 0, 0);
const staleMs = I.inventoryStaleMs(14);
const ep = (o) => ({ status: 'ACTIVE', isOnline: true, lastSeenAt: new Date(now - 5 * MIN), createdAt: new Date(now - 90 * DAY), ...o });
const S = (o, ms = staleMs) => I.inventoryStateOf(ep(o), ms, now);

console.log('The states and their precedence');
check('the five states, in order', J(I.INVENTORY_STATES) === J(['active', 'offline', 'stale', 'retired', 'pending']));
check('reachable and reporting: active', S({}) === 'active');
check('reachable with the agent silent (RustDesk keeps isOnline) inside the threshold: active', S({ lastSeenAt: new Date(now - 3 * HOUR) }) === 'active' && C.connectivityOf(true, new Date(now - 3 * HOUR), now) === 'agent_silent');
check('not reachable, reported an hour ago: offline', S({ isOnline: false, lastSeenAt: new Date(now - HOUR) }) === 'offline');
check('not reachable, reported 13 days ago: offline, not stale', S({ isOnline: false, lastSeenAt: new Date(now - 13 * DAY) }) === 'offline');
check('not reachable, reported 15 days ago: stale', S({ isOnline: false, lastSeenAt: new Date(now - 15 * DAY) }) === 'stale');
check('reachable through RustDesk, agent silent 20 days: stale, not active', S({ isOnline: true, lastSeenAt: new Date(now - 20 * DAY) }) === 'stale');
check('archived wins over everything (reachable, fresh): retired', S({ status: 'ARCHIVED' }) === 'retired' && S({ status: 'ARCHIVED', isOnline: false, lastSeenAt: null }) === 'retired');
check('pending enrolment wins over stale and connectivity: pending', S({ status: 'PENDING_ENROLLMENT', lastSeenAt: null, isOnline: false }) === 'pending' && S({ status: 'PENDING_ENROLLMENT' }) === 'pending');
check('the dead OFFLINE status is read as ACTIVE is (by connectivity and the threshold)', S({ status: 'OFFLINE' }) === 'active' && S({ status: 'OFFLINE', isOnline: false }) === 'offline');
check('never seen, created 2 days ago, not reachable: offline (counted from creation)', S({ lastSeenAt: null, isOnline: false, createdAt: new Date(now - 2 * DAY) }) === 'offline');
check('never seen, created 30 days ago: stale', S({ lastSeenAt: null, isOnline: false, createdAt: new Date(now - 30 * DAY) }) === 'stale' && S({ lastSeenAt: null, isOnline: true, createdAt: new Date(now - 30 * DAY) }) === 'stale');
check('dates as ISO strings read the same as Date objects', I.inventoryStateOf({ status: 'ACTIVE', isOnline: false, lastSeenAt: new Date(now - 15 * DAY).toISOString(), createdAt: new Date(now - 90 * DAY).toISOString() }, staleMs, now) === 'stale');

console.log('\nThe boundary');
check('a heartbeat exactly at the cutoff is current (offline, not stale)', S({ isOnline: false, lastSeenAt: new Date(now - staleMs) }) === 'offline');
check('one millisecond older is stale', S({ isOnline: false, lastSeenAt: new Date(now - staleMs - 1) }) === 'stale');
check('offline ≠ stale: every age between the heartbeat window and the threshold is offline when unreachable',
  [31 * MIN, 2 * HOUR, DAY, 7 * DAY, 13 * DAY].every((a) => S({ isOnline: false, lastSeenAt: new Date(now - a) }) === 'offline'));
check('…and with the smallest threshold (1 day), half a day without a report is still offline, never stale',
  S({ isOnline: false, lastSeenAt: new Date(now - 12 * HOUR) }, I.inventoryStaleMs(1)) === 'offline' && S({ isOnline: false, lastSeenAt: new Date(now - 25 * HOUR) }, I.inventoryStaleMs(1)) === 'stale');

console.log('\nThe threshold');
check('default 14 days, bounds 1–3650', I.INVENTORY_STALE_DAYS_DEFAULT === 14 && I.INVENTORY_STALE_DAYS_MIN === 1 && I.INVENTORY_STALE_DAYS_MAX === 3650);
check('inventoryStaleMs(14) is 14 days', I.inventoryStaleMs(14) === 14 * DAY);
check('never shorter than the heartbeat window, whatever is stored', [1, 2, 14, 3650].every((d) => I.inventoryStaleMs(d) >= C.HEARTBEAT_STALE_MS));
check('an invalid stored value reads as the default, never as a shorter window', [0, -1, 1.5, 3651, null, undefined, NaN, '7'].every((d) => I.inventoryStaleMs(d) === 14 * DAY));
check('validStaleDays accepts whole days in range and refuses the rest', [1, 14, 3650].every(I.validStaleDays) && ![0, -3, 3651, 2.5, '14', null, NaN, Infinity].some(I.validStaleDays));

console.log('\nRetired reasons');
check('closed reasons', J(I.RETIRED_REASONS) === J(['archived', 'decommissioned', 'replaced', 'agent_removed']));
check('retiredReasonOf: only an archived computer has one', I.retiredReasonOf({ status: 'ACTIVE', retiredReason: 'replaced' }) === null);
check('retiredReasonOf: the stored reason, or archived for one archived before 0.279 recorded reasons',
  I.retiredReasonOf({ status: 'ARCHIVED', retiredReason: 'replaced' }) === 'replaced' && I.retiredReasonOf({ status: 'ARCHIVED', retiredReason: null }) === 'archived' && I.retiredReasonOf({ status: 'ARCHIVED', retiredReason: 'bogus' }) === 'archived');

console.log('\nBilling exclusion');
check('closed values', J(I.BILLING_EXCLUSIONS) === J(['none', 'lab', 'spare', 'customer_owned_unmanaged', 'other']) && I.BILLING_EXCLUSION_NOTE_MAX === 200);
check('isBillingExclusion', I.BILLING_EXCLUSIONS.every(I.isBillingExclusion) && !['', 'Lab', 'billable', null, 1].some(I.isBillingExclusion));
const red = T.redactForPeer('spare in cupboard, admin password is hunter2, owner bob@example.com at 10.1.2.3 id 123456789');
check('the note is redacted with the integration\'s own redactForPeer (credential, e-mail, address, RustDesk ID)',
  !/hunter2|bob@example\.com|10\.1\.2\.3|123456789/.test(red.text) && /spare in cupboard/.test(red.text) && red.counts.secret >= 1 && red.counts.email === 1 && red.counts.ip_address === 1, red.text);

console.log('\nThe SQL twin');
const fs = read('apps/api/src/reports/fleet-sql.ts');
const twin = fs.slice(fs.indexOf('export function inventoryStateSql('), fs.indexOf('export async function inventoryStates('));
const order = ["'ARCHIVED' THEN 'retired'", "'PENDING_ENROLLMENT' THEN 'pending'", "THEN 'stale'", "WHEN NOT e.\"isOnline\" THEN 'offline'", "ELSE 'active'"].map((x) => twin.indexOf(x));
check('the same precedence as inventoryStateOf (retired, pending, stale, offline, active)', order.every((x, i) => x > 0 && (i === 0 || x > order[i - 1])), J(order));
check('stale is "older than the cutoff" over coalesce(lastSeenAt, createdAt), the cutoff a bound value', /coalesce\(e\."lastSeenAt", e\."createdAt"\)\)\)::float8 < \$\{nowMs - staleMs\}::float8 THEN 'stale'/.test(twin));
check('it is a Prisma.sql template: nothing spliced', /return Prisma\.sql`\(CASE/.test(twin) && !/Prisma\.raw|\$\{[a-z]+\.[a-z]+\}/i.test(twin.replace(/\$\{nowMs - staleMs\}/, '')));
check('inventoryStates reads through idSet (one bound array), never writes', /WITH \$\{idSet\(ids\)\}\s*SELECT e\.id, \$\{inventoryStateSql\(now\.getTime\(\), staleMs\)\} AS state\s*FROM v JOIN "Endpoint" e ON e\.id = v\.id/.test(fs));
const sqlStr = F.inventoryStateSql(now, staleMs);
check('the expression binds exactly one value (the cutoff)', Array.isArray(sqlStr.values) && sqlStr.values.length === 1 && sqlStr.values[0] === now - staleMs, J(sqlStr.values));

console.log('\nThe closed values agree: API, migration 0226, web');
const mig = read('apps/api/prisma/migrations/0226_inventory_state/migration.sql');
const inList = (name) => [...((mig.match(new RegExp(`${name}[^\\n]*IN \\(([^)]*)\\)`)) ?? [])[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);
check('0226 CHECK: retiredReason is RETIRED_REASONS', J(inList('"retiredReason" IS NULL OR "retiredReason"')) === J(I.RETIRED_REASONS), J(inList('"retiredReason" IS NULL OR "retiredReason"')));
check('0226 CHECK: billingExclusion is BILLING_EXCLUSIONS', J(inList('CHECK \\("billingExclusion"')) === J(I.BILLING_EXCLUSIONS));
check('0226 CHECK: the note at most 200, beside an exclusion only', /"billingExclusion" <> 'none' AND char_length\("billingExclusionNote"\) <= 200/.test(mig));
check('0226 CHECK: the threshold 1–3650', /CHECK \("inventoryStaleDays" BETWEEN 1 AND 3650\)/.test(mig));
check('0226: the backfill reads ENDPOINT_ARCHIVED rows and writes only archived computers', /a\.action = 'ENDPOINT_ARCHIVED'/.test(mig) && /WHERE e\."status" = 'ARCHIVED';/.test(mig) && !/DELETE|UPDATE "ActivityLog"/.test(mig));
check('0226: the trigger clears the facts off ARCHIVED and records them on entering it', /IF NEW\."status" IS DISTINCT FROM 'ARCHIVED' THEN\s*NEW\."retiredAt" := NULL;\s*NEW\."retiredReason" := NULL;/.test(mig) && /NEW\."retiredReason" := coalesce\(NEW\."retiredReason", 'archived'\);/.test(mig));
const web = read('apps/web/lib/inventory-state.ts');
const webList = (name) => [...((web.match(new RegExp(`export const ${name} = \\[([^\\]]*)\\]`)) ?? [])[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);
check('web: the same states, reasons and exclusions', J(webList('INVENTORY_STATES')) === J(I.INVENTORY_STATES) && J(webList('RETIRED_REASONS')) === J(I.RETIRED_REASONS) && J(webList('BILLING_EXCLUSIONS')) === J(I.BILLING_EXCLUSIONS));
check('web: each has a label', ['INVENTORY_STATE_LABEL', 'RETIRED_REASON_LABEL', 'BILLING_EXCLUSION_LABEL'].every((n) => web.includes(`export const ${n}`)) && I.INVENTORY_STATES.every((s) => new RegExp(`\\b${s}: '`).test(web)));

console.log('\nThe device list');
const p = (o) => Q.parseListFilters(o);
check('inventory and exclusion are list filters, saved views may hold them', Q.LIST_FILTER_KEYS.includes('inventory') && Q.LIST_FILTER_KEYS.includes('exclusion'));
check('every inventory state and exclusion is accepted', I.INVENTORY_STATES.every((s) => p({ inventory: s }).inventory === s) && ['any', ...I.BILLING_EXCLUSIONS].every((x) => p({ exclusion: x }).exclusion === x));
const throws = (f) => { try { f(); return false; } catch (e) { return e?.status === 400 || e?.getStatus?.() === 400; } };
check('an unknown value is a 400, never ignored into a wider view', throws(() => p({ inventory: 'gone' })) && throws(() => p({ exclusion: 'free' })));
check('"retired" with no status chosen looks in the archive; a chosen status is kept', p({ inventory: 'retired' }).status === 'archived' && p({ inventory: 'retired', status: 'all' }).status === 'all' && p({ inventory: 'stale' }).status === 'current');
check('a stored view round-trips', J(p(Q.storedForm(p({ inventory: 'retired', exclusion: 'lab' })))) === J(p({ inventory: 'retired', exclusion: 'lab' })));
check('a rule group refuses both, by name (group membership drives policies and actions)', 'inventory' in G.RULE_REFUSED && 'exclusion' in G.RULE_REFUSED && !G.RULE_KEYS.includes('inventory') && !G.RULE_KEYS.includes('exclusion'));

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
