#!/usr/bin/env node
/**
 * End-to-end proof of 0.285 (§292; dm.inventory-snapshots,
 * dm.inventory-reconciliation-api): inventory snapshots, count history and the
 * reconciliation reads of the public API. The ClientSt0r directive's six
 * acceptance tests for Priority 1, against a real API and database:
 *
 *   1. 103 active eligible devices give a verifiable 103: the members read
 *      page by page through the public API (Customer A's key) re-hash to the
 *      snapshot's digest, and counting active, not-excluded members gives 103
 *      (two lab-excluded active devices, offline, stale, retired and pending
 *      ones are present and told apart);
 *   2. a re-enrolled device (a token minted for it) is one member with its id;
 *      a re-imaged one enrolled again and confirmed as a duplicate (R2) is one
 *      active member and one retired member, replaced, that names it: still
 *      103, and the change history says added 1, retired 1;
 *   3. a retired device stays listed with its reason and date;
 *   4. offline and stale are distinct states and counts;
 *   5. replay: reading a snapshot again, after the devices changed, gives the
 *      same members and digest; the console's verify re-hashes the stored
 *      members; the database refuses changing or deleting a snapshot;
 *   6. Customer A's key cannot read Customer B's snapshots (404), lists only
 *      A's, and a person of B gets 404 too; a Business User who sees only part
 *      of A is refused (403); a key without computers:read is refused.
 *
 * Also: GET /pub/v1/computers paged by id (cursor, updated_since) returns
 * every device once while heartbeats move them, and leaves the inventory
 * facts out; the daily snapshot is taken by the monitoring sweep's step, once
 * per customer per UTC day, whatever the number of ticks; the CSV export is
 * audited; taking one on demand is audited in the same transaction.
 *
 * Fixtures are synthetic. Device rows are written with Prisma (as heartbeats
 * would leave them); enrolments, re-enrolments, the duplicate confirmation,
 * the snapshots and every read go through the API.
 *
 * Self-starting: its own API from dist/ on SNAP_API_PORT (5301, 5302
 * reserved), first with every sweep off, then with the monitoring sweep on
 * every 2 s (only the inventory snapshot step and the alert passes; the
 * duplicate sweep off), against DATABASE_URL, which must name a scratch/test
 * database. Fixtures are namespaced and removed at the end; their snapshots go
 * with their customers (0232's guard allows only that, and the prune).
 *
 * Run:  DATABASE_URL=…/rem0te_scratch node scripts/e2e-inventory-snapshots.mjs
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SNAP_API_PORT ?? 5301);
if ([3000, 3001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}: that is a production port.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'inventory-snapshots-e2e-password-1';
const TAG = `IS${sfx}`;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const AGENT_VERSION = '0.198.2';
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const J = JSON.stringify;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ipN = 0;
const blk = randomBytes(2).readUInt16BE(0);
const ip = () => { const n = blk + ipN++; return `10.${(n >> 16) & 255 || 9}.${(n >> 8) & 255}.${(n & 255) || 1}`; };

const baseEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  HBBS_PRESENCE_HOST: '127.0.0.2', AUDIT_SEALER: 'off', STALE_SWEEP: 'off', DEVICE_DUPLICATE_SWEEP: 'off',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
let api;
function startApi(extra) {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: { ...baseEnv, ...extra }, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null || api.signalCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function call(method, p, s, body) {
  const h = { 'x-forwarded-for': ip() };
  if (s?.cookie) h.cookie = s.cookie;
  if (s?.key) h.authorization = `Bearer ${s.key}`;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body === undefined ? undefined : J(body) });
  const text = await r.text();
  let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, headers: r.headers };
}
const get = (p, s) => call('GET', p, s);
const post = (p, s, body = {}) => call('POST', p, s, body);
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${mm[1]}` };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 300)}`;
const rid = () => String(100000000 + ((Math.random() * 899999999) | 0));

const created = { businesses: [], users: [], keys: [] };

/** Every member of a snapshot through the public API, page by page; the header of the first page. */
async function readAll(id, s, limit = 40) {
  const members = []; let cursor = null, header = null, pages = 0;
  for (let i = 0; i < 1000; i++) {
    const r = await get(`/pub/v1/inventory/snapshots/${id}?limit=${limit}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`, s);
    if (r.status !== 200) return { error: msg(r), members, header, pages };
    header ??= r.data.snapshot; pages++;
    members.push(...r.data.members);
    cursor = r.data.nextCursor;
    if (!cursor) break;
    await sleep(30);
  }
  return { members, header, pages, error: null };
}
/** What a reader computes from the members alone: digest, and the active not-excluded count. */
const recompute = (members) => ({
  digest: sha(J(members)),
  eligible: members.filter((m) => m.inventory_state === 'active' && m.exclusion === 'none').length,
  by: members.reduce((o, m) => ({ ...o, [m.inventory_state]: (o[m.inventory_state] ?? 0) + 1 }), {}),
});

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Business A and B, owners, a view-only user, a Platform Admin, API keys');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `is-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'IS', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), viewA = await mkUser('view-a');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: viewA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const mkKey = async (b, owner, name, scopes) => {
    const raw = `rk_${randomBytes(24).toString('hex')}`;
    const row = await prisma.apiKey.create({ data: {
      tenantId: tenant.id, customerId: b.id, createdById: owner.id, name: `is ${name} ${sfx}`,
      keyHash: sha(raw), keyPrefix: raw.slice(0, 12), scopes,
    } });
    created.keys.push(row.id);
    return { key: raw };
  };
  const KA = await mkKey(A, ownerA, 'a', ['computers:read']);
  const KB = await mkKey(B, ownerB, 'b', ['computers:read']);
  const KA_NOREAD = await mkKey(A, ownerA, 'a-noread', ['companies:read']);

  const now = Date.now();
  const base = { tenantId: tenant.id, customerId: A.id, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(now - 2 * MIN), createdAt: new Date(now - 60 * DAY), deviceClass: 'WORKSTATION', updateChannel: 'signed', agentVersion: '0.285.0' };
  const mk = (n, name, extra = {}) => Array.from({ length: n }, (_, i) => ({ ...base, name: `${TAG}-${name}-${i}`, hostname: `${TAG}-${name}-${i}`.toLowerCase(), ...extra }));
  await prisma.endpoint.createMany({ data: [
    ...mk(92, 'ws'),
    ...mk(10, 'srv', { deviceClass: 'SERVER', platform: 'linux', updateChannel: null }),
    ...mk(2, 'lab', { billingExclusion: 'lab', billingExclusionAt: new Date() }),
    ...mk(3, 'off', { isOnline: false, lastSeenAt: new Date(now - 3 * HOUR) }),
    ...mk(2, 'stale', { isOnline: true, lastSeenAt: new Date(now - 20 * DAY) }),
    ...mk(1, 'gone', { status: 'ARCHIVED', retiredReason: 'decommissioned', retiredAt: new Date(now - 5 * DAY), isOnline: false }),
    ...mk(1, 'new', { status: 'PENDING_ENROLLMENT', isOnline: false, lastSeenAt: null, createdAt: new Date(now - HOUR), agentVersion: null, updateChannel: null }),
  ] });
  await prisma.endpoint.createMany({ data: [
    ...Array.from({ length: 7 }, (_, i) => ({ ...base, customerId: B.id, name: `${TAG}-b-${i}`, hostname: `${TAG}-b-${i}`.toLowerCase() })),
  ] });
  const idsA = (await prisma.endpoint.findMany({ where: { customerId: A.id }, select: { id: true } })).map((e) => e.id);
  check(idsA.length === 111, 'A has 111 devices: 102 active eligible so far, 2 lab-excluded, 3 offline, 2 stale, 1 retired, 1 pending', `${idsA.length}`);

  startApi({ MONITOR_SWEEP: 'off', INVENTORY_SNAPSHOT_SWEEP: 'off' });
  await waitUp();
  const S = { admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), viewA: await login(viewA.email) };

  const token = async (biz, endpointId = null) => {
    const t = randomBytes(16).toString('hex');
    await prisma.deviceClaimToken.create({ data: { tenantId: tenant.id, customerId: biz.id, customerName: biz.name, endpointId, token: sha(t), accessMode: 'COMPANY_WIDE', assignedUserIds: [], expiresAt: new Date(Date.now() + HOUR) } });
    return t;
  };
  const claim = (t, dev) => post('/enrollment/claim', null, { token: t, rustdeskId: dev.rid, hostname: dev.host, platform: 'Windows', osVersion: '10.0.22631', agentSecret: dev.secret, agentVersion: AGENT_VERSION });
  // What the device's next heartbeat leaves: online, seen now, its serial in the inventory.
  const heartbeat = async (id, serial) => {
    await prisma.endpoint.update({ where: { id }, data: { isOnline: true, lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    if (serial) await prisma.endpointInventory.upsert({ where: { endpointId: id }, create: { endpointId: id, serialNumber: serial, osCaption: 'Microsoft Windows 11 Pro', osBuild: '22631', collectedAt: new Date() }, update: { serialNumber: serial } });
  };

  section('The 103rd device enrols through the API');
  const SER = `SN${sfx.toUpperCase()}RE1`;
  const dev1 = { rid: rid(), secret: randomBytes(24).toString('hex'), host: `${TAG}-laptop`.toLowerCase() };
  let r = await claim(await token(A), dev1);
  const e1 = r.data?.endpoint;
  check(r.status === 200 && e1?.id && e1.customerId === A.id, 'a claim enrols it in A', msg(r));
  await heartbeat(e1.id, SER);

  section('1. 103 active eligible devices give a verifiable 103');
  r = await post('/inventory/snapshots', S.ownerA, { businessId: A.id });
  const s1 = r.data;
  check(r.status === 201 && s1?.snapshot_id && s1.trigger === 'on_demand' && s1.member_count === 112, 'Owner A takes a snapshot now: 112 members (every device, retired and pending included)', msg(r));
  const au = await prisma.activityLog.findFirst({ where: { action: 'INVENTORY_SNAPSHOT_TAKEN', resourceId: s1?.snapshot_id } });
  check(au?.actorId === ownerA.id && au?.customerId === A.id, 'audited INVENTORY_SNAPSHOT_TAKEN, by Owner A, in A', J(au?.metadata));
  check(J(s1?.totals) === J({ active: 105, offline: 3, stale: 2, retired: 1, pending: 1 }), 'totals by state: 105 active (103 + 2 lab), 3 offline, 2 stale, 1 retired, 1 pending', J(s1?.totals));
  const cellSum = (s, f) => (s?.counts ?? []).filter(f).reduce((n, c) => n + c.count, 0);
  check(cellSum(s1, (c) => c.inventory_state === 'active' && !c.excluded) === 103, 'the counts: active and not excluded = 103', J(s1?.counts));
  check(cellSum(s1, (c) => c.inventory_state === 'active' && c.device_class === 'server' && c.platform === 'linux' && !c.excluded) === 10, '…10 of them Linux servers (class × platform)');
  const p1 = await readAll(s1.snapshot_id, KA);
  const rc1 = recompute(p1.members);
  check(!p1.error && p1.pages >= 3 && p1.members.length === 112, `Customer A's key reads every member in ${p1.pages} pages of 40`, p1.error ?? `${p1.members.length}`);
  check(rc1.digest === p1.header.digest && p1.header.digest === s1.digest, 'sha256 over the members as served equals the snapshot\'s digest: the count is verifiable', `${rc1.digest} vs ${p1.header?.digest}`);
  check(rc1.eligible === 103, 'counting the members a reader holds: 103 active, not excluded', `${rc1.eligible}`);
  check(new Set(p1.members.map((m) => m.rem0te_endpoint_id)).size === 112 && p1.members.every((m, i) => i === 0 || p1.members[i - 1].rem0te_endpoint_id < m.rem0te_endpoint_id), 'every member once, in code-unit order of their ids');
  check(!J(p1.members).includes(TAG.toLowerCase()) && !J(p1.members).includes(SER) && !J(p1.members).includes(dev1.rid), 'no hostname, serial or RustDesk id in any member', '');
  check(p1.members.filter((m) => m.exclusion === 'lab' && m.inventory_state === 'active').length === 2, 'the two lab devices are active, with their exclusion (ClientSt0r decides what that means)');

  section('2. Re-enrolment and re-imaging do not double-count');
  const dev1b = { ...dev1, secret: randomBytes(24).toString('hex') };
  r = await claim(await token(A, e1.id), dev1b);
  check(r.status === 200 && r.data?.endpoint?.id === e1.id, 're-enrolled with a token minted for it: the same id', msg(r));
  await heartbeat(e1.id);
  r = await post('/inventory/snapshots', S.ownerA, { businessId: A.id });
  const s2 = r.data;
  const p2 = await readAll(s2.snapshot_id, KA);
  check(r.status === 201 && p2.members.filter((m) => m.rem0te_endpoint_id === e1.id).length === 1 && recompute(p2.members).eligible === 103 && s2.member_count === 112,
    'after re-enrolment: one member for it, still 103, still 112 members', `${recompute(p2.members).eligible} / ${s2?.member_count}`);
  check(s2.changes.previous_snapshot_id === s1.snapshot_id && s2.changes.added === 0 && s2.changes.removed === 0, 'changes since the previous snapshot: nothing added or removed', J(s2.changes).slice(0, 200));

  const dev2 = { rid: rid(), secret: randomBytes(24).toString('hex'), host: dev1.host };
  r = await claim(await token(A), dev2);
  const e2 = r.data?.endpoint;
  check(r.status === 200 && e2?.id && e2.id !== e1.id, 're-imaged and enrolled with a new token: a second computer', msg(r));
  await heartbeat(e2.id, SER);
  r = await post('/admin/device-duplicates/scan', S.admin);
  const sug = await prisma.deviceDuplicateSuggestion.findFirst({ where: { olderEndpointId: e1.id, newerEndpointId: e2.id, state: 'open' } });
  check(r.status === 200 && !!sug, 'the duplicate scan suggests the pair (same customer, same serial)', msg(r));
  r = await post(`/device-duplicates/${sug?.id}/confirm`, S.ownerA);
  check(r.status === 200, 'Owner A confirms: the older is retired as replaced', msg(r));
  r = await post('/inventory/snapshots', S.ownerA, { businessId: A.id });
  const s3 = r.data;
  const p3 = await readAll(s3.snapshot_id, KA);
  const m3 = Object.fromEntries(p3.members.map((m) => [m.rem0te_endpoint_id, m]));
  check(recompute(p3.members).eligible === 103 && recompute(p3.members).digest === s3.digest, 'after re-imaging: still 103, digest verified', `${recompute(p3.members).eligible}`);
  check(m3[e1.id]?.inventory_state === 'retired' && m3[e1.id]?.retired_reason === 'replaced' && m3[e1.id]?.replaced_by === e2.id, 'the old one: retired, replaced, replaced_by the new one', J(m3[e1.id]));
  check(J(m3[e2.id]?.replaces) === J([e1.id]) && m3[e2.id]?.inventory_state === 'active', 'the new one: active, replaces the old one', J(m3[e2.id]));
  check(s3.changes.added === 1 && J(s3.changes.added_ids) === J([e2.id]) && s3.changes.retired === 1 && J(s3.changes.retired_ids) === J([e1.id]),
    'count history: added 1 (the new), retired 1 (the old)', J(s3.changes).slice(0, 300));

  section('3. A retired device stays listed with its reason; 4. offline and stale are distinct');
  const gone = p3.members.filter((m) => m.retired_reason === 'decommissioned');
  check(gone.length === 1 && gone[0].inventory_state === 'retired' && gone[0].retired_at, 'the decommissioned device is a member: retired, its reason and date', J(gone));
  check(s3.totals.offline === 3 && s3.totals.stale === 2, 'offline 3 and stale 2, counted apart', J(s3.totals));
  const offl = p3.members.filter((m) => m.inventory_state === 'offline'), stl = p3.members.filter((m) => m.inventory_state === 'stale');
  check(offl.every((m) => m.connectivity === 'offline') && stl.every((m) => m.connectivity !== 'offline') && stl.length === 2,
    'stale devices RustDesk still reaches are stale, not active; the switched-off ones are offline, not stale');
  check(p3.members.filter((m) => m.inventory_state === 'pending').length === 1, 'the pending device is pending');

  section('5. Replay does not change the result');
  await prisma.endpoint.updateMany({ where: { customerId: A.id, name: { in: Array.from({ length: 10 }, (_, i) => `${TAG}-ws-${80 + i}`) } }, data: { status: 'ARCHIVED', retiredReason: 'decommissioned' } });
  await prisma.endpoint.updateMany({ where: { customerId: A.id, name: { startsWith: `${TAG}-srv` } }, data: { isOnline: false, lastSeenAt: new Date(Date.now() - 30 * DAY) } });
  const p1again = await readAll(s1.snapshot_id, KA, 100);
  check(J(p1again.members) === J(p1.members) && recompute(p1again.members).digest === s1.digest, 'after the devices changed, snapshot 1 read again (other page size): the same members, the same digest');
  r = await get(`/inventory/snapshots/${s1.snapshot_id}/verify`, S.ownerA);
  check(r.status === 200 && r.data?.digestMatches && r.data?.countsMatch && r.data?.totalsMatch && r.data?.memberCountMatches, 'the console\'s verify re-hashes and re-counts the stored members: all match', msg(r));
  let refused = 0;
  for (const q of [
    () => prisma.$executeRawUnsafe(`UPDATE "InventorySnapshot" SET "digest" = repeat('0', 64) WHERE "id" = '${s1.snapshot_id}'`),
    () => prisma.$executeRawUnsafe(`UPDATE "InventorySnapshotMember" SET "inventoryState" = 'stale' WHERE "snapshotId" = '${s1.snapshot_id}'`),
    () => prisma.$executeRawUnsafe(`DELETE FROM "InventorySnapshot" WHERE "id" = '${s1.snapshot_id}'`),
    () => prisma.$executeRawUnsafe(`DELETE FROM "InventorySnapshotMember" WHERE "snapshotId" = '${s1.snapshot_id}'`),
    () => prisma.$executeRawUnsafe('TRUNCATE "InventorySnapshotMember"'),
    () => prisma.$transaction(async (tx) => { await tx.$queryRaw`SELECT set_config('rem0te.security_prune', 'on', true)`; await tx.$executeRawUnsafe(`DELETE FROM "InventorySnapshot" WHERE "id" = '${s1.snapshot_id}'`); }),
  ]) { try { await q(); } catch { refused++; } }
  const still = await prisma.inventorySnapshotMember.count({ where: { snapshotId: s1.snapshot_id } });
  check(refused === 6 && still === 112, 'the database refuses changing a snapshot or a member, deleting either, truncating, and the prune\'s flag on a recent one', `${refused}/6 refused, ${still} members`);
  const bDevice = await prisma.endpoint.findFirst({ where: { customerId: B.id } });
  let crossRefused = false;
  try { await prisma.inventorySnapshotMember.create({ data: { snapshotId: s3.snapshot_id, ord: 999, endpointId: bDevice.id, platform: 'windows', deviceClass: 'workstation', agentType: 'signed', enrolment: 'none', connectivity: 'online', inventoryState: 'active', exclusion: 'none', serialPresent: false } }); } catch { crossRefused = true; }
  check(crossRefused, 'the database refuses a member of A\'s snapshot that is a device of B');

  section('6. Customer A cannot read Customer B');
  r = await post('/inventory/snapshots', S.ownerB, { businessId: B.id });
  const sB = r.data;
  check(r.status === 201 && sB?.member_count === 7, 'Owner B takes B\'s snapshot (7 members)', msg(r));
  r = await get(`/pub/v1/inventory/snapshots/${sB.snapshot_id}`, KA);
  check(r.status === 404, 'A\'s key reading B\'s snapshot: 404', msg(r));
  r = await get(`/pub/v1/inventory/snapshots/${s1.snapshot_id}`, KB);
  check(r.status === 404, 'B\'s key reading A\'s snapshot: 404', msg(r));
  r = await get('/pub/v1/inventory/snapshots', KA);
  const listA = r.data?.items ?? [];
  check(r.status === 200 && listA.length === 3 && listA.every((x) => x.customer_id === A.id) && listA[0].snapshot_id === s3.snapshot_id, 'A\'s key lists A\'s three snapshots only, newest first', msg(r));
  r = await get('/pub/v1/inventory/snapshots?limit=2', KA);
  const pg2 = await get(`/pub/v1/inventory/snapshots?limit=2&cursor=${r.data?.nextCursor}`, KA);
  check(r.data?.items?.length === 2 && r.data?.nextCursor && pg2.data?.items?.length === 1 && pg2.data?.nextCursor === null && pg2.data.items[0].snapshot_id === s1.snapshot_id, 'paged by cursor: 2, then 1', msg(pg2));
  r = await get(`/pub/v1/inventory/snapshots?cursor=${sB.snapshot_id}`, KA);
  check(r.status === 400 && r.body?.code === 'BAD_CURSOR', 'B\'s snapshot as A\'s cursor: 400', msg(r));
  r = await get(`/pub/v1/inventory/snapshots?from=${encodeURIComponent(new Date(Date.now() + DAY).toISOString())}`, KA);
  check(r.status === 200 && r.data?.items?.length === 0, 'from tomorrow: none');
  r = await get('/pub/v1/inventory/snapshots?businessId=' + B.id, KA);
  check(r.status === 400 && r.body?.code === 'UNKNOWN_PARAMETER', 'a key cannot name another business (businessId is not a parameter: 400)', msg(r));
  r = await get('/pub/v1/inventory/snapshots?from=yesterday', KA);
  check(r.status === 400 && r.body?.code === 'BAD_PARAMETER', 'a bad time: 400', msg(r));
  r = await get('/pub/v1/inventory/snapshots', KA_NOREAD);
  check(r.status === 401 && /computers:read/.test(r.body?.message ?? ''), 'a key without computers:read is refused (the key guard\'s 401, naming the scope)', msg(r));
  r = await get(`/inventory/snapshots/${s1.snapshot_id}`, S.ownerB);
  check(r.status === 404, 'Owner B reading A\'s snapshot in the console: 404', msg(r));
  r = await get(`/inventory/snapshots?businessId=${A.id}`, S.ownerB);
  check(r.status === 404, 'Owner B listing A\'s: 404', msg(r));
  r = await post('/inventory/snapshots', S.ownerB, { businessId: A.id });
  check(r.status === 404, 'Owner B taking A\'s: 404', msg(r));
  r = await get(`/inventory/snapshots/${s1.snapshot_id}`, S.viewA);
  check(r.status === 403 && r.body?.code === 'WHOLE_CUSTOMER_REQUIRED', 'a Business User of A (sees only some devices): 403', msg(r));
  r = await post('/inventory/snapshots', S.viewA, { businessId: A.id });
  check(r.status === 403, '…and cannot take one', msg(r));
  r = await get(`/inventory/snapshots?businessId=${A.id}`, S.admin);
  check(r.status === 200 && r.data?.items?.length === 3, 'a Platform Admin lists A\'s', msg(r));
  r = await get('/inventory/snapshots', S.admin);
  check(r.status === 400 && r.body?.code === 'BUSINESS_REQUIRED', '…naming a business (400 without one)', msg(r));
  r = await get(`/inventory/snapshots/${s1.snapshot_id}?limit=10`, S.ownerA);
  check(r.status === 200 && r.data?.members?.length === 10 && r.data?.snapshot?.digest === s1.digest, 'Owner A reads it in the console, paged', msg(r));

  section('CSV export: every member, audited, no hostname');
  r = await get(`/inventory/snapshots/${s3.snapshot_id}/members.csv`, S.ownerA);
  const lines = typeof r.body === 'string' ? r.body.trim().split('\r\n') : [];
  const ex = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'inventory-snapshot', actorId: ownerA.id }, orderBy: { createdAt: 'desc' } });
  check(r.status === 200 && lines.length === 1 + s3.member_count && /^"rem0te_endpoint_id","site_id"/.test(lines[0]) && r.headers.get('x-rows') === String(s3.member_count), 'the CSV has a header and every member', `${r.status} ${lines.length}`);
  check(ex?.metadata?.snapshotId === s3.snapshot_id && ex?.metadata?.rows === s3.member_count && ex.customerId === A.id, 'audited REPORT_EXPORTED with the snapshot and row count', J(ex?.metadata));
  check(!r.text.toLowerCase().includes(TAG.toLowerCase()), 'no device name or hostname in it');
  r = await get(`/inventory/snapshots/${s3.snapshot_id}/members.csv`, S.ownerB);
  check(r.status === 404, 'Owner B exporting A\'s: 404', msg(r));

  section('GET /pub/v1/computers paged by id: every device once while heartbeats move them');
  const seen = []; let cursor = '', pages = 0, asOf = null;
  for (let i = 0; i < 50; i++) {
    r = await get(`/pub/v1/computers?limit=20&cursor=${encodeURIComponent(cursor)}`, KA);
    if (r.status !== 200) break;
    asOf ??= r.data.asOf;
    pages++;
    seen.push(...r.data.endpoints.map((e) => e.id));
    // Heartbeats between pages: the old paging (by last change) would move these.
    await prisma.endpoint.updateMany({ where: { customerId: A.id, id: { in: idsA.slice(i * 7, i * 7 + 7) } }, data: { updatedAt: new Date() } });
    if (!r.data.nextCursor) break;
    cursor = r.data.nextCursor;
  }
  const allA = await prisma.endpoint.count({ where: { customerId: A.id } });
  check(r.status === 200 && seen.length === allA && new Set(seen).size === allA && seen.every((x, i) => i === 0 || seen[i - 1] < x), `${pages} pages: each of A's ${allA} devices exactly once, in id order`, `${seen.length} seen, ${new Set(seen).size} distinct, ${msg(r).slice(0, 120)}`);
  check(r.data && 'nextCursor' in r.data && 'asOf' in r.data && !('pages' in r.data), 'the cursor answer: endpoints, nextCursor, limit, asOf');
  r = await get('/pub/v1/computers?limit=200&cursor=', KA);
  check(r.status === 200 && r.data.endpoints.every((e) => !('inventoryState' in e) && !('retiredReason' in e) && !('billingExclusion' in e) && !('replacedById' in e) && !('permanentPassword' in (e.rustdeskNode ?? {}))),
    'rows leave the inventory facts out (§286, §290), as the page paging does', J(Object.keys(r.data?.endpoints?.[0] ?? {})));
  const touch = idsA.slice(-2);
  await sleep(50);
  const since = new Date().toISOString();
  await sleep(20);
  await prisma.endpoint.updateMany({ where: { id: { in: touch } }, data: { updatedAt: new Date() } });
  r = await get(`/pub/v1/computers?updated_since=${encodeURIComponent(since)}`, KA);
  check(r.status === 200 && J(r.data.endpoints.map((e) => e.id).sort()) === J([...touch].sort()), 'updated_since: only the two devices changed since then', msg(r));
  r = await get(`/pub/v1/computers?updated_since=${encodeURIComponent(asOf)}&limit=200`, KA);
  check(r.status === 200 && r.data.endpoints.length >= 2 && r.data.endpoints.every((e) => e.customerId === A.id), 'asOf of the first page as the next sweep\'s updated_since: the changes since, A\'s only', msg(r));
  r = await get('/pub/v1/computers?page=2&cursor=', KA);
  check(r.status === 400, 'page with cursor: 400', msg(r));
  r = await get('/pub/v1/computers?cursor=../../x', KA);
  check(r.status === 400 && r.body?.code === 'BAD_CURSOR', 'a malformed cursor: 400 BAD_CURSOR', msg(r));
  r = await get('/pub/v1/computers?updated_since=2026-02-30T00:00:00Z', KA);
  check(r.status === 400 && r.body?.code === 'BAD_UPDATED_SINCE', 'a date that does not exist: 400 BAD_UPDATED_SINCE', msg(r));
  r = await get('/pub/v1/computers?limit=500', KB);
  check(r.status === 200 && Array.isArray(r.data?.endpoints) && typeof r.data.pages === 'number' && r.data.endpoints.every((e) => e.customerId === B.id), 'without cursor: the old page paging, unchanged, B\'s key sees B only', msg(r));
  r = await get('/pub/v1/computers?cursor=&limit=200', KB);
  check(r.status === 200 && r.data.endpoints.length === 7 && r.data.endpoints.every((e) => e.customerId === B.id), 'B\'s key paging by id: B\'s 7 only', msg(r));

  section('The daily snapshot: a step of the monitoring sweep, once per business per UTC day');
  await stopApi();
  // run-e2e.sh exports INVENTORY_SNAPSHOT_SWEEP=off for every other suite; this API turns the step on.
  startApi({ MONITOR_SWEEP: 'on', MONITOR_SWEEP_SECONDS: '2', MONITOR_OFFLINE_HOLD_SECONDS: '3600', NETWORK_MONITOR_SWEEP: 'off', INVENTORY_SNAPSHOT_SWEEP: 'on' });
  await waitUp();
  const today = new Date(new Date().toISOString().slice(0, 10) + 'T00:00:00.000Z');
  for (let i = 0; i < 60; i++) {
    if ((await prisma.inventorySnapshot.count({ where: { customerId: { in: [A.id, B.id] }, trigger: 'daily' } })) >= 2) break;
    await sleep(1000);
  }
  await sleep(6000); // several more ticks: still one each
  const daily = await prisma.inventorySnapshot.findMany({ where: { customerId: { in: [A.id, B.id] }, trigger: 'daily' } });
  check(daily.length === 2 && daily.every((d) => d.day?.getTime() === today.getTime() && d.takenById === null), 'one daily snapshot each for A and B, for today (UTC), by nobody, after several ticks', J(daily.map((d) => [d.customerId === A.id ? 'A' : 'B', d.day])));
  const dA = daily.find((d) => d.customerId === A.id);
  check(dA?.previousId === s3.snapshot_id || dA?.previousId === (await prisma.inventorySnapshot.findFirst({ where: { customerId: A.id, trigger: 'on_demand' }, orderBy: { takenAt: 'desc' } }))?.id, 'A\'s daily measures its changes from A\'s newest snapshot', J(dA?.changes)?.slice(0, 200));
  const pd = await readAll(dA.id, KA, 200);
  check(recompute(pd.members).digest === dA.digest && recompute(pd.members).eligible === 83, 'the daily one verifies too (83 eligible now: 10 workstations retired, 10 servers stale)', `${recompute(pd.members).eligible}`);
  check(dA.changes.retired === 10 && dA.changes.moved === 20, '…and its changes say 10 retired and 20 moved since', J({ r: dA.changes.retired, m: dA.changes.moved }));
  let dup = false;
  try { await prisma.inventorySnapshot.create({ data: { customerId: A.id, takenAt: new Date(), day: today, trigger: 'daily', ruleVersion: 1, staleAfterDays: 14, memberCount: 0, counts: [], totals: {}, digest: '0'.repeat(64), changes: {} } }); } catch { dup = true; }
  check(dup, 'a second daily snapshot for the same business and day is refused by the database');
  await stopApi();
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    const eps = (await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((e) => e.id);
    await prisma.apiKey.deleteMany({ where: { id: { in: created.keys } } });
    await prisma.deviceDuplicateSuggestion.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.updateMany({ where: { id: { in: eps } }, data: { replacedById: null } }).catch(() => {});
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    // The customers' snapshots go with them (0232's guard allows exactly this).
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    const left = await prisma.inventorySnapshot.count({ where: { customerId: { in: ids } } });
    check(left === 0, 'cleanup: deleting the businesses took their snapshots with them (the guard\'s one exception)', `${left} left`);
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => {});
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { fail++; failures.push(`cleanup: ${e.message}`); console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all()
  .catch((e) => { fail++; failures.push(`fatal: ${e.stack ?? e.message}`); console.error(e); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 4000 characters)\n${api.log.slice(-4000)}`); process.exit(1); }
    process.exit(0);
  });
