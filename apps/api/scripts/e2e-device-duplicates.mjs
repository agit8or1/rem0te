#!/usr/bin/env node
/**
 * End-to-end proof of 0.283 (§290; dm.reenrol-lineage, dm.duplicate-detection):
 * re-enrolment lineage and suggested duplicate computers.
 *
 *   - re-imaging: a machine enrolled with one token, then re-installed and
 *     enrolled with a NEW token, is a second computer; the sweep suggests the
 *     pair (same customer, same serial), and confirming retires the older as
 *     replaced and links it to the newer, so it is not a second counted
 *     device; both audit rows are written and the retired one stays listable
 *     and traceable with its replacement link;
 *   - re-enrolling the SAME computer (a token minted for it) keeps its id and
 *     records "agent reenrolled" in its change history, with no new computer;
 *   - the same serial in another customer is never suggested, and the
 *     database refuses a suggestion that crosses customers;
 *   - a dismissed suggestion stays dismissed (the sweep never reopens it and
 *     the database refuses changing its state); confirming it is a 409;
 *   - placeholders never pair; a stale match is refused with nothing changed;
 *     two confirmations racing: exactly one wins;
 *   - scope: another business's suggestion is a 404, a view-only user cannot
 *     decide (403), a Business User sees only suggestions whose two computers
 *     they can see; the scan is a Platform Admin's;
 *   - nothing is deleted: every computer the suite made still exists.
 *   - 0.291 (§297): the Entra device id and the MDM enrolment id read on the
 *     device are bases too, inside one customer only (another customer's same
 *     id is never suggested); a pair matching several ways is ONE suggestion
 *     on the strongest basis, and the database refuses a second; a dismissed
 *     pair is not suggested again on another basis; the all-zero GUID never
 *     pairs; a confirmation re-checks the identifier; restoring a computer
 *     retired as replaced reopens its confirmed suggestion (audited
 *     DEVICE_DUPLICATE_REOPENED, nothing merged or moved, the newer computer
 *     untouched) and a person decides again.
 *
 * The inventory serial is written to EndpointInventory directly (the agent's
 * inventory report path is proved by e2e-monitoring and e2e-add-device); the
 * claims, the scan, the decisions and every read go through the API.
 *
 * Self-starting: its own API from dist/ on DUP_API_PORT (5291, 5292 reserved)
 * with every sweep off (MONITOR_SWEEP=off), against DATABASE_URL, which must
 * name a scratch/test database. Fixtures are namespaced and removed at the end.
 *
 * Run:  DATABASE_URL=…/rem0te_scratch node scripts/e2e-device-duplicates.mjs
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath, URLSearchParams } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.DUP_API_PORT ?? 5291);
if ([3000, 3001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}: that is a production port.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'device-duplicates-e2e-password-1';
const TAG = `DD${sfx}`;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const AGENT_VERSION = '0.198.2';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ipN = 0;
const blk = randomBytes(2).readUInt16BE(0);
const ip = () => { const n = blk + ipN++; return `10.${(n >> 16) & 255 || 7}.${(n >> 8) & 255}.${(n & 255) || 1}`; };

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  HBBS_PRESENCE_HOST: '127.0.0.2', MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', STALE_SWEEP: 'off',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function call(method, p, s, body) {
  const h = { 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
const get = (p, s) => call('GET', p, s);
const post = (p, s, body = {}) => call('POST', p, s, body);
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${mm[1]}` };
}
const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)])).toString();
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 300)}`;
const rid = () => String(100000000 + ((Math.random() * 899999999) | 0));

const created = { businesses: [], users: [], endpoints: new Set() };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Business A and Business B, owners, a view-only user and a Platform Admin');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `dd-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'DD', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), viewA = await mkUser('view-a');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: viewA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view'] } });

  startApi();
  await waitUp();
  const S = { admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), viewA: await login(viewA.email) };

  // A claim token as an operator mints one (stored hashed); bound to a computer when given.
  const token = async (biz, endpointId = null) => {
    const t = randomBytes(16).toString('hex');
    await prisma.deviceClaimToken.create({ data: { tenantId: tenant.id, customerId: biz.id, customerName: biz.name, endpointId, token: sha(t), accessMode: 'COMPANY_WIDE', assignedUserIds: [], expiresAt: new Date(Date.now() + 3_600_000) } });
    return t;
  };
  const claim = (t, dev) => post('/enrollment/claim', null, { token: t, rustdeskId: dev.rid, hostname: dev.host, platform: 'Windows', osVersion: '10.0.22631', agentSecret: dev.secret, agentVersion: AGENT_VERSION });
  const serial = async (endpointId, s) => prisma.endpointInventory.upsert({ where: { endpointId }, create: { endpointId, serialNumber: s, collectedAt: new Date() }, update: { serialNumber: s } });
  const mkEp = async (biz, name, ser, ageDays = 0) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: biz.id, name: `${TAG}-${name}`, hostname: `${TAG}-${name}`.toLowerCase(), platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), createdAt: new Date(Date.now() - ageDays * 86_400_000) } });
    created.endpoints.add(e.id);
    if (ser !== undefined) await serial(e.id, ser);
    return e;
  };
  const ident = async (endpointId, o) => prisma.endpointInventory.upsert({ where: { endpointId }, create: { endpointId, collectedAt: new Date(), identityReadAt: new Date(), ...o }, update: { identityReadAt: new Date(), ...o } });
  const scan = () => post('/admin/device-duplicates/scan', S.admin);
  const sugg = (where) => prisma.deviceDuplicateSuggestion.findMany({ where });
  const listCount = async (s, params) => {
    const r = await get(`/endpoints/list?${qs({ pageSize: 200, search: TAG, ...params })}`, s);
    return { r, ids: (r.data?.rows ?? []).map((x) => x.id) };
  };

  section('Re-imaging: enrolled with one token, re-installed and enrolled with a new token');
  const SER = `SN${sfx.toUpperCase()}RE1`;
  const dev1 = { rid: rid(), secret: randomBytes(24).toString('hex'), host: `${TAG}-WS01`.toLowerCase() };
  let r = await claim(await token(A), dev1);
  const e1 = r.data?.endpoint;
  check(r.status === 200 && e1?.id && e1.customerId === A.id, 'the first install enrols a computer in A', msg(r));
  if (e1?.id) created.endpoints.add(e1.id);
  await serial(e1.id, SER);
  await prisma.endpoint.update({ where: { id: e1.id }, data: { createdAt: new Date(Date.now() - 400 * 86_400_000) } });
  const dev2 = { rid: rid(), secret: randomBytes(24).toString('hex'), host: dev1.host };
  r = await claim(await token(A), dev2);
  const e2 = r.data?.endpoint;
  check(r.status === 200 && e2?.id && e2.id !== e1.id, 're-imaged (new RustDesk ID, new secret) with a new token: a second computer, as before this release', msg(r));
  if (e2?.id) created.endpoints.add(e2.id);
  await serial(e2.id, ` ${SER.toLowerCase()} `);
  let c = await listCount(S.ownerA, {});
  check(c.ids.includes(e1.id) && c.ids.includes(e2.id), 'before anyone decides, both are listed (and both count)', `${c.ids.length} rows`);

  r = await scan();
  check(r.status === 200 && r.data?.created >= 1 && r.data?.pairs >= 1, 'the scan (a Platform Admin\'s) finds the pair', msg(r));
  let rows = await sugg({ olderEndpointId: e1.id, newerEndpointId: e2.id });
  const s1 = rows[0];
  check(rows.length === 1 && s1.state === 'open' && s1.customerId === A.id && s1.basis === 'serial' && s1.matchKey === SER,
    'one open suggestion: older = the first install, newer = the re-image, serial cleaned the warranty way (case and spaces ignored)', JSON.stringify(rows));
  r = await scan();
  check(r.status === 200 && (await sugg({ olderEndpointId: e1.id })).length === 1, 'scanning again writes nothing new', msg(r));
  r = await post('/admin/device-duplicates/scan', S.ownerA);
  check(r.status === 403, 'a Business Owner cannot run the scan (403)', msg(r));
  const unchangedE1 = await prisma.endpoint.findUnique({ where: { id: e1.id } });
  check(unchangedE1.status === 'ACTIVE' && unchangedE1.replacedById === null, 'a suggestion changes neither computer', JSON.stringify({ s: unchangedE1.status }));

  r = await get('/device-duplicates', S.ownerA);
  check(r.status === 200 && r.data?.suggestions?.some((x) => x.id === s1.id && x.older.id === e1.id && x.newer.id === e2.id && x.state === 'open'), 'Owner A\'s review list has it', msg(r));
  r = await get(`/endpoints/${e2.id}/duplicates`, S.ownerA);
  check(r.status === 200 && r.data?.open?.length === 1 && r.data.open[0].older.id === e1.id, 'the newer computer\'s page: "Possible duplicate of" the older', msg(r));
  r = await get(`/endpoints/${e1.id}/duplicates`, S.ownerA);
  check(r.status === 200 && r.data?.open?.[0]?.newer?.id === e2.id, '…and the older one\'s page names the newer', msg(r));

  section('Scope: another business, a view-only user');
  r = await get('/device-duplicates', S.ownerB);
  check(r.status === 200 && !(r.data?.suggestions ?? []).some((x) => x.id === s1.id), 'Owner B\'s review list: nothing of A', msg(r));
  r = await get(`/device-duplicates?businessId=${A.id}`, S.ownerB);
  check(r.status === 403 || (r.status === 200 && !(r.data?.suggestions ?? []).some((x) => x.id === s1.id)), 'Owner B naming A\'s business: refused or empty', msg(r));
  r = await post(`/device-duplicates/${s1.id}/confirm`, S.ownerB);
  check(r.status === 404, 'Owner B confirming A\'s suggestion: 404', msg(r));
  r = await post(`/device-duplicates/${s1.id}/dismiss`, S.ownerB);
  check(r.status === 404, 'Owner B dismissing it: 404', msg(r));
  r = await get(`/endpoints/${e1.id}/duplicates`, S.ownerB);
  check(r.status === 404, 'Owner B reading A\'s computer\'s duplicates: 404', msg(r));
  r = await post(`/device-duplicates/${s1.id}/confirm`, S.viewA);
  check(r.status === 403, 'a view-only user of A cannot confirm (403)', msg(r));
  r = await post(`/device-duplicates/${s1.id}/dismiss`, S.viewA);
  check(r.status === 403, '…nor dismiss (403)', msg(r));
  r = await get('/device-duplicates', S.viewA);
  check(r.status === 200 && r.data?.suggestions?.some((x) => x.id === s1.id), 'the view-only user sees it (both computers are company-wide)', msg(r));
  await prisma.endpoint.update({ where: { id: e2.id }, data: { accessMode: 'ASSIGNED_USERS' } });
  r = await get('/device-duplicates', S.viewA);
  const hidden = r.status === 200 && !(r.data?.suggestions ?? []).some((x) => x.id === s1.id);
  r = await get(`/endpoints/${e1.id}/duplicates`, S.viewA);
  check(hidden && r.status === 200 && (r.data?.open ?? []).length === 0, 'with one of the two computers not granted to them: not in their list, not on the other\'s page', msg(r));
  await prisma.endpoint.update({ where: { id: e2.id }, data: { accessMode: 'COMPANY_WIDE' } });

  section('Confirming: the older retired as replaced, linked, audited, no longer counted');
  r = await post(`/device-duplicates/${s1.id}/confirm`, S.ownerA);
  const old1 = await prisma.endpoint.findUnique({ where: { id: e1.id } });
  const new1 = await prisma.endpoint.findUnique({ where: { id: e2.id } });
  const s1b = await prisma.deviceDuplicateSuggestion.findUnique({ where: { id: s1.id } });
  check(r.status === 200 && r.data?.retiredEndpointId === e1.id && r.data?.replacedById === e2.id, 'confirmed', msg(r));
  check(old1.status === 'ARCHIVED' && old1.retiredReason === 'replaced' && old1.retiredAt && old1.replacedById === e2.id, 'the older: archived, retired as replaced, with the time and the link to the newer', JSON.stringify({ s: old1.status, r: old1.retiredReason, l: old1.replacedById }));
  check(new1.status === 'ACTIVE' && new1.replacedById === null, 'the newer is untouched', JSON.stringify({ s: new1.status }));
  check(s1b.state === 'confirmed' && s1b.decidedById === ownerA.id && s1b.decidedAt, 'the suggestion: confirmed, by whom and when', JSON.stringify(s1b));
  const auC = await prisma.activityLog.findFirst({ where: { action: 'DEVICE_DUPLICATE_CONFIRMED', resourceId: e1.id } });
  const auA = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_ARCHIVED', resourceId: e1.id }, orderBy: { createdAt: 'desc' } });
  check(auC?.actorId === ownerA.id && auC?.metadata?.suggestionId === s1.id && auC?.metadata?.newerEndpointId === e2.id && auC?.customerId === A.id, 'audited: DEVICE_DUPLICATE_CONFIRMED with the suggestion and both computers', JSON.stringify(auC?.metadata));
  check(auA?.metadata?.reason === 'replaced' && auA?.metadata?.replacedById === e2.id, '…and ENDPOINT_ARCHIVED with the reason replaced and the link', JSON.stringify(auA?.metadata));
  const chg = await prisma.endpointChange.findMany({ where: { endpointId: { in: [e1.id, e2.id] }, category: 'agent' } });
  check(chg.some((x) => x.endpointId === e1.id && x.change === 'replaced') && chg.some((x) => x.endpointId === e2.id && x.change === 'replaces'), 'both computers\' change history records it', JSON.stringify(chg.map((x) => [x.change, x.subject])));
  c = await listCount(S.ownerA, {});
  check(!c.ids.includes(e1.id) && c.ids.includes(e2.id), 'the device list counts one computer for the machine, not two', `${c.ids.length} rows`);
  c = await listCount(S.ownerA, { inventory: 'active' });
  check(!c.ids.includes(e1.id), 'the inventory state "active" does not include the replaced one', `${c.ids.length}`);
  c = await listCount(S.ownerA, { inventory: 'retired' });
  const retRow = (c.r.data?.rows ?? []).find((x) => x.id === e1.id);
  check(retRow?.inventory?.state === 'retired' && retRow?.inventory?.retiredReason === 'replaced', 'it stays listable as retired, reason replaced', JSON.stringify(retRow?.inventory));
  r = await get(`/endpoints/${e1.id}`, S.ownerA);
  check(r.status === 200 && r.data?.inventoryState === 'retired' && r.data?.retiredReason === 'replaced' && !('replacedById' in (r.data ?? {})), 'its page: retired, replaced; the full-row read leaves the link field out', msg(r));
  r = await get(`/endpoints/${e1.id}/duplicates`, S.ownerA);
  check(r.status === 200 && r.data?.replacedBy?.id === e2.id && r.data?.open?.length === 0 && r.data?.decided?.[0]?.state === 'confirmed', 'traceable: the retired computer says it was replaced by the newer', msg(r));
  r = await get(`/endpoints/${e2.id}/duplicates`, S.ownerA);
  check(r.status === 200 && r.data?.replaces?.some((x) => x.id === e1.id), '…and the newer says it replaces the older', msg(r));
  r = await post(`/device-duplicates/${s1.id}/confirm`, S.ownerA);
  check(r.status === 409, 'confirming it again: 409, nothing changes', msg(r));
  r = await scan();
  check((await sugg({ OR: [{ olderEndpointId: e1.id }, { newerEndpointId: e1.id }] })).length === 1 && (await prisma.deviceDuplicateSuggestion.findUnique({ where: { id: s1.id } })).state === 'confirmed', 'the next scan suggests nothing new and leaves the confirmation as it is', msg(r));
  const fromPub = await prisma.endpoint.findMany({ where: { id: { in: [e1.id, e2.id] } } });
  check(fromPub.length === 2, 'nothing was deleted');

  section('Re-enrolling the SAME computer: the same id, and the change recorded');
  const before2 = await prisma.endpoint.count({ where: { customerId: A.id } });
  const dev2b = { ...dev2, secret: randomBytes(24).toString('hex') };
  r = await claim(await token(A, e2.id), dev2b);
  check(r.status === 200 && r.data?.endpoint?.id === e2.id, 'a token minted for the computer re-enrols it with its id', msg(r));
  check(await prisma.endpoint.count({ where: { customerId: A.id } }) === before2, 'no new computer', '');
  let re = await prisma.endpointChange.findFirst({ where: { endpointId: e2.id, category: 'agent', change: 'reenrolled' }, orderBy: { detectedAt: 'desc' } });
  check(re && /new device secret/.test(re.subject) && !re.subject.includes(dev2b.secret) && !String(re.before ?? '').includes(dev2.rid), 'its change history: agent reenrolled, with a new device secret (said in words; no secret or ID written)', JSON.stringify(re));
  const auR = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_CLAIMED', resourceId: e2.id }, orderBy: { createdAt: 'desc' } });
  check(auR?.metadata?.reenrolled === true, 'the claim\'s audit row says reenrolled', JSON.stringify(auR?.metadata));
  r = await claim(await token(A, e2.id), dev2b);
  re = await prisma.endpointChange.findFirst({ where: { endpointId: e2.id, category: 'agent', change: 'reenrolled' }, orderBy: { detectedAt: 'desc' } });
  check(r.status === 200 && r.data?.endpoint?.id === e2.id && /same device secret/.test(re?.subject ?? ''), 'again with the same secret: the same id, "with the same device secret"', JSON.stringify(re?.subject));
  const devNew = { rid: rid(), secret: randomBytes(24).toString('hex'), host: dev1.host };
  r = await claim(await token(A, e2.id), devNew);
  re = await prisma.endpointChange.findFirst({ where: { endpointId: e2.id, category: 'agent', change: 'reenrolled' }, orderBy: { detectedAt: 'desc' } });
  check(r.status === 200 && r.data?.endpoint?.id === e2.id && /new device name/.test(re?.subject ?? ''), 're-installed and enrolled with a token minted for it: still the same id, "under a new device name"', JSON.stringify(re?.subject));
  r = await get(`/monitoring/endpoints/${e2.id}`, S.ownerA);
  check(r.status === 200 && (r.data?.changes ?? []).some((x) => x.category === 'agent' && x.change === 'reenrolled'), 'the device page\'s change list (GET /monitoring/endpoints/:id) carries it', msg(r));

  section('The same serial in another customer is never suggested');
  const SER2 = `SN${sfx.toUpperCase()}XC2`;
  const a3 = await mkEp(A, 'XC-A', SER2, 10);
  const b3 = await mkEp(B, 'XC-B', SER2, 5);
  r = await scan();
  check(r.status === 200 && (await sugg({ OR: [{ olderEndpointId: { in: [a3.id, b3.id] } }, { newerEndpointId: { in: [a3.id, b3.id] } }] })).length === 0, 'A and B each with the same serial: no suggestion', msg(r));
  let refused = false;
  try { await prisma.deviceDuplicateSuggestion.create({ data: { customerId: A.id, olderEndpointId: a3.id, newerEndpointId: b3.id, matchKey: SER2 } }); } catch { refused = true; }
  check(refused, 'the database refuses a suggestion whose computers are not both in its customer (0230\'s trigger)');
  refused = false;
  try { await prisma.deviceDuplicateSuggestion.create({ data: { customerId: B.id, olderEndpointId: a3.id, newerEndpointId: b3.id, matchKey: SER2 } }); } catch { refused = true; }
  check(refused, '…whichever customer it names');
  const b4 = await mkEp(B, 'XC-B2', SER2, 1);
  await scan();
  rows = await sugg({ OR: [{ olderEndpointId: { in: [a3.id, b3.id, b4.id] } }, { newerEndpointId: { in: [a3.id, b3.id, b4.id] } }] });
  check(rows.length === 1 && rows[0].customerId === B.id && rows[0].olderEndpointId === b3.id && rows[0].newerEndpointId === b4.id, 'a second B computer with it: one suggestion, inside B only', JSON.stringify(rows.map((x) => [x.customerId === B.id ? 'B' : 'A', x.olderEndpointId === b3.id])));
  r = await get('/device-duplicates', S.ownerA);
  check(!(r.data?.suggestions ?? []).some((x) => [x.older.id, x.newer.id].includes(b3.id)), 'Owner A never sees it', msg(r));

  section('A dismissed suggestion stays dismissed');
  const SER3 = `SN${sfx.toUpperCase()}DS3`;
  const d1 = await mkEp(A, 'DS-1', SER3, 30), d2 = await mkEp(A, 'DS-2', SER3, 2);
  await scan();
  const sd = (await sugg({ olderEndpointId: d1.id, newerEndpointId: d2.id }))[0];
  check(sd?.state === 'open', 'suggested', JSON.stringify(sd));
  r = await post(`/device-duplicates/${sd.id}/dismiss`, S.ownerA);
  const sd2 = await prisma.deviceDuplicateSuggestion.findUnique({ where: { id: sd.id } });
  const auD = await prisma.activityLog.findFirst({ where: { action: 'DEVICE_DUPLICATE_DISMISSED', resourceId: d1.id } });
  check(r.status === 200 && sd2.state === 'dismissed' && sd2.decidedById === ownerA.id && auD?.metadata?.suggestionId === sd.id, 'dismissed, audited', msg(r));
  const d1b = await prisma.endpoint.findUnique({ where: { id: d1.id } }), d2b = await prisma.endpoint.findUnique({ where: { id: d2.id } });
  check(d1b.status === 'ACTIVE' && d2b.status === 'ACTIVE', 'both computers unchanged');
  await scan();
  rows = await sugg({ olderEndpointId: d1.id, newerEndpointId: d2.id });
  check(rows.length === 1 && rows[0].state === 'dismissed', 'the next scan leaves it dismissed and adds no row', JSON.stringify(rows.map((x) => x.state)));
  r = await post(`/device-duplicates/${sd.id}/confirm`, S.ownerA);
  check(r.status === 409 && (await prisma.endpoint.findUnique({ where: { id: d1.id } })).status === 'ACTIVE', 'confirming a dismissed suggestion: 409, nothing retired', msg(r));
  r = await post(`/device-duplicates/${sd.id}/dismiss`, S.ownerA);
  check(r.status === 409, 'dismissing it again: 409', msg(r));
  refused = false;
  try { await prisma.deviceDuplicateSuggestion.update({ where: { id: sd.id }, data: { state: 'open', decidedAt: null } }); } catch { refused = true; }
  check(refused, 'the database refuses reopening it (0230\'s trigger)');
  r = await get('/device-duplicates?state=dismissed', S.ownerA);
  check(r.status === 200 && r.data?.suggestions?.some((x) => x.id === sd.id && x.decidedBy), 'the review list shows it under Dismissed, with who', msg(r));
  r = await get('/device-duplicates?state=gone', S.ownerA);
  check(r.status === 400, 'an unknown state filter is a 400', msg(r));

  section('Placeholders, stale matches, a cleared match, two confirmations racing');
  const p1 = await mkEp(A, 'PH-1', 'To be filled by O.E.M.', 9), p2 = await mkEp(A, 'PH-2', 'To be filled by O.E.M.', 1);
  const z1 = await mkEp(A, 'ZZ-1', '0000000', 9), z2 = await mkEp(A, 'ZZ-2', '0000000', 1);
  await scan();
  check((await sugg({ OR: [{ olderEndpointId: { in: [p1.id, z1.id] } }, { newerEndpointId: { in: [p2.id, z2.id] } }] })).length === 0, 'firmware placeholders never pair');
  const SER4 = `SN${sfx.toUpperCase()}ST4`;
  const t1 = await mkEp(A, 'ST-1', SER4, 9), t2 = await mkEp(A, 'ST-2', SER4, 1);
  await scan();
  const st = (await sugg({ olderEndpointId: t1.id, newerEndpointId: t2.id }))[0];
  await serial(t2.id, `SN${sfx.toUpperCase()}OTHER`);
  r = await post(`/device-duplicates/${st.id}/confirm`, S.ownerA);
  check(r.status === 409 && r.body?.code === 'SUGGESTION_STALE' && (await prisma.endpoint.findUnique({ where: { id: t1.id } })).status === 'ACTIVE', 'the newer now reports another serial: 409 SUGGESTION_STALE, nothing retired', msg(r));
  await scan();
  check((await prisma.deviceDuplicateSuggestion.findUnique({ where: { id: st.id } })).state === 'cleared', 'the next scan clears it');
  await serial(t2.id, SER4);
  await scan();
  check((await prisma.deviceDuplicateSuggestion.findUnique({ where: { id: st.id } })).state === 'open', 'the match comes back: the same row reopens');
  const [ra, rb] = await Promise.all([post(`/device-duplicates/${st.id}/confirm`, S.ownerA), post(`/device-duplicates/${st.id}/confirm`, S.admin)]);
  const wins = [ra, rb].filter((x) => x.status === 200).length, lost = [ra, rb].filter((x) => x.status === 409).length;
  const t1b = await prisma.endpoint.findUnique({ where: { id: t1.id } });
  const confirms = await prisma.activityLog.count({ where: { action: 'DEVICE_DUPLICATE_CONFIRMED', resourceId: t1.id } });
  check(wins === 1 && lost === 1 && t1b.status === 'ARCHIVED' && t1b.replacedById === t2.id && confirms === 1, 'two confirmations at once: one wins, the other is a 409, one audit row', `${ra.status}/${rb.status} audits ${confirms}`);

  section('0.291 (§297): restoring a replaced computer clears its link and reopens its suggestion for a person');
  refused = false;
  try { await prisma.deviceDuplicateSuggestion.update({ where: { id: st.id }, data: { state: 'open', decidedAt: null, reopenedAt: new Date() } }); } catch { refused = true; }
  check(refused && (await prisma.deviceDuplicateSuggestion.findUnique({ where: { id: st.id } })).state === 'confirmed', 'while the older computer is retired, the database refuses reopening the confirmation (0237\'s trigger)');
  const t2before = await prisma.endpoint.findUnique({ where: { id: t2.id } });
  r = await call('PATCH', `/endpoints/${t1.id}/restore`, S.ownerA, {});
  const t1c = await prisma.endpoint.findUnique({ where: { id: t1.id } });
  check(r.status === 200 && t1c.status === 'ACTIVE' && t1c.replacedById === null && t1c.retiredReason === null, 'restored: active, no reason, no link (0230\'s trigger)', msg(r));
  const stR = await prisma.deviceDuplicateSuggestion.findUnique({ where: { id: st.id } });
  check(stR.state === 'open' && stR.decidedAt === null && stR.decidedById === null && stR.reopenedById === ownerA.id && stR.reopenedAt, 'the confirmed suggestion is open again, with who reopened it and when (never merged)', JSON.stringify(stR));
  const auRo = await prisma.activityLog.findFirst({ where: { action: 'DEVICE_DUPLICATE_REOPENED', resourceId: t1.id } });
  check(auRo?.actorId === ownerA.id && auRo?.metadata?.suggestionId === st.id && auRo?.metadata?.newerEndpointId === t2.id && auRo?.metadata?.reason === 'older_restored' && auRo?.metadata?.priorDecidedAt && auRo?.customerId === A.id,
    'audited: DEVICE_DUPLICATE_REOPENED with the suggestion, both computers and the earlier decision', JSON.stringify(auRo?.metadata));
  check(await prisma.activityLog.count({ where: { action: 'DEVICE_DUPLICATE_CONFIRMED', resourceId: t1.id } }) === 1, 'the earlier confirmation\'s audit row stays');
  const t2after = await prisma.endpoint.findUnique({ where: { id: t2.id } });
  check(t2after.status === t2before.status && t2after.customerId === t2before.customerId && t2after.name === t2before.name && t2after.replacedById === null, 'the newer computer is untouched: nothing moved or merged');
  r = await get(`/endpoints/${t2.id}/duplicates`, S.ownerA);
  check(r.status === 200 && r.data?.open?.some((x) => x.id === st.id && x.reopenedAt && x.reopenedBy), 'the device page shows it as a possible duplicate again, marked reopened', msg(r));
  await scan();
  check((await prisma.deviceDuplicateSuggestion.findUnique({ where: { id: st.id } })).state === 'open', 'the sweep keeps it open while the two still match');
  r = await post(`/device-duplicates/${st.id}/dismiss`, S.ownerA);
  check(r.status === 200 && (await prisma.deviceDuplicateSuggestion.findUnique({ where: { id: st.id } })).state === 'dismissed', 'a person decides again (here: not a duplicate), and that is final', msg(r));
  await prisma.endpoint.update({ where: { id: t2.id }, data: { replacedById: t1.id } }).catch(() => {});
  check((await prisma.endpoint.findUnique({ where: { id: t2.id } })).replacedById === null, 'a direct write cannot give an active computer a link (0230\'s trigger clears it; the CHECK backs it)');
  refused = false;
  try { await prisma.$executeRawUnsafe('ALTER TABLE "Endpoint" DISABLE TRIGGER endpoint_retirement_facts'); await prisma.endpoint.update({ where: { id: t2.id }, data: { replacedById: t1.id } }); } catch { refused = true; } finally { await prisma.$executeRawUnsafe('ALTER TABLE "Endpoint" ENABLE TRIGGER endpoint_retirement_facts').catch(() => {}); }
  check(refused, '…and with the trigger out of the way, the CHECK refuses it');

  section('0.291 (§297): the Entra device id and the MDM enrolment id, inside one customer');
  const G = () => [8, 4, 4, 4, 12].map((n) => randomBytes(8).toString('hex').slice(0, n)).join('-');
  const gE = G(), gM = G(), gX = G(), gB = G();
  const i1 = await mkEp(A, 'ID-1', null, 20), i2 = await mkEp(A, 'ID-2', null, 3);
  await ident(i1.id, { entraDeviceId: gE }); await ident(i2.id, { entraDeviceId: gE });
  const ib = await mkEp(B, 'ID-B', null, 4);
  await ident(ib.id, { entraDeviceId: gE });
  r = await scan();
  rows = await sugg({ OR: [{ olderEndpointId: { in: [i1.id, i2.id, ib.id] } }, { newerEndpointId: { in: [i1.id, i2.id, ib.id] } }] });
  check(r.status === 200 && rows.length === 1 && rows[0].basis === 'entra_device_id' && rows[0].matchKey === gE && rows[0].olderEndpointId === i1.id && rows[0].newerEndpointId === i2.id && rows[0].customerId === A.id,
    'the same Entra device id on two of A\'s computers: one suggestion on entra_device_id; B\'s computer with it is never paired', JSON.stringify(rows.map((x) => [x.basis, x.customerId === A.id ? 'A' : 'B'])));
  const sE = rows[0];
  r = await get(`/endpoints/${i2.id}/duplicates`, S.ownerA);
  check(r.status === 200 && r.data?.open?.[0]?.basis === 'entra_device_id', 'the device page names the basis', msg(r));
  r = await get('/device-duplicates', S.ownerB);
  check(!(r.data?.suggestions ?? []).some((x) => x.id === sE.id), 'Owner B never sees it', msg(r));
  const m1 = await mkEp(A, 'MD-1', null, 15), m2 = await mkEp(A, 'MD-2', null, 2);
  await ident(m1.id, { mdmEnrollmentId: gM }); await ident(m2.id, { mdmEnrollmentId: gM });
  const mb1 = await mkEp(B, 'MD-B', null, 2);
  await ident(mb1.id, { mdmEnrollmentId: gM });
  await scan();
  rows = await sugg({ OR: [{ olderEndpointId: { in: [m1.id, m2.id, mb1.id] } }, { newerEndpointId: { in: [m1.id, m2.id, mb1.id] } }] });
  check(rows.length === 1 && rows[0].basis === 'mdm_enrollment_id' && rows[0].matchKey === gM && rows[0].customerId === A.id, 'the same MDM enrolment id: one suggestion on mdm_enrollment_id, inside A only', JSON.stringify(rows.map((x) => x.basis)));
  const SER5 = `SN${sfx.toUpperCase()}MX5`;
  const x1 = await mkEp(A, 'MX-1', SER5, 12), x2 = await mkEp(A, 'MX-2', SER5, 1);
  await ident(x1.id, { entraDeviceId: gX, mdmEnrollmentId: G() }); await ident(x2.id, { entraDeviceId: gX });
  await scan();
  rows = await sugg({ olderEndpointId: x1.id, newerEndpointId: x2.id });
  check(rows.length === 1 && rows[0].basis === 'entra_device_id' && rows[0].state === 'open', 'matching on the serial AND the Entra id: ONE suggestion, on the stronger basis', JSON.stringify(rows.map((x) => x.basis)));
  refused = false;
  try { await prisma.deviceDuplicateSuggestion.create({ data: { customerId: A.id, olderEndpointId: x1.id, newerEndpointId: x2.id, basis: 'serial', matchKey: SER5 } }); } catch { refused = true; }
  check(refused, 'the database refuses a second open suggestion for the same pair on another basis (0237)');
  refused = false;
  try { await prisma.deviceDuplicateSuggestion.create({ data: { customerId: A.id, olderEndpointId: x1.id, newerEndpointId: m1.id, basis: 'hostname', matchKey: 'abcd' } }); } catch { refused = true; }
  check(refused, '…and any basis outside the closed list');
  await ident(d1.id, { entraDeviceId: gB }); await ident(d2.id, { entraDeviceId: gB });
  await scan();
  rows = await sugg({ olderEndpointId: d1.id, newerEndpointId: d2.id });
  check(rows.length === 1 && rows[0].state === 'dismissed', 'a pair a person dismissed is not suggested again when it also matches on an identifier', JSON.stringify(rows.map((x) => [x.basis, x.state])));
  const zz1 = await mkEp(A, 'ZG-1', null, 9), zz2 = await mkEp(A, 'ZG-2', null, 1);
  await ident(zz1.id, { entraDeviceId: '00000000-0000-0000-0000-000000000000', mdmEnrollmentId: '00000000-0000-0000-0000-000000000000' });
  await ident(zz2.id, { entraDeviceId: '00000000-0000-0000-0000-000000000000', mdmEnrollmentId: '00000000-0000-0000-0000-000000000000' });
  await scan();
  check((await sugg({ OR: [{ olderEndpointId: zz1.id }, { newerEndpointId: zz2.id }] })).length === 0, 'the all-zero GUID never pairs');
  await ident(i2.id, { entraDeviceId: G() });
  r = await post(`/device-duplicates/${sE.id}/confirm`, S.ownerA);
  check(r.status === 409 && r.body?.code === 'SUGGESTION_STALE' && (await prisma.endpoint.findUnique({ where: { id: i1.id } })).status === 'ACTIVE', 'the newer now reads another Entra id: confirming is 409 SUGGESTION_STALE, nothing retired', msg(r));
  await ident(i2.id, { entraDeviceId: gE });
  r = await post(`/device-duplicates/${sE.id}/confirm`, S.ownerA);
  const i1r = await prisma.endpoint.findUnique({ where: { id: i1.id } });
  check(r.status === 200 && i1r.status === 'ARCHIVED' && i1r.retiredReason === 'replaced' && i1r.replacedById === i2.id, 'the Entra id matching again: confirmed, the older retired as replaced and linked', msg(r));

  section('Nothing was deleted');
  const still = await prisma.endpoint.count({ where: { id: { in: [...created.endpoints] } } });
  check(still === created.endpoints.size, `every computer the suite made still exists (${still}/${created.endpoints.size})`);
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    const eps = (await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((e) => e.id);
    await prisma.deviceDuplicateSuggestion.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => {});
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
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
