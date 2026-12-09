#!/usr/bin/env node
/**
 * End-to-end proof of the Windows certificate checks (v0.140, §132,
 * sec.certificates), through the real API and database:
 *
 *   - a security_baseline result with a certificates section is judged into
 *     three stored findings (expiring, expired, untrusted), one row each, in
 *     the computer's business;
 *   - what the agent may not send never reaches the database: a subject, a
 *     friendly name, a private key or raw certificate bytes in the post are
 *     dropped by the sanitizer before the run or a finding is written;
 *   - an agent before 0.140 sends no certificates, and the three findings are
 *     unknown — never pass — with the reason in words;
 *   - a renewal clears an expiring finding and records fail → pass;
 *   - a five-day-old pass reads as unknown, stale;
 *   - the device route keeps computers:view and its scope: a view-only user
 *     given the computer reads the findings; another business's owner and a
 *     user not given the computer get a 404.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-certificates.mjs
 *
 * Port 4401 (the API, SECURITY_SWEEP off: the runs are a person's).
 *
 * INTEGRATION, not Windows: results are posted the way heartbeat.ps1 posts
 * them. The agent's own PowerShell runs against stubs in
 * unit-security-certificates.mjs, and on a Windows runner in the lab
 * (tools/lab/windows/diagnostics-lab.mjs). Nothing here has run on Windows.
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
const PORT = Number(process.env.SECURITY_CERTS_API_PORT ?? 4401);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'seccert-e2e-password-123';
const DAY = 86_400_000;
const IDS = ['win.certs.expiring', 'win.certs.expired', 'win.certs.untrusted'];

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const J = (x) => JSON.stringify(x);

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  SNAPSHOT_SWEEP: 'off', SNAPSHOT_QUIET: 'off', AGENT_AUTO_UPDATE: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off',
};
let API;
async function req(method, p, { s, body } = {}) {
  await sleep(60);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${API.base}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
const msg = (r) => `HTTP ${r.status} ${J(r.body).slice(0, 400)}`;
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API.base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}

const created = { businesses: [], users: [], endpoints: [] };
const tp = (c) => c.repeat(40);
const cert = (t, days, over = {}) => ({ thumbprint: tp(t), notAfter: new Date(Date.now() + days * DAY).toISOString(), issuer: 'CN=Acme Issuing CA, O=Acme', hasPrivateKey: true, chain: 'root', renewed: false, ...over });
// The baseline's other sections are left out: their controls are unknown here, which this suite does not look at.
const withCerts = (items) => ({ listeners: { read: true, count: 0, ports: [] }, certificates: { read: true, anchorsRead: true, count: items.length, anchors: { root: 40, authRoot: 3, ca: 6 }, items } });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, an owner each, a view-only user; Windows computers at 0.140 and 0.139');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SC Acme ${sfx}` } });
  const other = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SC Other ${sfx}` } });
  created.businesses.push(acme.id, other.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `sc-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SC', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-owner'), olga = await mkUser('olga-other'), uma = await mkUser('uma-viewer');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: olga.id, tenantId: tenant.id, customerId: other.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: uma.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const mkEp = async (hostname, agentVersion) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: acme.id, name: hostname, hostname, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion } });
    created.endpoints.push(e.id);
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    return { id: e.id, rid, secret, hostname };
  };
  const pc = await mkEp(`SC-NEW-${sfx}`, '0.140.0');
  const old = await mkEp(`SC-OLD-${sfx}`, '0.139.2');
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc.id, userId: uma.id } });

  API = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  API.log = ''; API.stdout.on('data', (d) => { API.log += d; }); API.stderr.on('data', (d) => { API.log += d; });
  API.base = `http://127.0.0.1:${PORT}/api/v1`;
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API.base}/health`); if (r.status < 500) break; } catch { /* not yet */ } await sleep(300); }
  const S = { owen: await login(owen.email), olga: await login(olga.email), uma: await login(uma.email) };

  // A person's run: requested, handed out by the heartbeat, then posted as heartbeat.ps1 posts it.
  const runBaseline = async (ep, result) => {
    const r = await req('POST', `/endpoints/${ep.id}/diagnostics/runs`, { s: S.owen, body: { key: 'security_baseline' } });
    if (r.status !== 201) throw new Error(`request: ${msg(r)}`);
    await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows' } });
    const post = (body) => req('POST', '/enrollment/diagnostic-result', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, runId: r.data.run.id, key: 'security_baseline', ...body } });
    await post({ state: 'running' });
    const done = await post({ state: 'completed', result });
    if (done.data?.accepted !== true) throw new Error(`result: ${msg(done)}`);
    return r.data.run.id;
  };
  const findings = async (ep) => Object.fromEntries((await prisma.endpointSecurityFinding.findMany({ where: { endpointId: ep.id, controlId: { in: IDS } } })).map((x) => [x.controlId, x]));

  section('A 0.140 result is judged into the three certificate findings');
  const hostile = (x) => ({ ...x, subject: 'CN=SECRET-SUBJECT.acme.invalid', friendlyName: 'SECRET-FRIENDLY', privateKey: 'SECRET-KEY', rawData: 'MIISECRET' });
  const run1 = await runBaseline(pc, { ...withCerts([hostile(cert('A', 10)), hostile(cert('B', 700, { chain: 'self_signed', issuer: null })), cert('C', -40, { renewed: true }), cert('D', 300)]), subjects: ['CN=SECRET-SUBJECT'] });
  let f = await findings(pc);
  check(IDS.every((id) => f[id]?.customerId === acme.id && f[id].tenantId === tenant.id && f[id].runId === run1 && f[id].category === 'configuration' && f[id].method === 'baseline_v1'), 'three findings, in the computer\'s business, from this run', J(Object.values(f).map((x) => [x.controlId, x.category])));
  check(f['win.certs.expiring']?.status === 'fail' && /expires within 30 days: Acme Issuing CA \(thumbprint AAAAAAAA…/.test(f['win.certs.expiring'].evidence), 'one expiring in ten days: a failure naming the issuer and a short thumbprint', f['win.certs.expiring']?.evidence);
  check(f['win.certs.untrusted']?.status === 'fail' && /1 self-signed/.test(f['win.certs.untrusted'].evidence) && /Self-signed \(thumbprint BBBBBBBB…/.test(f['win.certs.untrusted'].evidence), 'a self-signed one: untrusted fails, named "Self-signed"', f['win.certs.untrusted']?.evidence);
  check(f['win.certs.expired']?.status === 'pass' && /1 replaced by a renewal not counted/.test(f['win.certs.expired'].evidence), 'an expired one that was renewed is not counted: expired passes', f['win.certs.expired']?.evidence);
  const stored = J(await prisma.diagnosticRun.findMany({ where: { endpointId: pc.id } })) + J(await prisma.endpointSecurityFinding.findMany({ where: { endpointId: pc.id } }));
  check(!/SECRET/.test(stored) && /AAAAAAAA/.test(stored), 'no subject, friendly name, private key or raw bytes in the run or any finding; the thumbprint is kept', stored.match(/.{30}SECRET.{10}/)?.[0]);
  const run = await prisma.diagnosticRun.findUnique({ where: { id: run1 } });
  check(J(Object.keys(run.result.certificates.items[0]).sort()) === J(['thumbprint', 'notAfter', 'issuer', 'hasPrivateKey', 'chain', 'renewed'].sort()), 'the stored run keeps exactly the six listed fields per certificate', J(run.result.certificates.items[0]));
  check(await prisma.activityLog.count({ where: { resourceId: pc.id, action: 'ENDPOINT_DIAGNOSTIC_COMPLETED' } }) <= 1, 'the findings themselves are not audited');

  section('An agent before 0.140 sends no certificates: unknown, never pass');
  await runBaseline(old, { listeners: { read: true, count: 0, ports: [] } });
  const fo = await findings(old);
  check(IDS.every((id) => fo[id]?.status === 'unknown' && /older than 0\.140/.test(fo[id].evidence)), 'all three unknown, saying the agent is older than 0.140', J(Object.values(fo).map((x) => [x.controlId, x.status, x.evidence])));

  section('GET /endpoints/:id/security-findings: computers:view, scoped');
  let r = await req('GET', `/endpoints/${pc.id}/security-findings`, { s: S.uma });
  const got = Object.fromEntries((r.data?.findings ?? []).filter((x) => IDS.includes(x.controlId)).map((x) => [x.controlId, x]));
  check(r.status === 200 && IDS.every((id) => got[id]?.title && got[id].why && got[id].fix && got[id].stale === false) && got['win.certs.expiring'].status === 'fail', 'a view-only user given the computer reads the three, with title, why and fix', msg(r));
  r = await req('GET', `/endpoints/${old.id}/security-findings`, { s: S.uma });
  check(r.status === 404, 'a view-only user not given a computer gets a 404', msg(r));
  r = await req('GET', `/endpoints/${pc.id}/security-findings`, { s: S.olga });
  check(r.status === 404, 'another business\'s owner gets a 404', msg(r));

  section('A renewal clears the expiring finding and records the change');
  await runBaseline(pc, withCerts([cert('A', 10, { renewed: true }), cert('E', 400), cert('B', 700, { chain: 'self_signed', issuer: null }), cert('D', 300)]));
  f = await findings(pc);
  const ev = await prisma.securityFindingEvent.findMany({ where: { endpointId: pc.id, controlId: 'win.certs.expiring' }, orderBy: { at: 'asc' } });
  check(f['win.certs.expiring']?.status === 'pass' && ev.length === 2 && ev[1].fromStatus === 'fail' && ev[1].toStatus === 'pass', 'expiring passes, and fail → pass is one event', J(ev.map((e) => [e.fromStatus, e.toStatus])));
  check(f['win.certs.untrusted']?.status === 'fail' && (await prisma.securityFindingEvent.count({ where: { endpointId: pc.id, controlId: 'win.certs.untrusted' } })) === 1, 'the self-signed one still fails, and an unchanged finding records no new event');

  section('A stale finding is unknown');
  await prisma.endpointSecurityFinding.update({ where: { endpointId_controlId: { endpointId: pc.id, controlId: 'win.certs.expired' } }, data: { checkedAt: new Date(Date.now() - 5 * DAY) } });
  r = await req('GET', `/endpoints/${pc.id}/security-findings`, { s: S.owen });
  const st = r.data?.findings?.find((x) => x.controlId === 'win.certs.expired');
  check(st?.status === 'unknown' && st.stale === true && st.stored.status === 'pass', 'a five-day-old pass reads as unknown, stale, with what it said kept', J(st));
}

async function cleanup() {
  if (API && API.exitCode === null) await new Promise((r) => { API.once('exit', r); API.kill('SIGTERM'); });
  try {
    const ids = created.endpoints;
    await prisma.diagnosticRun.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (API?.log) console.error(API.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const x of failures) console.log(`  - ${x}`); if (API?.log) console.log(`\n── API output (last 6000 characters)\n${API.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
