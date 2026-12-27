#!/usr/bin/env node
/**
 * End-to-end proof of third-party antivirus through Windows Security Center
 * (v0.254, §256, sec.edr-integrations), through the real API and database:
 *
 *   - a defender_status result whose Security Center lists a third-party
 *     antivirus that reports itself on and up to date, with Defender off, is
 *     stored (sanitised: a name and a number per product, nothing else) and
 *     judged: real-time protection and signatures pass naming that product,
 *     Defender's tamper protection is not applicable, the scan unknown; the
 *     device's Security Posture is not capped by "Defender off";
 *   - GET /endpoints/:id/security-findings names the product on each finding
 *     and carries the antivirusProducts view (decoded, with the one judged in
 *     Defender's place); the Center's findings list names it too;
 *   - the same device reporting that product off fails real-time protection,
 *     naming it, and the posture is capped; out-of-date signatures fail;
 *   - Windows Server (no Security Center): not_available in the view, never
 *     "none installed", and Defender judged as before;
 *   - a Defender that did not answer, with a product on: judged on it;
 *   - the route keeps computers:view and its scope.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-av-products.mjs
 *
 * Port 4934 (the API, SECURITY_SWEEP off: the runs are a person's).
 *
 * INTEGRATION, not Windows: results are posted the way heartbeat.ps1 posts
 * them, with synthesized productState values. The agent's own PowerShell
 * runs against stubs in unit-security-av-products.mjs. Nothing here has run
 * on a real Windows computer with a third-party antivirus.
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
const PORT = Number(process.env.SECURITY_AVPROD_API_PORT ?? 4934);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'secavprod-e2e-password-123';
const DAY = 86_400_000;
const IDS = ['win.defender.realtime', 'win.defender.tamper', 'win.defender.signatures', 'win.defender.scan'];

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
const DAY_AGO = () => new Date(Date.now() - DAY).toISOString();
const TP_ON = 0x041000, TP_OFF = 0x040000, TP_ON_OLD = 0x041010, DEF_OFF = 0x060100;
const prod = (name, productState, extra = {}) => ({ name, productState, ...extra });
const sc = (antivirus, extra = {}) => ({ state: 'read', error: null, antivirus, antispyware: [], firewall: [], ...extra });
const defOff = (over = {}) => ({
  supported: true, amServiceEnabled: true, antivirusEnabled: false, realTimeProtectionEnabled: false, behaviorMonitorEnabled: false, isTamperProtected: false,
  runningMode: 'Not running', signatureVersion: '1.2.3', signatureLastUpdated: new Date(Date.now() - 40 * DAY).toISOString(), signatureAgeDays: 40,
  quickScanEndAt: new Date(Date.now() - 60 * DAY).toISOString(), fullScanEndAt: null, ...over,
});

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, an owner each, a view-only user; a Windows 11 workstation, a Windows Server, a Linux computer');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AV Acme ${sfx}` } });
  const other = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AV Other ${sfx}` } });
  created.businesses.push(acme.id, other.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `av-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'AV', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-owner'), olga = await mkUser('olga-other'), uma = await mkUser('uma-viewer');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: olga.id, tenantId: tenant.id, customerId: other.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: uma.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const mkEp = async (hostname, platform = 'Windows', deviceClass = 'WORKSTATION') => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: acme.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass, agentVersion: '0.254.0' } });
    created.endpoints.push(e.id);
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    return { id: e.id, rid, secret, hostname };
  };
  const pc = await mkEp(`AV-PC-${sfx}`);
  const srv = await mkEp(`AV-SRV-${sfx}`, 'Windows', 'SERVER');
  const lnx = await mkEp(`av-linux-${sfx}`, 'Linux');
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc.id, userId: uma.id } });

  API = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  API.log = ''; API.stdout.on('data', (d) => { API.log += d; }); API.stderr.on('data', (d) => { API.log += d; });
  API.base = `http://127.0.0.1:${PORT}/api/v1`;
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API.base}/health`); if (r.status < 500) break; } catch { /* not yet */ } await sleep(300); }
  const S = { owen: await login(owen.email), olga: await login(olga.email), uma: await login(uma.email) };

  // A person's run: requested, handed out by the heartbeat, then posted as heartbeat.ps1 posts it.
  const runDefender = async (ep, result, key = 'defender_status') => {
    const r = await req('POST', `/endpoints/${ep.id}/diagnostics/runs`, { s: S.owen, body: { key } });
    if (r.status !== 201) throw new Error(`request: ${msg(r)}`);
    await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows' } });
    const post = (body) => req('POST', '/enrollment/diagnostic-result', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, runId: r.data.run.id, key, ...body } });
    await post({ state: 'running' });
    const done = await post({ state: 'completed', result });
    if (done.data?.accepted !== true) throw new Error(`result: ${msg(done)}`);
    return r.data.run.id;
  };
  const findings = async (ep) => Object.fromEntries((await prisma.endpointSecurityFinding.findMany({ where: { endpointId: ep.id, controlId: { in: IDS } } })).map((x) => [x.controlId, x]));
  const status = (f) => J(IDS.map((id) => f[id]?.status ?? null));

  section('Defender off for a third-party antivirus that reports itself on and up to date: judged on that product, not "Defender off"');
  const run1 = await runDefender(pc, defOff({
    securityCenter: sc([prod('Windows Defender', DEF_OFF), prod('Contoso Endpoint', TP_ON, { pathToSignedProductExe: 'C:\\SECRET-PATH\\av.exe', instanceGuid: '{SECRET-GUID}' })],
      { antispyware: [prod('Contoso Endpoint', TP_ON)], firewall: [prod('Contoso Firewall', 0x101000)], vendorToken: 'SECRET-TOKEN' }),
  }));
  let f = await findings(pc);
  check(IDS.every((id) => f[id]?.customerId === acme.id && f[id].tenantId === tenant.id && f[id].runId === run1), 'four findings, in the device\'s customer and tenant, from this run', J(Object.keys(f)));
  check(status(f) === J(['pass', 'not_applicable', 'pass', 'unknown']), 'real-time pass, tamper not applicable, signatures pass, scan unknown', status(f));
  check(/Contoso Endpoint reports real-time protection on \(Windows Security Center\)/.test(f['win.defender.realtime'].evidence) && f['win.defender.realtime'].basis?.product === 'Contoso Endpoint', 'the real-time evidence names the product and Security Center', f['win.defender.realtime'].evidence);
  check(/does not report its scans/.test(f['win.defender.scan'].evidence), 'the scan is unknown because Security Center gives no scan time, said in words', f['win.defender.scan'].evidence);
  const stored = J(await prisma.diagnosticRun.findMany({ where: { endpointId: pc.id } })) + J(await prisma.endpointSecurityFinding.findMany({ where: { endpointId: pc.id } }));
  check(!/SECRET/.test(stored), 'no product path, GUID or unlisted field in the run or any finding', stored.match(/.{30}SECRET.{10}/)?.[0]);
  const run = await prisma.diagnosticRun.findUnique({ where: { id: run1 } });
  check(run.result.securityCenter?.state === 'read' && run.result.securityCenter.antivirus.length === 2 && run.result.securityCenter.firewall[0]?.name === 'Contoso Firewall'
    && run.result.securityCenter.antivirus.every((x) => J(Object.keys(x).sort()) === J(['name', 'productState'])), 'the stored run keeps the three lists, a name and a number per product', J(run.result.securityCenter));

  section('GET /endpoints/:id/security-findings and the posture: the product named, the view decoded, no "Defender off" cap');
  let r = await req('GET', `/endpoints/${pc.id}/security-findings`, { s: S.uma });
  const v = r.data?.antivirusProducts;
  check(r.status === 200 && v?.reason === null && J(v.protectedBy) === J(['Contoso Endpoint']) && v.securityCenter.state === 'read' && v.defender.realTimeProtection === false && typeof v.checkedAt === 'string' && v.stale === false,
    'a view-only user given the device reads the view: Contoso Endpoint judged in Defender\'s place', J(v));
  const cont = v?.securityCenter?.antivirus?.find((x) => x.name === 'Contoso Endpoint');
  check(cont?.scanner === 'on' && cont.signatures === 'up_to_date' && cont.owner === 'other_vendor' && cont.productState === '0x041000' && v.securityCenter.firewall[0]?.scanner === 'on', 'decoded in words, with the raw value', J(cont));
  const byId = Object.fromEntries((r.data?.findings ?? []).map((x) => [x.controlId, x]));
  check(byId['win.defender.realtime']?.provider === 'Contoso Endpoint (Windows Security Center)' && byId['win.defender.tamper']?.provider === 'Contoso Endpoint (Windows Security Center)', 'the findings name the product they were judged on', J([byId['win.defender.realtime']?.provider, byId['win.defender.tamper']?.provider]));
  r = await req('GET', `/endpoints/${pc.id}/security-score`, { s: S.owen });
  check(r.status === 200 && !(r.data?.posture?.criticalFailures ?? []).includes('win.defender.realtime'), 'the Security Posture has no "real-time protection" critical failure', J(r.data?.posture?.criticalFailures));
  r = await req('GET', `/security/compliance/findings?controlId=win.defender.realtime&customerId=${acme.id}`, { s: S.owen });
  const row = (r.data?.rows ?? r.data?.findings ?? r.data?.items ?? []).find((x) => x.device?.id === pc.id);
  check(r.status === 200 && row?.status === 'pass' && row.provider === 'Contoso Endpoint (Windows Security Center)', 'the Center\'s findings list names the product too', `${r.status} ${J(row ?? r.body).slice(0, 400)}`);
  r = await req('GET', `/endpoints/${pc.id}/security-findings`, { s: S.olga });
  check(r.status === 404 && !/Contoso/.test(J(r.body)), 'another business\'s owner gets a 404 and no product', msg(r));

  section('The same device: the product reports off, then out of date');
  await runDefender(pc, defOff({ securityCenter: sc([prod('Contoso Endpoint', TP_OFF)]) }));
  f = await findings(pc);
  check(f['win.defender.realtime']?.status === 'fail' && /Contoso Endpoint reports off/.test(f['win.defender.realtime'].evidence), 'off: real-time protection fails, naming the product', f['win.defender.realtime']?.evidence);
  check(f['win.defender.signatures']?.status === 'fail' && /40 days old/.test(f['win.defender.signatures'].evidence), 'nothing else protecting: Defender\'s own signatures are judged again', f['win.defender.signatures']?.evidence);
  r = await req('GET', `/endpoints/${pc.id}/security-score`, { s: S.owen });
  check((r.data?.posture?.criticalFailures ?? []).includes('win.defender.realtime'), 'the posture now has the critical failure', J(r.data?.posture?.criticalFailures));
  const ev = await prisma.securityFindingEvent.findMany({ where: { endpointId: pc.id, controlId: 'win.defender.realtime' }, orderBy: { at: 'asc' } });
  check(ev.map((e) => `${e.fromStatus}>${e.toStatus}`).join(',') === 'null>pass,pass>fail', 'one event per change: first pass, then fail', J(ev.map((e) => [e.fromStatus, e.toStatus])));
  await runDefender(pc, defOff({ securityCenter: sc([prod('Contoso Endpoint', TP_ON_OLD)]) }));
  f = await findings(pc);
  check(f['win.defender.realtime']?.status === 'pass' && f['win.defender.signatures']?.status === 'fail' && /Contoso Endpoint reports its signatures out of date/.test(f['win.defender.signatures'].evidence), 'out of date: real-time passes, signatures fail naming it', status(f));

  section('Defender did not answer, a product on: judged on it');
  await runDefender(pc, { supported: false, reason: 'not_running', error: 'The service cannot be started', securityCenter: sc([prod('Contoso Endpoint', TP_ON)]) });
  f = await findings(pc);
  check(f['win.defender.realtime']?.status === 'pass' && /Defender is not running here; Contoso Endpoint is registered and on/.test(f['win.defender.realtime'].evidence) && f['win.defender.signatures']?.status === 'pass', 'pass on the product', status(f));

  section('Windows Server: no Security Center, said as not available on this edition, never "none installed"');
  await runDefender(srv, defOff({ securityCenter: { state: 'not_available', error: 'Invalid namespace', antivirus: [prod('Ghost', TP_ON)] } }));
  const fs = await findings(srv);
  check(fs['win.defender.realtime']?.status === 'fail' && fs['win.defender.realtime'].evidence === 'Off.', 'Defender off on a Server: judged as before (another antivirus cannot be read there)', fs['win.defender.realtime']?.evidence);
  r = await req('GET', `/endpoints/${srv.id}/security-findings`, { s: S.owen });
  check(r.status === 200 && r.data?.antivirusProducts?.securityCenter?.state === 'not_available' && r.data.antivirusProducts.securityCenter.antivirus.length === 0 && r.data.antivirusProducts.protectedBy.length === 0,
    'the view says not_available, with no list and nothing judged in Defender\'s place', J(r.data?.antivirusProducts));

  section('Windows Server, 0.302 (sec.third-party-av-server): a listed antivirus service running is judged in Defender\'s place, with its limits said');
  await runDefender(srv, defOff({ securityCenter: { state: 'not_available', error: 'Invalid namespace' }, avServices: [{ service: 'CSFalconService', status: 'Running' }, { service: 'NotOnTheList', status: 'Running' }] }));
  const fs2 = await findings(srv);
  check(fs2['win.defender.realtime']?.status === 'pass' && /CrowdStrike Falcon \(service CSFalconService\) is running/.test(fs2['win.defender.realtime'].evidence) && /not proof/.test(fs2['win.defender.realtime'].evidence) && !/NotOnTheList/.test(JSON.stringify(fs2)),
    'Defender off, CrowdStrike Falcon\'s service running: real-time protection passes naming it and saying a service is not proof; an unlisted service is ignored', status(fs2));
  check(fs2['win.defender.signatures']?.status === 'unknown' && fs2['win.defender.scan']?.status === 'unknown', 'its signatures and scans are unknown, never a pass', status(fs2));
  const kept = await prisma.diagnosticRun.findFirst({ where: { endpointId: srv.id, key: 'defender_status', completedAt: { not: null } }, orderBy: { completedAt: 'desc' } });
  // jsonb orders keys its own way: compared field by field.
  const av = kept?.result?.avServices ?? [];
  check(av.length === 1 && av[0].service === 'CSFalconService' && av[0].product === 'CrowdStrike Falcon' && av[0].status === 'Running' && Object.keys(av[0]).length === 3, 'the stored result keeps the listed service only', J(av));
  r = await req('GET', `/endpoints/${srv.id}/security-findings`, { s: S.owen });
  check(r.status === 200 && J(r.data?.antivirusProducts?.protectedBy) === J(['CrowdStrike Falcon (service CSFalconService)']) && r.data.antivirusProducts.securityCenter.state === 'not_available', 'the view names it as protecting, and still says Security Center is not available', J(r.data?.antivirusProducts));
  await runDefender(srv, defOff({ securityCenter: { state: 'not_available' }, avServices: [{ service: 'CSFalconService', status: 'Stopped' }] }));
  check((await findings(srv))['win.defender.realtime']?.status === 'fail', 'its service stopped: real-time protection fails');

  section('Third-party firewall, 0.302 (sec.third-party-firewall-judgement): Windows Firewall off for a firewall that reports itself on');
  const fwOff = (firewall) => ({ profiles: ['Domain', 'Private', 'Public'].map((name) => ({ name, enabled: false, defaultInbound: 'Block', defaultOutbound: 'Allow' })), activeCategories: ['Private'], serviceState: 'Running', securityCenter: { state: 'read', error: null, firewall } });
  const FW = ['win.firewall.profile.domain', 'win.firewall.profile.private', 'win.firewall.profile.public'];
  const fwFindings = async (ep) => Object.fromEntries((await prisma.endpointSecurityFinding.findMany({ where: { endpointId: ep.id, controlId: { in: FW } } })).map((x) => [x.controlId, x]));
  await runDefender(pc, fwOff([prod('Contoso Firewall', TP_ON)]), 'firewall_status');
  let ff = await fwFindings(pc);
  check(FW.every((id) => ff[id]?.status === 'pass') && /Contoso Firewall reports itself on/.test(ff['win.firewall.profile.public'].evidence), 'every profile passes, naming the firewall Security Center lists as on', J(FW.map((id) => ff[id]?.status)));
  await runDefender(pc, fwOff([prod('Contoso Firewall', 0x040000)]), 'firewall_status');
  ff = await fwFindings(pc);
  check(ff['win.firewall.profile.public']?.status === 'fail' && /Contoso Firewall reports off/.test(ff['win.firewall.profile.public'].evidence), 'the firewall reporting off: the profiles fail, naming it', J(FW.map((id) => ff[id]?.status)));

  section('Linux: not collected');
  r = await req('GET', `/endpoints/${lnx.id}/security-findings`, { s: S.owen });
  check(r.status === 200 && r.data?.antivirusProducts?.reason === 'not_collected' && r.data.antivirusProducts.securityCenter === null, 'a Linux computer: not collected', J(r.data?.antivirusProducts));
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
