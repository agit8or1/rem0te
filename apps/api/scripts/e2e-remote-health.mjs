#!/usr/bin/env node
/**
 * End-to-end proof (0.171, §161) for remote support and agent health:
 *
 *   - GET endpoints/:id/remote-health gives three facts, each with its own
 *     state and time, never one "online": the agent's check-in, this
 *     server's relay (a TCP probe of hbbs and hbbr) and the device's RustDesk
 *     registration (hbbs's presence answer). hbbs not answering reads
 *     Unknown, never "not registered". Scoped: another customer's device, or
 *     one outside a Business User's grant, is a 404.
 *   - The local repair plan comes from the facts and runs nothing.
 *   - The stale sweep's presence answer reaches the device list (check-in and
 *     transport apart) and writes Endpoint.hbbsSeenAt for registered devices
 *     only.
 *   - Legacy Connect stages: what hbbs said at launch is recorded; the Connect
 *     script probes 21116/21117 and reports with listed reasons; the
 *     telemetry route and the technician's "It failed" take a reason only
 *     from the closed lists (anything else is a 400) and 0152's CHECK refuses
 *     an unlisted one; the session's timeline carries the failure, the
 *     transport report, consent and what Rem0te cannot see.
 *   - Refused Connects are attempts too, read from their audit rows: the
 *     caller's own, and everyone's for someone who may read colleagues'
 *     sessions.
 *   - GET /sessions/stats' "active" counts only agent-confirmed sessions seen
 *     in the last ten minutes.
 *
 * hbbs and hbbr are stand-ins on loopback: a presence responder speaking
 * RustDesk's OnlineRequest on 4702, and two TCP listeners on 4703/4704
 * (REMOTE_HEALTH_TEST_PORTS, honoured only under NODE_ENV=test for a relay
 * host of 127.0.0.1). **No real RustDesk server, client or endpoint is used.**
 *
 * Self-contained: starts dist/main.js on port 4701 (4702–4709 reserved)
 * against a scratch or test database. It sets the first tenant's RustDesk
 * relay host to 127.0.0.1 while it runs and puts back what it found. It waits
 * for one stale sweep (about a minute).
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/reboot_remote_test node scripts/e2e-remote-health.mjs
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import { allowPasswordFallback } from './lib/password-fallback.mjs';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const PORT = Number(process.env.REMOTE_HEALTH_API_PORT ?? 4701);
const HBBS_PORT = PORT + 1, RDV_PORT = PORT + 2, RELAY_PORT = PORT + 3;
for (const p of [PORT, HBBS_PORT, RDV_PORT, RELAY_PORT]) if ([3000, 3001, 443, 4000, 4001, 21115, 21116, 21117].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
await allowPasswordFallback(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'remote-health-e2e-password-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;

// ── RustDesk stand-ins ─────────────────────────────────────────────────────
// hbbs's presence: RendezvousMessage{online_request(23){id(1), peers(2)*}} in,
// RendezvousMessage{online_response(24){states(1)}} out, BytesCodec framing.
const registered = new Set();
let presenceAsked = 0;
const varint = (n) => { const b = []; do { let c = n & 0x7f; n = Math.floor(n / 128); if (n) c |= 0x80; b.push(c); } while (n); return Buffer.from(b); };
const field = (num, payload) => Buffer.concat([varint((num << 3) | 2), varint(payload.length), payload]);
const frame = (msg) => { const n = msg.length; if (n > 0x3f) { const h = Buffer.alloc(2); h.writeUInt16LE((n << 2) | 1); return Buffer.concat([h, msg]); } return Buffer.concat([Buffer.from([n << 2]), msg]); };
function readVarint(b, pos) { let v = 0, s = 0; for (;;) { const c = b[pos++]; v += (c & 0x7f) * 2 ** s; if (!(c & 0x80)) return [v, pos]; s += 7; } }
function fields(b) { const out = []; let pos = 0; while (pos < b.length) { let tag, len; [tag, pos] = readVarint(b, pos); [len, pos] = readVarint(b, pos); out.push([tag >>> 3, b.subarray(pos, pos + len)]); pos += len; } return out; }
const hbbs = net.createServer((sock) => {
  let buf = Buffer.alloc(0);
  sock.on('data', (d) => {
    buf = Buffer.concat([buf, d]);
    const hl = (buf[0] & 3) + 1; if (buf.length < hl) return;
    let n = 0; for (let i = 0; i < hl; i++) n += buf[i] * 2 ** (8 * i); n = Math.floor(n / 4);
    if (buf.length < hl + n) return;
    const req = fields(buf.subarray(hl, hl + n)).find(([f]) => f === 23)?.[1];
    const peers = req ? fields(req).filter(([f]) => f === 2).map(([, v]) => v.toString()) : [];
    presenceAsked++;
    const states = Buffer.alloc(Math.ceil(peers.length / 8));
    peers.forEach((id, k) => { if (registered.has(id)) states[k >> 3] |= 0x80 >> (k & 7); });
    sock.end(frame(field(24, field(1, states))));
  });
  sock.on('error', () => {});
});
const listener = () => net.createServer((s) => { s.on('error', () => {}); s.end(); });
const rdv = listener(), relay = listener();
const listen = (srv, port) => new Promise((res, rej) => { srv.once('error', rej); srv.listen(port, '127.0.0.1', res); });

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', MONITOR_SWEEP: 'off',
  PUBLIC_API_URL: `http://127.0.0.1:${PORT}`, HBBS_PRESENCE_HOST: '127.0.0.1', HBBS_PRESENCE_PORT: String(HBBS_PORT), REMOTE_HEALTH_TEST_PORTS: `${RDV_PORT},${RELAY_PORT}`,
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
delete env.INTEGRATION_PEERS_FILE; delete env.UPDATE_REPO_DIR; delete env.MSA_GRANTS; delete env.STALE_SWEEP;
let api;
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`API did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status}`);
  s.cookie = `access_token=${m[1]}`;
  return s;
}
async function up(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status}`);
  return { ...s, stepUp: m[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const sha = (t) => createHash('sha256').update(t).digest('hex');
const rid = () => String(100000000 + ((Math.random() * 899999999) | 0));

const created = { businesses: [], users: [] };
let savedSettings = null, tenantId = null;

async function main() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the database first (prisma db seed)');
  tenantId = tenant.id;
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic)');
  // serverConfig() reads the oldest TenantSettings row.
  const first = await prisma.tenantSettings.findFirst({ orderBy: { createdAt: 'asc' } });
  savedSettings = first ? { id: first.id, rustdeskRelayHost: first.rustdeskRelayHost, rustdeskPublicKey: first.rustdeskPublicKey } : null;
  if (first) await prisma.tenantSettings.update({ where: { id: first.id }, data: { rustdeskRelayHost: '127.0.0.1', rustdeskPublicKey: 'A'.repeat(43) + '=' } });
  else savedSettings = { created: (await prisma.tenantSettings.create({ data: { tenantId: tenant.id, rustdeskRelayHost: '127.0.0.1', rustdeskPublicKey: 'A'.repeat(43) + '=' } })).id };
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RH Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RH Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `rh-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RH', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owner = await mkUser('owner');
  const ownerB = await mkUser('ownerb');
  const pat = await mkUser('pat');
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: pat.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect', 'support:sessions_view'] } });
  const dev = {};
  const mkPc = async (tag, { seenMin = 2, reg = false, agentVersion = '0.170.0', channel = 'legacy' } = {}) => {
    const r = rid();
    const ep = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: A.id, name: `RH-${tag}-${sfx}`, hostname: `RH-${tag}`, platform: 'Windows', status: 'ACTIVE',
      isOnline: seenMin !== null && seenMin < 30, isManaged: true, accessMode: 'ASSIGNED_USERS', deviceClass: 'WORKSTATION',
      lastSeenAt: seenMin === null ? null : new Date(Date.now() - seenMin * 60_000), agentVersion, updateChannel: channel,
      rustdeskNode: { create: { tenantId: tenant.id, rustdeskId: r, agentSecretHash: sha(randomBytes(16).toString('hex')) } },
    } });
    if (reg) registered.add(r);
    dev[tag] = { ...ep, rid: r };
    return dev[tag];
  };
  await mkPc('REG', { reg: true });
  await mkPc('SILENT', { seenMin: 2 * 1440, reg: true });
  await mkPc('OFF', { seenMin: 2 * 1440 });
  await mkPc('EARLY', { reg: true });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: dev.REG.id, userId: pat.id, grantedBy: owner.id } });
  check(true, 'Acme (REG, SILENT and EARLY registered with the stand-in hbbs; SILENT and OFF silent two days), Other, an owner each, Pat (Business User, REG only)');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const S = { owner: await login(owner.email), ownerB: await login(ownerB.email), pat: await login(pat.email) };
  const U = { owner: await up(S.owner) };
  const health = (id, s = S.owner) => req('GET', `/endpoints/${id}/remote-health`, { s });

  section('hbbs and the relay not answering: Unknown, never fine and never "not registered"');
  {
    const r = await health(dev.EARLY.id);
    const d = r.body?.data;
    check(r.status === 200 && d?.transport?.state === 'unknown' && d.relay.state === 'unreachable' && d.checkIn.state === 'current',
      'with nothing listening: check-in current, relay unreachable, transport Unknown — three facts, each its own', msg(r));
    check(d && !('online' in d) && !('isOnline' in d) && ['checkIn', 'relay', 'transport'].every((k) => typeof d[k].label === 'string' && 'at' in d[k] && 'ageMs' in d[k]),
      'no "online" field; every fact has a label, a time and an age', msg(r));
    check(/could not be asked/.test(d?.transport?.detail ?? ''), 'the transport says hbbs could not be asked', d?.transport?.detail);
  }

  await listen(hbbs, HBBS_PORT); await listen(rdv, RDV_PORT); await listen(relay, RELAY_PORT);

  section('Three facts on the device page');
  {
    const r = await health(dev.REG.id);
    const d = r.body?.data;
    check(r.status === 200 && d.checkIn.state === 'current' && d.transport.state === 'registered' && typeof d.transport.at === 'string', 'REG: checking in, registered (hbbs asked for it), with times', msg(r));
    check(d.relay.state === 'unreachable' && d.relay.ageMs !== null, '…the relay probe is reused for a minute: still the earlier answer, with its age, not re-probed per request', JSON.stringify(d.relay));
    check(d.repair.needed === false && d.repair.steps.length === 0 && /Rem0te runs none/.test(d.repair.note), '…no repair needed');
    const s = (await health(dev.SILENT.id)).body?.data;
    check(s.checkIn.state === 'stale' && s.transport.state === 'registered', 'SILENT: not checking in, and RustDesk registered — side by side', JSON.stringify({ c: s.checkIn.state, t: s.transport.state }));
    check(s.repair.needed && s.repair.steps[0].id === 'reachable_silent' && s.repair.steps.some((x) => x.id === 'task_query' && x.commands.some((c) => c.text === 'schtasks /Query /TN Rem0teHeartbeat /V /FO LIST')),
      '…the repair path starts from "the computer is on, its agent is not running" and gives the documented task check', JSON.stringify(s.repair.steps.map((x) => x.id)));
    const o = (await health(dev.OFF.id)).body?.data;
    check(o.transport.state === 'not_registered' && o.repair.steps[0].id === 'power_network' && o.repair.steps.some((x) => x.id === 'rustdesk_service'),
      'OFF: not registered; the repair path asks whether it is on, and whether RustDesk runs', JSON.stringify(o.repair.steps.map((x) => x.id)));
    const before = await prisma.activityLog.count({ where: { resourceId: dev.SILENT.id } });
    const cmds = await prisma.endpointCommand?.count?.({ where: { endpointId: dev.SILENT.id } }).catch(() => 0) ?? 0;
    await health(dev.SILENT.id);
    check(await prisma.activityLog.count({ where: { resourceId: dev.SILENT.id } }) === before && (await prisma.endpointCommand?.count?.({ where: { endpointId: dev.SILENT.id } }).catch(() => 0) ?? 0) === cmds,
      'reading it writes no audit row and queues nothing for the device');
  }

  section('Scope');
  {
    let r = await health(dev.REG.id, S.ownerB);
    check(r.status === 404, "another customer's owner: 404", msg(r));
    r = await health(dev.REG.id, S.pat);
    check(r.status === 200, 'Pat reads REG (assigned)', msg(r));
    r = await health(dev.OFF.id, S.pat);
    check(r.status === 404 || r.status === 403, 'Pat cannot read OFF (not assigned)', msg(r));
    r = await req('GET', `/endpoints/${dev.REG.id}/remote-health`);
    check(r.status === 401, 'signed out: 401', msg(r));
    r = await req('GET', '/remote-health/relay', { s: S.pat });
    check(r.status === 200 && ['reachable', 'unreachable', 'partial', 'unknown'].includes(r.body?.data?.relay?.state), 'the relay fact for the list header', msg(r));
  }

  section('The stale sweep: hbbsSeenAt for registered devices only, and the list shows two facts apart');
  {
    const asked = presenceAsked;
    let seen = null;
    for (let i = 0; i < 60 && !seen; i++) { await sleep(2000); seen = (await prisma.endpoint.findUnique({ where: { id: dev.SILENT.id } })).hbbsSeenAt; }
    check(!!seen && presenceAsked > asked, 'the sweep asked hbbs and wrote SILENT\'s hbbsSeenAt', String(seen));
    const off = await prisma.endpoint.findUnique({ where: { id: dev.OFF.id } });
    check(off.hbbsSeenAt === null, '…and not OFF\'s');
    const l = await req('GET', `/endpoints/list?q=${encodeURIComponent(`RH-`)}&pageSize=50`, { s: S.owner });
    const rows = l.body?.data?.rows ?? l.body?.data?.items ?? [];
    const row = (tag) => rows.find((x) => x.id === dev[tag].id);
    check(l.status === 200 && row('SILENT')?.remote?.checkIn?.state === 'stale' && row('SILENT').remote.transport.state === 'registered' && typeof row('SILENT').remote.transport.lastRegisteredAt === 'string',
      'the list row: check-in stale and RustDesk registered, apart, with the last registration time', msg(l));
    check(row('OFF')?.remote?.transport?.state === 'not_registered' && row('REG')?.remote?.checkIn?.state === 'current', 'OFF not registered; REG checking in', JSON.stringify(rows.map((x) => [x.name, x.remote])));
    const relayNow = (await health(dev.REG.id)).body?.data?.relay;
    check(['reachable', 'unreachable'].includes(relayNow?.state), 'the relay fact is still a probe result with its age', JSON.stringify(relayNow));
  }

  section('Relay re-probed after a minute: reachable');
  {
    const r = await req('GET', '/remote-health/relay', { s: S.owner });
    check(r.body?.data?.relay?.state === 'reachable', 'with both stand-ins listening, the relay is reachable', msg(r));
  }

  section('Connect: what hbbs said at launch, the script\'s probe, reasons from closed lists');
  let sid;
  {
    const c = await req('POST', `/endpoints/${dev.REG.id}/connect`, { s: U.owner });
    sid = c.body?.data?.sessionId;
    check(c.status === 200 && !!sid, 'the owner connects to REG', msg(c));
    const al = await prisma.supportSessionEvent.findFirst({ where: { supportSessionId: sid, event: 'transport_at_launch' } });
    check(al?.applied === false && al.metadata?.state === 'registered', 'what hbbs said at launch is recorded (registered), and changes no state', JSON.stringify(al));
    const cmd = await req('GET', `/endpoints/${dev.REG.id}/connect.cmd?session=${sid}`, { s: U.owner });
    const token = cmd.text.match(/token = '([0-9a-f]{48})'/)?.[1];
    check(cmd.status === 200 && !!token, 'the Connect script carries its telemetry token', `HTTP ${cmd.status}`);
    check(/& \$rp 21116/.test(cmd.text) && /& \$rp 21117/.test(cmd.text) && /'transport_reported' '' 'rendezvous_unreachable'/.test(cmd.text) && /'transport_reported' '' 'relay_unreachable'/.test(cmd.text),
      'the script probes 21116 and 21117 and reports a failure with a listed reason', cmd.text.slice(0, 300));
    check(/'client_launch_failed' \(\[string\]\$_\.Exception\.Message\) 'client_start_failed'/.test(cmd.text) && /'client_launch_failed' 'download' 'client_download_failed'/.test(cmd.text), 'its launch and download failures carry their listed reasons');
    const body = cmd.text.slice(cmd.text.indexOf('$rp = '));
    check(body.length > 100 && !/"|%/.test(body.slice(0, body.indexOf('Start-Process -FilePath $rd'))), 'the probe adds no double quote or percent sign to the script');
    const tel = (body) => req('POST', '/sessions/telemetry', { body: { token, ...body } });
    let r = await tel({ event: 'transport_reported', reason: 'relay_unreachable' });
    check(r.status < 300 && r.body?.data?.accepted === true && r.body.data.applied === false, 'transport_reported (relay_unreachable) is accepted and changes no state', msg(r));
    r = await tel({ event: 'transport_reported', reason: 'relay_unreachable' });
    check(r.status < 300 && await prisma.supportSessionEvent.count({ where: { supportSessionId: sid, event: 'transport_reported' } }) === 1, '…once per reason');
    r = await tel({ event: 'transport_reported', reason: 'Relay_Unreachable' });
    check(r.status === 400, 'an unlisted reason is a 400, never repaired', msg(r));
    r = await tel({ event: 'transport_reported' });
    check(r.status < 300 && r.body?.data?.accepted === false, 'a transport report without a reason is not recorded', msg(r));
    r = await tel({ event: 'client_launch_failed', detail: 'no network', reason: 'client_download_failed' });
    check(r.status < 300 && r.body?.data?.status === 'FAILED', 'the script reports a download failure: FAILED', msg(r));
    const s = await req('GET', `/sessions/${sid}`, { s: S.owner });
    const t = s.body?.data?.timeline;
    check(t?.current === 'failed' && t.failure?.reason === 'client_download_failed' && t.transport.some((x) => x.reason === 'relay_unreachable') && t.atLaunch?.state === 'registered',
      'the timeline: failed with its reason, the transport report, and what hbbs said at launch', JSON.stringify(t));
    check(t?.consent?.enforced === false && t.cannotSee.length === 4 && !t.steps.some((x) => x.step === 'connected'), '…consent not enforced, what Rem0te cannot see, and no "connected"');
  }

  section('The technician\'s "It failed" with a reason');
  {
    const c = await req('POST', `/endpoints/${dev.REG.id}/connect`, { s: U.owner });
    const id = c.body?.data?.sessionId;
    let r = await req('POST', `/sessions/${id}/events`, { s: S.owner, body: { event: 'failed', metadata: { reason: 'Wrong password' } } });
    check(r.status === 400 && code(r) === 'BAD_REASON', 'an unlisted reason → 400 BAD_REASON', msg(r));
    r = await req('POST', `/sessions/${id}/events`, { s: S.owner, body: { event: 'connected', metadata: { reason: 'other' } } });
    check(r.status === 400 && code(r) === 'BAD_REASON', 'a reason on "connected" → 400', msg(r));
    r = await req('POST', `/sessions/${id}/events`, { s: S.owner, body: { event: 'failed', metadata: { reason: 'wrong_password' } } });
    check(r.status < 300, 'a listed reason is recorded', msg(r));
    const t = (await req('GET', `/sessions/${id}`, { s: S.owner })).body?.data?.timeline;
    check(t?.failure?.reason === 'wrong_password' && /reported by the technician/.test(t.failure.text), '…and the timeline says it was the technician who said so', JSON.stringify(t?.failure));
    let refused = null;
    try {
      await prisma.supportSessionEvent.create({ data: { supportSessionId: id, event: 'technician_failed', source: 'technician', applied: false, dedupeKey: `x:${sfx}`, metadata: { reason: 'bogus' } } });
    } catch (e) { refused = e; }
    check(!!refused && /SupportSessionEvent_reason_listed|check constraint/i.test(String(refused?.message)), '0152 refuses an unlisted reason written directly', String(refused?.message).slice(0, 200));
  }

  section('Refused Connects are attempts too');
  {
    const since = new Date();
    let r = await req('POST', `/endpoints/${dev.REG.id}/connect?mode=view_only`, { s: S.pat });
    check(r.status === 403, "Pat's view-only Connect on a Legacy device is refused", msg(r));
    r = await req('POST', `/endpoints/${dev.OFF.id}/connect`, { s: S.pat });
    check(r.status === 403 || r.status === 404, 'Pat connecting to OFF (not assigned) is refused', msg(r));
    const a = await req('GET', `/sessions/attempts?endpointId=${dev.REG.id}`, { s: S.pat });
    const refusal = a.body?.data?.attempts?.find((x) => x.kind === 'refused' && new Date(x.at) >= new Date(since.getTime() - 1000));
    check(a.status === 200 && refusal?.reason === 'endpoint_cannot_enforce_view_only' && /View-only/.test(refusal.reasonText) && a.body.data.refusalsShown === 'own',
      "Pat sees the refusal with its policy reason in words, and that only Pat's own refusals are shown", msg(a));
    check(!(a.body?.data?.attempts ?? []).some((x) => x.kind === 'session'), "…and none of the owner's sessions (Pat cannot read colleagues' sessions)", JSON.stringify(a.body?.data?.attempts?.map((x) => x.kind)));
    const o = await req('GET', `/sessions/attempts?endpointId=${dev.REG.id}`, { s: S.owner });
    const kinds = (o.body?.data?.attempts ?? []).map((x) => x.kind);
    check(o.status === 200 && kinds.filter((k) => k === 'session').length === 2 && kinds.includes('refused') && o.body.data.refusalsShown === 'all',
      "the owner sees both sessions and Pat's refusal", JSON.stringify(kinds));
    const f = o.body.data.attempts.find((x) => x.kind === 'session' && x.failure?.reason === 'client_download_failed');
    check(!!f && f.transport.length === 1 && Array.isArray(o.body.data.cannotSee) && o.body.data.consent.enforced === false, 'each session attempt carries its stage, failure and transport; the list says what Rem0te cannot see', JSON.stringify(f));
    r = await req('GET', `/sessions/attempts?endpointId=${dev.REG.id}`, { s: S.ownerB });
    check(r.status === 404 || r.status === 403, "another customer's owner cannot read them", msg(r));
    r = await req('GET', '/sessions/attempts', { s: S.owner });
    check(r.status === 400, 'no endpointId: 400', msg(r));
  }

  section('"Active" is seen by the agent, recently');
  {
    const base = { tenantId: tenant.id, customerId: A.id, endpointId: dev.EARLY.id, technicianId: owner.id, launchRequestedAt: new Date() };
    const before = (await req('GET', '/sessions/stats', { s: S.owner })).body?.data;
    await prisma.supportSession.create({ data: { ...base, status: 'SESSION_STARTED', statusSource: 'technician', connectionConfirmedAt: new Date(), lastSignalAt: new Date() } });
    await prisma.supportSession.create({ data: { ...base, status: 'SESSION_STARTED', statusSource: 'endpoint_agent', connectionConfirmedAt: new Date(Date.now() - 3 * 3_600_000), lastSignalAt: new Date(Date.now() - 3 * 3_600_000) } });
    const mid = (await req('GET', '/sessions/stats', { s: S.owner })).body?.data;
    check(mid.active === before.active && mid.confirmedActive === before.confirmedActive + 2, "a technician's say-so and a confirmation unseen for hours are confirmed, not active", JSON.stringify({ before, mid }));
    await prisma.supportSession.create({ data: { ...base, status: 'SESSION_STARTED', statusSource: 'endpoint_agent', connectionConfirmedAt: new Date(), lastSignalAt: new Date() } });
    const after = (await req('GET', '/sessions/stats', { s: S.owner })).body?.data;
    check(after.active === before.active + 1, 'an agent confirmation seen just now is active', JSON.stringify(after));
  }

  section('Registered, but not answering: your own unconfirmed Connect beside a registered device (0.198.0)');
  {
    const na = await mkPc('NA', { reg: true });
    const ago = (ms) => new Date(Date.now() - ms);
    const base = { tenantId: tenant.id, customerId: A.id, endpointId: na.id, launchRequestedAt: ago(5 * 60_000), statusSource: 'connect_script' };
    let d = (await health(na.id)).body?.data;
    check(d?.transport?.state === 'registered' && d.connectNote === null, 'registered, no Connect yet: no note', JSON.stringify(d?.connectNote));
    await prisma.supportSession.create({ data: { ...base, technicianId: pat.id, status: 'CLIENT_OPENED', clientOpenedAt: ago(5 * 60_000), createdAt: ago(5 * 60_000) } });
    d = (await health(na.id)).body?.data;
    check(d.connectNote === null, "someone else's unconfirmed Connect is never shown: the note reads only the caller's own", JSON.stringify(d.connectNote));
    const mine = await prisma.supportSession.create({ data: { ...base, technicianId: owner.id, status: 'CLIENT_OPENED', clientOpenedAt: ago(30_000), createdAt: ago(40_000) } });
    d = (await health(na.id)).body?.data;
    check(d.connectNote === null, 'RustDesk opened 30 s ago: too soon to say', JSON.stringify(d.connectNote));
    await prisma.supportSession.update({ where: { id: mine.id }, data: { clientOpenedAt: ago(5 * 60_000), createdAt: ago(5 * 60_000) } });
    d = (await health(na.id)).body?.data;
    check(d.connectNote?.kind === 'registered_not_answering' && /^Registered, but not answering: your Connect 5 min ago/.test(d.connectNote.text)
      && /restart the device or its RustDesk service/.test(d.connectNote.text) && !/without Rem0te seeing it/.test(d.connectNote.text)
      && d.transport.state === 'registered' && d.checkIn.state === 'current',
      "opened five minutes ago, never confirmed, device registered: the note, beside the three facts (which are unchanged)", JSON.stringify(d.connectNote));
    await prisma.supportSession.update({ where: { id: mine.id }, data: { status: 'SESSION_STARTED', statusSource: 'endpoint_agent', connectionConfirmedAt: new Date(), lastSignalAt: new Date() } });
    d = (await health(na.id)).body?.data;
    check(d.connectNote === null, 'once the agent confirms the connection: no note', JSON.stringify(d.connectNote));
    await prisma.supportSession.create({ data: { ...base, technicianId: owner.id, status: 'CLIENT_OPENED', clientOpenedAt: ago(4 * 60_000), createdAt: ago(4 * 60_000) } });
    registered.delete(na.rid);
    await sleep(16_000); // the device page's live presence answer is reused for 15 s
    d = (await health(na.id)).body?.data;
    check(d.transport.state === 'not_registered' && d.connectNote === null, 'not registered: no note (Transport already says the device cannot be reached)', JSON.stringify({ t: d.transport.state, n: d.connectNote }));
    await prisma.supportSession.create({ data: { ...base, endpointId: dev.SILENT.id, technicianId: owner.id, status: 'CLIENT_OPENED', clientOpenedAt: ago(6 * 60_000), createdAt: ago(6 * 60_000) } });
    const sd = (await health(dev.SILENT.id)).body?.data;
    check(sd.checkIn.state === 'stale' && sd.connectNote?.kind === 'registered_not_answering' && /could have connected without Rem0te seeing it/.test(sd.connectNote.text),
      'agent silent as well: the note says Rem0te could not have confirmed the connection', JSON.stringify(sd.connectNote));
    const old = await prisma.supportSession.create({ data: { ...base, technicianId: owner.id, status: 'CLIENT_OPENED', clientOpenedAt: ago(3 * 3_600_000), createdAt: ago(3 * 3_600_000) } });
    check(!!old, '(an unconfirmed Connect three hours ago is outside the window; unit-remote-health.mjs proves the window)');
  }
}

let crashed = null;
try { await main(); }
catch (e) { crashed = e; console.error('\n\x1b[31mcrashed:\x1b[0m', e?.stack ?? e); if (api) console.error(api.log.slice(-2000)); }
finally {
  try {
    if (savedSettings?.created) await prisma.tenantSettings.delete({ where: { id: savedSettings.created } }).catch(() => {});
    else if (savedSettings) await prisma.tenantSettings.update({ where: { id: savedSettings.id }, data: { rustdeskRelayHost: savedSettings.rustdeskRelayHost, rustdeskPublicKey: savedSettings.rustdeskPublicKey } });
    const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
    const ids = eps.map((e) => e.id);
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.connectionGrant.deleteMany({ where: { endpointId: { in: ids } } }).catch(() => {});
    await prisma.supportSession.deleteMany({ where: { endpointId: { in: ids } } }).catch(() => {});
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } }).catch((e) => console.error('cleanup endpoints:', e.message));
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => {});
    await prisma.activityLog.updateMany({ where: { customerId: { in: created.businesses } }, data: { customerId: null } }).catch(() => {});
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('cleanup users:', e.message));
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch((e) => console.error('cleanup businesses:', e.message));
  } catch (e) { console.error('cleanup:', e.message); }
  if (api) api.kill('SIGTERM');
  for (const s of [hbbs, rdv, relay]) s.close();
  await prisma.$disconnect();
}
console.log(`\n${fail ? '\x1b[31m✗' : '\x1b[32m✓'} ${pass} passed, ${fail} failed\x1b[0m`);
if (failures.length) for (const f of failures) console.log('  - ' + f);
process.exit(fail || crashed ? 1 : 0);
