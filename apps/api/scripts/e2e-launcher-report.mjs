#!/usr/bin/env node
/**
 * End-to-end proof (0.200, §195) for the desktop launcher's report credential
 * (ra.launcher-transport-report):
 *
 *   - Redeeming a launcher link that names an open session hands out a report
 *     credential: 64 hex characters, only its SHA-256 stored, on the launcher
 *     token's row, five minutes from the redemption. A link with no session,
 *     or a second redemption, gets none.
 *   - POST /launcher/report takes it as a bearer header and records the
 *     launcher's stage reports on that one session's timeline: client
 *     opened (with what --config did), transport reports with the Connect
 *     script's closed reasons, and what became of the RustDesk process. The
 *     body cannot name another session.
 *   - Refused: no credential, an expired or revoked one, a Connect script's
 *     telemetry token, a launcher token, an unlisted or misplaced reason, a
 *     field the event does not take, and any event the launcher cannot see
 *     (connected, ended, consent). The credential is refused by every other
 *     route: the telemetry route, validate and a signed-in route.
 *   - Status truth: nothing the launcher says makes a session Connected or
 *     ended, and a launch failure after a confirmed connection ends nothing.
 *   - 0168's CHECKs: no credential outliving five minutes, none without a
 *     session, and the process fact only from the launcher.
 *
 * **No real launcher, RustDesk client or endpoint is used**: the launcher's
 * requests are made here, as the Rust launcher makes them.
 *
 * Self-contained: starts dist/main.js on port 4871 (4872–4879 reserved)
 * against a scratch or test database, and removes what it wrote.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/reboot_remote_scratch node scripts/e2e-launcher-report.mjs
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import { allowPasswordFallback } from './lib/password-fallback.mjs';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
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
const PORT = Number(process.env.LAUNCHER_REPORT_API_PORT ?? 4871);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
await allowPasswordFallback(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'launcher-report-e2e-password-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (t) => createHash('sha256').update(t).digest('hex');
const rid = () => String(100000000 + ((Math.random() * 899999999) | 0));

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', MONITOR_SWEEP: 'off',
  PUBLIC_API_URL: `http://127.0.0.1:${PORT}`, AGENT_AUTO_UPDATE: 'off',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
delete env.INTEGRATION_PEERS_FILE; delete env.UPDATE_REPO_DIR; delete env.MSA_GRANTS; delete env.STALE_SWEEP;
let api;
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`API did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body, bearer } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (bearer !== undefined) h.authorization = `Bearer ${bearer}`;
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

const created = { businesses: [], users: [] };
let savedSettings = null;

async function main() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic)');
  const first = await prisma.tenantSettings.findFirst({ orderBy: { createdAt: 'asc' } });
  savedSettings = first ? { id: first.id, rustdeskRelayHost: first.rustdeskRelayHost, rustdeskPublicKey: first.rustdeskPublicKey } : null;
  if (first) await prisma.tenantSettings.update({ where: { id: first.id }, data: { rustdeskRelayHost: '127.0.0.1', rustdeskPublicKey: 'A'.repeat(43) + '=' } });
  else savedSettings = { created: (await prisma.tenantSettings.create({ data: { tenantId: tenant.id, rustdeskRelayHost: '127.0.0.1', rustdeskPublicKey: 'A'.repeat(43) + '=' } })).id };
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LR Acme ${sfx}` } });
  created.businesses.push(A.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const owner = await prisma.user.create({ data: { email: `lr-owner-${sfx}@test.invalid`, passwordHash: hash, firstName: 'LR', lastName: 'Owner', status: 'ACTIVE' } });
  created.users.push(owner.id);
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id, capabilities: [] } });
  const ep = await prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: A.id, name: `LR-PC-${sfx}`, hostname: 'LR-PC', platform: 'Windows', status: 'ACTIVE',
    isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', deviceClass: 'WORKSTATION', lastSeenAt: new Date(), agentVersion: '0.198.0', updateChannel: 'legacy',
    rustdeskNode: { create: { tenantId: tenant.id, rustdeskId: rid(), agentSecretHash: sha(randomBytes(16).toString('hex')) } },
  } });
  check(true, 'one customer, its owner and one Windows computer with a RustDesk ID; the relay host is 127.0.0.1');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const S = await login(owner.email);
  const U = await up(S);

  /** A Connect, a launcher link for it, and the launcher's redemption. */
  const launch = async ({ session = true } = {}) => {
    let sid = null;
    if (session) {
      const c = await req('POST', `/endpoints/${ep.id}/connect`, { s: U });
      sid = c.body?.data?.sessionId;
      if (!sid) throw new Error(`connect: ${msg(c)}`);
    }
    const t = await req('POST', '/launcher/token', { s: U, body: { endpointId: ep.id, ...(sid ? { sessionId: sid } : {}) } });
    const token = t.body?.data?.token;
    if (!token) throw new Error(`launcher token: ${msg(t)}`);
    const v = await req('GET', '/launcher/validate', { bearer: token });
    return { sid, token, v, data: v.body?.data };
  };
  const report = (bearer, body) => req('POST', '/launcher/report', { bearer, body });
  const timeline = async (sid) => (await req('GET', `/sessions/${sid}`, { s: S })).body?.data?.timeline;

  section('Redemption hands out a report credential for its one session');
  const L = await launch();
  const rt = L.data?.reportToken;
  {
    check(L.v.status === 200 && /^[0-9a-f]{64}$/.test(rt ?? '') && L.data.sessionId === L.sid, 'validate returns a 64-hex report credential beside the session it is for', msg(L.v));
    const ttl = new Date(L.data.reportExpiresAt).getTime() - Date.now();
    check(ttl > 4 * 60_000 && ttl <= 5 * 60_000, 'it lives five minutes', String(ttl));
    check(L.data.relayHost === '127.0.0.1' && typeof L.data.rustdeskConfig === 'string', 'the host to probe comes from this server (relayHost), with the --config string', JSON.stringify(L.data));
    const row = await prisma.launcherToken.findFirst({ where: { supportSessionId: L.sid } });
    check(row?.reportTokenHash === sha(rt) && row.reportTokenHash !== rt && row.usedAt && row.reportExpiresAt.getTime() - row.usedAt.getTime() === 5 * 60_000,
      'only its SHA-256 is stored, on the spent launcher token\'s row, five minutes from the spend', JSON.stringify(row));
    const again = await req('GET', '/launcher/validate', { bearer: L.token });
    const row2 = await prisma.launcherToken.findFirst({ where: { supportSessionId: L.sid } });
    check(again.status === 401 && row2.reportTokenHash === row.reportTokenHash, 'a second redemption is refused and mints no second credential', msg(again));
    const N = await launch({ session: false });
    const nrow = await prisma.launcherToken.findFirst({ where: { token: sha(N.token) } });
    check(N.v.status === 200 && N.data && !('reportToken' in N.data) && nrow?.reportTokenHash === null, 'a link that names no session gets none', msg(N.v));
    const st = await prisma.supportSession.findUnique({ where: { id: L.sid } });
    check(st.status === 'LAUNCHER_ACKNOWLEDGED', 'redeeming is still the launcher acknowledging, nothing more', st.status);
  }

  section('The credential is refused everywhere else');
  {
    let r = await req('POST', '/sessions/telemetry', { body: { token: rt, event: 'client_opened' } });
    check(r.status === 400 || (r.status < 300 && r.body?.data?.accepted === false), 'the Connect script\'s telemetry route does not take it', msg(r));
    r = await req('GET', '/launcher/validate', { bearer: rt });
    check(r.status === 401, 'validate does not take it', msg(r));
    r = await req('GET', `/sessions/${L.sid}`, { bearer: rt });
    check(r.status === 401, 'a signed-in route does not take it', msg(r));
    r = await req('GET', '/auth/me', { bearer: rt });
    check(r.status === 401, '…nor the account route', msg(r));
    const cmd = await req('GET', `/endpoints/${ep.id}/connect.cmd?session=${L.sid}`, { s: U });
    const tel = cmd.text.match(/token = '([0-9a-f]{48})'/)?.[1];
    check(!!tel, '(a Connect script telemetry token for the same session)', `HTTP ${cmd.status}`);
    r = await report(tel, { event: 'client_opened' });
    check(r.status === 401, 'POST /launcher/report refuses that telemetry token', msg(r));
    r = await report(L.token, { event: 'client_opened' });
    check(r.status === 401, '…and the launcher token', msg(r));
    r = await report(undefined, { event: 'client_opened' });
    check(r.status === 401, '…and no credential', msg(r));
    r = await req('POST', '/launcher/report', { body: { event: 'client_opened', token: rt } });
    check(r.status === 400 || r.status === 401, '…and the credential in the body instead of the header', msg(r));
    r = await report(rt.toUpperCase(), { event: 'client_opened' });
    check(r.status === 401, '…and the credential in upper case', msg(r));
  }

  section('What the launcher can see, from closed lists');
  {
    let r = await report(rt, { event: 'client_opened', config: 'applied' });
    check(r.status === 200 && r.body?.data?.accepted === true && r.body.data.status === 'CLIENT_OPENED', 'RustDesk started: Client opened', msg(r));
    r = await report(rt, { event: 'transport_reported', reason: 'relay_unreachable' });
    check(r.status === 200 && r.body?.data?.applied === false, 'hbbr did not answer: recorded, and it moves no state', msg(r));
    await report(rt, { event: 'transport_reported', reason: 'relay_unreachable' });
    check(await prisma.supportSessionEvent.count({ where: { supportSessionId: L.sid, event: 'transport_reported', source: 'launcher' } }) === 1, '…once per reason');
    r = await report(rt, { event: 'client_process_observed', process: 'running', observedMs: 4000 });
    check(r.status === 200 && r.body?.data?.applied === false, 'RustDesk still running after four seconds: a fact, no state', msg(r));

    r = await report(rt, { event: 'transport_reported', reason: 'Relay_Unreachable' });
    check(r.status === 400, 'an unlisted reason is a 400, never repaired', msg(r));
    r = await report(rt, { event: 'transport_reported', reason: 'client_start_failed' });
    check(r.status === 400 && code(r) === 'BAD_REASON', 'a listed reason on the wrong event: 400 BAD_REASON', msg(r));
    r = await report(rt, { event: 'transport_reported' });
    check(r.status === 400 && code(r) === 'BAD_REASON', 'a transport report without a reason: 400', msg(r));
    r = await report(rt, { event: 'client_opened', reason: 'relay_unreachable' });
    check(r.status === 400 && code(r) === 'BAD_REASON', 'a reason on client_opened: 400', msg(r));
    r = await report(rt, { event: 'transport_reported', reason: 'relay_unreachable', process: 'running' });
    check(r.status === 400 && code(r) === 'BAD_REPORT', 'a field the event does not take: 400 BAD_REPORT', msg(r));
    r = await report(rt, { event: 'client_process_observed', process: 'running', exitCode: 0, observedMs: 10 });
    check(r.status === 400 && code(r) === 'BAD_REPORT', 'an exit code on a process still running: 400', msg(r));
    r = await report(rt, { event: 'client_process_observed', process: 'gone', observedMs: 10 });
    check(r.status === 400, 'an unlisted process state: 400', msg(r));
    r = await report(rt, { event: 'client_opened', config: 'perhaps' });
    check(r.status === 400, 'an unlisted --config outcome: 400', msg(r));
    for (const event of ['connection_confirmed', 'connected', 'disconnected', 'technician_completed', 'consent_granted', 'launcher_acknowledged']) {
      r = await report(rt, { event });
      check(r.status === 400, `"${event}" is not something the launcher can report: 400`, msg(r));
    }
    r = await report(rt, { event: 'client_opened', sessionId: 'someone-else' });
    check(r.status === 400, 'the body cannot name a session (unknown field: 400)', msg(r));

    const s = await prisma.supportSession.findUnique({ where: { id: L.sid } });
    check(s.status === 'CLIENT_OPENED' && s.connectionConfirmedAt === null && s.endedAt === null, 'after all of it: Client opened, never Connected and never ended', JSON.stringify({ st: s.status, c: s.connectionConfirmedAt, e: s.endedAt }));
    const t = await timeline(L.sid);
    check(t?.current === 'transport' || t?.current === 'client_opened', 'the timeline\'s stage is the launcher\'s last', t?.current);
    check(t?.steps?.some((x) => x.step === 'client_opened' && x.by === 'the launcher') && !t.steps.some((x) => x.step === 'connected'),
      'the timeline: Client opened, said by the launcher; no Connected', JSON.stringify(t?.steps));
    check(t?.transport?.length === 1 && t.transport[0].reason === 'relay_unreachable' && t.transport[0].by === 'the launcher', 'the transport report says it came from the launcher', JSON.stringify(t?.transport));
    check(t?.client?.process === 'running' && t.client.config === 'applied' && /still running 4 s/.test(t.client.text) && /not reported/.test(t.client.text) && t.client.by === 'the launcher',
      'what the launcher saw of RustDesk, and that what RustDesk showed is not reported', JSON.stringify(t?.client));
    check(t?.consent?.enforced === false && t.cannotSee.length === 4 && t.cannotSee.some((c) => /launcher watches the process it started for a few seconds only/.test(c)),
      'consent not enforced, and what Rem0te cannot see names the launcher\'s limits', JSON.stringify(t?.cannotSee));
  }

  section('Bound to one session');
  {
    const M = await launch();
    const rt2 = M.data?.reportToken;
    check(/^[0-9a-f]{64}$/.test(rt2 ?? '') && rt2 !== rt, 'a second Connect gets its own credential');
    const before = await prisma.supportSessionEvent.count({ where: { supportSessionId: L.sid } });
    let r = await report(rt2, { event: 'client_launch_failed', reason: 'client_start_failed', detail: 'program not found\u0007' });
    check(r.status === 200 && r.body?.data?.status === 'FAILED', 'RustDesk could not be started: that session fails with the listed reason', msg(r));
    check(await prisma.supportSessionEvent.count({ where: { supportSessionId: L.sid } }) === before, '…and nothing was written to the first session');
    const ev = await prisma.supportSessionEvent.findFirst({ where: { supportSessionId: M.sid, event: 'client_launch_failed' } });
    check(ev?.source === 'launcher' && ev.metadata?.reason === 'client_start_failed' && ev.metadata?.detail === 'program not found', 'stored as the launcher\'s, the detail printable only', JSON.stringify(ev));
    const t = await timeline(M.sid);
    check(t?.current === 'failed' && t.failure?.reason === 'client_start_failed' && t.failure.by === 'the launcher', 'the timeline: failed, said by the launcher', JSON.stringify(t?.failure));
    r = await report(rt2, { event: 'client_opened' });
    check(r.status === 200 && r.body?.data?.applied === false && r.body.data.status === 'FAILED', 'a late client_opened does not reopen a failed session', msg(r));
  }

  section('A launch failure after a confirmed connection ends nothing');
  {
    const C = await launch();
    await prisma.supportSession.update({ where: { id: C.sid }, data: { status: 'SESSION_STARTED', statusSource: 'endpoint_agent', connectionConfirmedAt: new Date(), lastSignalAt: new Date(), statusChangedAt: new Date() } });
    const r = await report(C.data.reportToken, { event: 'client_launch_failed', reason: 'client_start_failed' });
    const s = await prisma.supportSession.findUnique({ where: { id: C.sid } });
    const ev = await prisma.supportSessionEvent.findFirst({ where: { supportSessionId: C.sid, event: 'client_launch_failed' } });
    check(r.status === 200 && r.body?.data?.applied === false && s.status === 'SESSION_STARTED' && s.endedAt === null && ev?.applied === false,
      'the agent-confirmed session stays confirmed; the report is on the timeline, not applied', JSON.stringify({ r: r.body, st: s.status, ev: ev?.applied }));
  }

  section('Expiry and revocation');
  {
    const E = await launch();
    const row = await prisma.launcherToken.findFirst({ where: { supportSessionId: E.sid } });
    await prisma.launcherToken.update({ where: { id: row.id }, data: { reportExpiresAt: new Date(Date.now() - 1000) } });
    let r = await report(E.data.reportToken, { event: 'client_opened' });
    check(r.status === 401, 'an expired credential: 401', msg(r));
    check((await prisma.supportSession.findUnique({ where: { id: E.sid } })).clientOpenedAt === null, '…and nothing was recorded');
    const R = await launch();
    const rrow = await prisma.launcherToken.findFirst({ where: { supportSessionId: R.sid } });
    const rv = await req('PATCH', `/launcher/token/${rrow.id}/revoke`, { s: U });
    r = await report(R.data.reportToken, { event: 'client_opened' });
    check(rv.status === 200 && r.status === 401, 'revoking the launcher token revokes its report credential', msg(r));
  }

  section('A closed session gets no credential');
  {
    const c = await req('POST', `/endpoints/${ep.id}/connect`, { s: U });
    const sid = c.body?.data?.sessionId;
    const t = await req('POST', '/launcher/token', { s: U, body: { endpointId: ep.id, sessionId: sid } });
    await req('PATCH', `/sessions/${sid}/cancel`, { s: S });
    const v = await req('GET', '/launcher/validate', { bearer: t.body?.data?.token });
    const row = await prisma.launcherToken.findFirst({ where: { supportSessionId: sid } });
    check(!v.body?.data?.reportToken && row?.reportTokenHash === null, 'redeeming a link for a canceled session hands out no report credential', msg(v));
  }

  section('0168 holds it in the database');
  {
    const row = await prisma.launcherToken.findFirst({ where: { supportSessionId: L.sid } });
    let err = null;
    try { await prisma.launcherToken.update({ where: { id: row.id }, data: { reportExpiresAt: new Date(row.usedAt.getTime() + 10 * 60_000) } }); } catch (e) { err = e; }
    check(/LauncherToken_report_bounded|check constraint/i.test(String(err?.message)), 'a credential living past five minutes is refused', String(err?.message).slice(0, 200));
    err = null;
    const loose = await prisma.launcherToken.findFirst({ where: { supportSessionId: null, userId: owner.id } });
    try { await prisma.launcherToken.update({ where: { id: loose.id }, data: { reportTokenHash: sha('x' + sfx), reportExpiresAt: loose.usedAt ?? new Date() } }); } catch (e) { err = e; }
    check(/LauncherToken_report_bounded|check constraint/i.test(String(err?.message)), 'a credential on a token that names no session is refused', String(err?.message).slice(0, 200));
    err = null;
    try { await prisma.supportSessionEvent.create({ data: { supportSessionId: L.sid, event: 'client_process_observed', source: 'technician', applied: false, dedupeKey: `x:${sfx}`, metadata: { process: 'running' } } }); } catch (e) { err = e; }
    check(/SupportSessionEvent_client_process_listed|check constraint/i.test(String(err?.message)), 'the process fact from anyone but the launcher is refused', String(err?.message).slice(0, 200));
    err = null;
    try { await prisma.supportSessionEvent.create({ data: { supportSessionId: L.sid, event: 'transport_reported', source: 'launcher', applied: false, dedupeKey: `y:${sfx}`, metadata: { reason: 'consent_declined' } } }); } catch (e) { err = e; }
    check(/SupportSessionEvent_reason_listed|check constraint/i.test(String(err?.message)), '0152 still refuses an unlisted transport reason', String(err?.message).slice(0, 200));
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
    await prisma.launcherToken.deleteMany({ where: { userId: { in: created.users } } }).catch(() => {});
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
  await prisma.$disconnect();
}
console.log(`\n${fail ? '\x1b[31m✗' : '\x1b[32m✓'} ${pass} passed, ${fail} failed\x1b[0m`);
if (failures.length) for (const f of failures) console.log('  - ' + f);
process.exit(fail || crashed ? 1 : 0);
