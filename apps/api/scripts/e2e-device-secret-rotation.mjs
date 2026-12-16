#!/usr/bin/env node
/**
 * End-to-end proof of device-secret rotation without re-enrolling (0.201,
 * §198, sec.agent-device-secret-rotation), against a real API and database:
 *
 *   - who may ask: someone who may edit the computer (an owner), not someone
 *     who may only view it, not another business, not anonymously; a
 *     computer with no rotation-capable agent is refused; asking twice is
 *     one request and one audit row; no step-up is asked (none of the
 *     comparable credential actions asks for one, §198);
 *   - the heartbeat says `rotateSecret` only to an authenticated agent
 *     heartbeat that can rotate, never to an installer check-in, and not
 *     while a signed plan is in flight to the computer;
 *   - the protocol: proposal under the current secret (digest only),
 *     confirm with the new one; the old secret works until the confirm and
 *     is refused everywhere after it, audited `secret_retired` and never
 *     recorded as a candidate; a lost answer at either step is recovered by
 *     asking again; an unknown, short or cancelled secret is refused;
 *   - no secret and no digest of one in any console answer, audit row or the
 *     API's log;
 *   - the real Linux agent (generated script, real sh and curl) rotates,
 *     survives a lost confirm answer both ways (before and after the server
 *     swapped), drops a secret the server does not know, and keeps its files
 *     0600 in a 0700 directory; the macOS agent carries the same fragment;
 *   - the real Windows heartbeat blocks (extracted from the served script,
 *     run under pwsh with heartbeat.dat in a temporary directory) rotate,
 *     finish a rotation whose confirm answer was lost, and drop an unknown
 *     pending secret. Needs pwsh (PWSH, or pwsh on PATH; the CI image has it).
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-device-secret-rotation.mjs
 *
 * Writes its own businesses, people and computers. Scratch database only.
 * Simulated agents and a real API: not a real computer.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn, spawnSync, execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.ROTATION_API_PORT ?? 4884);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const VERSION = JSON.parse(fs.readFileSync(path.resolve(here, '..', '..', '..', 'version.json'), 'utf8')).version;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'rotation-e2e-password-123';
const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'rem0te-rotation-e2e-'));
const PWSH = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const rid = () => String(100000000 + ((Math.random() * 899999999) | 0));
const newSecret = () => randomBytes(32).toString('base64url');

// Every secret this suite makes or an agent made, for the leak check at the end.
const secrets = new Set();
const remember = (s) => { if (s) secrets.add(s); return s; };
// Every console and device answer, for the same check.
const answers = [];
// Every computer this suite enrolled, archived when it ends.
const enrolled = [];

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), AUDIT_SEALER: 'off', AGENT_AUTO_UPDATE: 'off',
  MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off',
  CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off',
  INTEGRATION_REQUEST_SWEEP: 'off', WARRANTY_SWEEP: 'off', AUTOMATION_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off',
  SECURITY_WEBHOOK_SWEEP: 'off', SSO_SESSION_SWEEP: 'off', SECURITY_POLICY_SWEEP: 'off', ROTATE_AFTER_USE_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off',
  SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off', TERMINAL_SWEEP: 'off', MDM_SWEEP: 'off', SNAPSHOT_SWEEP: 'off',
};
let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  answers.push(text);
  return { status: r.status, body: j, data: j?.data };
}
async function login(email, { stepUp = false } = {}) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  if (stepUp) {
    const u = await fetch(`${API}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip, cookie: s.cookie }, body: JSON.stringify({ password: PW }) });
    const su = (u.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
    if (u.status !== 200 || !su) throw new Error(`step-up ${email}: ${u.status} ${await u.text()}`);
    s.minting = `${s.cookie}; step_up=${su[1]}`;
  }
  return s;
}
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const node = (rustdeskId) => prisma.rustdeskNode.findUnique({ where: { rustdeskId } });
const audits = (endpointId, action) => prisma.activityLog.findMany({ where: { resourceId: endpointId, ...(action ? { action } : {}) }, orderBy: { createdAt: 'asc' } });
async function auditsEventually(endpointId, action, n) {
  for (let i = 0; i < 20; i++) { const a = await audits(endpointId, action); if (a.length >= n) return a; await sleep(150); }
  return audits(endpointId, action);
}
// A Windows agent's heartbeat as heartbeat.ps1 sends it: live state, and the rotation protocol.
const beat = (d, secret, extra = {}) => req('POST', '/enrollment/heartbeat', { body: {
  rustdeskId: d.rid, agentSecret: secret, platform: 'Windows', hostname: d.host, loggedOnUser: '', uptimeSeconds: 1000, agentSecretRotation: 1, ...extra,
} });
const propose = (d, secret, next) => req('POST', '/enrollment/rotate-secret', { body: { rustdeskId: d.rid, agentSecret: secret, newSecretSha256: sha(next) } });
const confirm = (d, next) => req('POST', '/enrollment/rotate-secret/confirm', { body: { rustdeskId: d.rid, agentSecret: next } });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const ts = await prisma.tenantSettings.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!ts) throw new Error('seed the scratch database first: no tenant settings');
  if (!ts.rustdeskRelayHost || !ts.rustdeskPublicKey) {
    await prisma.tenantSettings.update({ where: { id: ts.id }, data: { rustdeskRelayHost: ts.rustdeskRelayHost || 'relay.scratch.example.com', rustdeskPublicKey: ts.rustdeskPublicKey || randomBytes(32).toString('base64') } });
  }
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): businesses Acme and Birch; an owner each, and an Acme user who may only view');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `ROT Acme ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `ROT Birch ${sfx}` } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = (tag) => prisma.user.create({ data: { email: `rot-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'ROT', lastName: tag, status: 'ACTIVE' } });
  const owen = await mkUser('owen'), uma = await mkUser('uma'), bea = await mkUser('bea');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: uma.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  await prisma.membership.create({ data: { userId: bea.id, tenantId: tenant.id, customerId: birch.id, roleId: roleOwner.id } });

  const busy = await fetch(`${API}/health`).then(() => true, () => false);
  if (busy) throw new Error(`port ${PORT} is already in use; set ROTATION_API_PORT to a free port`);
  startApi();
  await waitUp();
  const S = { owen: await login(owen.email, { stepUp: true }), uma: await login(uma.email), bea: await login(bea.email) };
  const mint = async () => {
    const r = await fetch(`${API}/enrollment/tokens`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': S.owen.ip, cookie: S.owen.minting }, body: JSON.stringify({ businessId: acme.id }) });
    const j = await r.json(); if (!j?.data?.token) throw new Error(`token: ${r.status} ${JSON.stringify(j)}`);
    return j.data.token;
  };
  const enrol = async (host, platform = 'Windows') => {
    const d = { rid: rid(), host, secret: remember(newSecret()) };
    const r = await req('POST', '/enrollment/claim', { body: { token: await mint(), rustdeskId: d.rid, hostname: host, platform, password: 'Perm2Pass9x', agentSecret: d.secret } });
    if (r.status !== 200) throw new Error(`claim: ${msg(r)}`);
    d.id = r.data?.endpoint?.id;
    if (d.id) enrolled.push(d.id);
    return d;
  };

  // ── Who may ask ───────────────────────────────────────────────────────────
  section('Asking: who may, and for which agent');
  const W = await enrol(`ROT-W-${sfx}`);
  // Every Acme user may see it, so a refusal below is about the right to edit, not visibility.
  await prisma.endpoint.update({ where: { id: W.id }, data: { accessMode: 'COMPANY_WIDE' } });
  let r = await req('POST', `/endpoints/${W.id}/rotate-device-secret`, { s: S.owen });
  check(r.status === 400 && code(r) === 'AGENT_CANNOT_ROTATE', 'refused while the computer\'s agent has not said it can rotate', msg(r));
  r = await beat(W, W.secret);
  check(r.status === 200 && r.data?.authenticated === true && !r.data?.rotateSecret, 'a heartbeat that can rotate is accepted, and nothing is asked of it yet', msg(r));
  check((await node(W.rid)).secretRotationProtocol === 1, 'the agent\'s rotation protocol is recorded from its heartbeat');
  r = await req('POST', `/endpoints/${W.id}/rotate-device-secret`, { s: S.uma });
  check(r.status === 403, 'refused for an Acme user who may only view the computer (403)', msg(r));
  r = await req('POST', `/endpoints/${W.id}/rotate-device-secret`, { s: S.bea });
  check(r.status === 403 || r.status === 404, 'refused for Birch\'s owner (403/404)', msg(r));
  r = await req('POST', `/endpoints/${W.id}/rotate-device-secret`);
  check(r.status === 401, 'refused without a session (401)', msg(r));
  r = await req('DELETE', `/endpoints/${W.id}/rotate-device-secret`, { s: S.uma });
  check(r.status === 403, 'withdrawing is refused the same way for a viewer', msg(r));
  check((await node(W.rid)).secretRotationRequestedAt === null && (await audits(W.id, 'ENDPOINT_DEVICE_SECRET_ROTATION_REQUESTED')).length === 0, 'none of the refusals asked for anything or wrote a request row');
  // S.owen.cookie carries no step-up proof: the owner asks with the session alone.
  r = await req('POST', `/endpoints/${W.id}/rotate-device-secret`, { s: S.owen });
  check(r.status === 200 && r.data?.requested === true && r.data?.alreadyRequested === false, 'the owner asks, with no step-up (as for rotating the RustDesk password)', msg(r));
  r = await req('POST', `/endpoints/${W.id}/rotate-device-secret`, { s: S.owen });
  check(r.status === 200 && r.data?.alreadyRequested === true, 'asking again is the same request', msg(r));
  let a = await auditsEventually(W.id, 'ENDPOINT_DEVICE_SECRET_ROTATION_REQUESTED', 1);
  check(a.length === 1 && a[0].actorId === owen.id && a[0].customerId === acme.id, 'one ENDPOINT_DEVICE_SECRET_ROTATION_REQUESTED row, the owner\'s, in Acme', JSON.stringify(a.map((x) => [x.actorId, x.customerId])));
  r = await req('GET', `/endpoints/${W.id}/inventory`, { s: S.uma });
  const sr = r.data?.secretRotation;
  check(r.status === 200 && sr?.supported === true && !!sr?.requestedAt && sr?.proposedAt === null && sr?.rotatedAway === false, 'the device page (a viewer\'s too) shows the request as times and flags', `${msg(r)} ${JSON.stringify(sr)}`);

  // ── What the heartbeat says ────────────────────────────────────────────────
  section('The heartbeat says rotateSecret only to the agent that can act on it');
  r = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: W.rid, agentSecret: W.secret, platform: 'Windows', agentVersion: VERSION } });
  check(r.status === 200 && !r.data?.rotateSecret, 'not to an installer\'s check-in (no live state)', msg(r));
  r = await beat(W, W.secret, { agentSecretRotation: undefined });
  check(r.status === 200 && !r.data?.rotateSecret, 'not to a heartbeat that does not say it can rotate', msg(r));
  r = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: W.rid, platform: 'Windows', uptimeSeconds: 5, agentSecretRotation: 1 } });
  check(r.status === 401 && !r.data?.rotateSecret, 'not to a heartbeat without the secret (401)', msg(r));
  const jobId = randomBytes(16).toString('hex');
  await prisma.actionJob.create({ data: {
    id: jobId, tenantId: tenant.id, customerId: acme.id, endpointId: W.id, actionId: 'windows.service.start', actionVersion: 1, params: {}, reason: `fixture ${sfx}`,
    origin: 'technician', via: 'portal', requestedById: owen.id, status: 'DISPATCHED', risk: 'low', approvalsRequired: 1, customerSignoff: false,
    notBefore: new Date(Date.now() - 3600_000), notAfter: new Date(Date.now() + 3600_000), plan: {}, digest: randomBytes(16).toString('hex'), approvalUrl: 'https://approve.example.com/x',
    targets: { create: [{ endpointId: W.id, status: 'DISPATCHED', dispatchedAt: new Date() }] },
  } });
  r = await beat(W, W.secret);
  check(r.status === 200 && !r.data?.rotateSecret, 'held while a signed plan is in flight to the computer (it names the current secret\'s digest)', msg(r));
  await prisma.actionTarget.updateMany({ where: { jobId }, data: { status: 'UNKNOWN', statusReason: 'fixture' } });
  r = await beat(W, W.secret);
  check(r.status === 200 && r.data?.rotateSecret === true, 'told once nothing is in flight', msg(r));
  check(!JSON.stringify(r.body).includes(sha(W.secret)) && Object.keys(r.data ?? {}).filter((k) => /secret/i.test(k)).join() === 'rotateSecret', 'the answer carries a flag, never a value or a digest');

  // ── The protocol ───────────────────────────────────────────────────────────
  section('Propose under the current secret, confirm with the new one');
  const W1 = remember(newSecret());
  r = await propose(W, remember(newSecret()), W1);
  check(r.status === 401, 'a proposal under a secret that is not the current one is refused (401)', msg(r));
  r = await propose(W, W.secret, W1);
  check(r.status === 200 && r.data?.accepted === true, 'the agent proposes the new secret\'s digest under the current one', msg(r));
  r = await propose(W, W.secret, W1);
  check(r.status === 200 && r.data?.accepted === true, 'the same proposal again (its answer was lost) is accepted again', msg(r));
  a = await auditsEventually(W.id, 'ENDPOINT_DEVICE_SECRET_ROTATION_PROPOSED', 1);
  check(a.length === 1 && a[0].actorId === null, 'one ENDPOINT_DEVICE_SECRET_ROTATION_PROPOSED row (the device\'s, no person)', String(a.length));
  let n = await node(W.rid);
  check(n.pendingSecretHash === sha(W1) && n.agentSecretHash === sha(W.secret), 'the server keeps the digest as pending; the bound secret is unchanged');
  r = await beat(W, W.secret);
  check(r.status === 200 && r.data?.authenticated === true, 'the current secret still works while the new one is unconfirmed', msg(r));
  r = await req('POST', '/enrollment/command-result', { body: { rustdeskId: W.rid, agentSecret: W1, commandId: 'x', ok: true } });
  check(r.status === 401, 'the unconfirmed secret works nowhere but the confirm route (command-result 401)', msg(r));
  r = await req('POST', '/enrollment/chat/poll', { body: { rustdeskId: W.rid, agentSecret: W1 } });
  check(r.status === 401, '… nor on the chat poll (401)', msg(r));
  r = await confirm(W, 'short-secret-1234567890');
  check(r.status === 400, 'a new secret shorter than 32 characters is refused (400)', msg(r));
  r = await confirm(W, remember(newSecret()));
  check(r.status === 401, 'a secret that is neither pending nor current is refused (401)', msg(r));
  check((await node(W.rid)).agentSecretHash === sha(W.secret), 'and changed nothing');
  r = await confirm(W, W1);
  check(r.status === 200 && r.data?.confirmed === true, 'the agent presents the new secret: confirmed', msg(r));
  n = await node(W.rid);
  check(n.agentSecretHash === sha(W1) && n.retiredSecretHash === sha(W.secret) && n.pendingSecretHash === null && n.secretRotationRequestedAt === null,
    'the new secret is bound, the old one retired, the request and the proposal cleared');
  r = await confirm(W, W1);
  check(r.status === 200 && r.data?.confirmed === true, 'confirming again (the answer was lost) is confirmed again, so the agent is not locked out', msg(r));
  a = await auditsEventually(W.id, 'ENDPOINT_DEVICE_SECRET_ROTATED', 1);
  check(a.length === 1 && a[0].metadata?.requestedById === owen.id, 'one ENDPOINT_DEVICE_SECRET_ROTATED row, naming who asked', JSON.stringify(a.map((x) => x.metadata)));

  section('After the confirm the old secret is refused everywhere, and is never a candidate');
  const W0 = W.secret; W.secret = W1;
  r = await beat(W, W0);
  check(r.status === 401, 'a heartbeat with the old secret is refused (401)', msg(r));
  r = await propose(W, W0, remember(newSecret()));
  check(r.status === 401, 'a proposal under the old secret is refused (401)', msg(r));
  r = await req('POST', '/enrollment/command-result', { body: { rustdeskId: W.rid, agentSecret: W0, commandId: 'x', ok: true } });
  check(r.status === 401, 'command-result with the old secret is refused (401)', msg(r));
  n = await node(W.rid);
  check(n.candidateSecretHash === null && !!n.retiredSecretSeenAt, 'the old secret was not recorded as a candidate; when it was offered is');
  a = await auditsEventually(W.id, 'ENDPOINT_HEARTBEAT_REJECTED', 1);
  check(a.some((x) => x.metadata?.reason === 'secret_retired'), 'the refusal is audited as secret_retired', JSON.stringify(a.map((x) => x.metadata?.reason)));
  r = await req('POST', `/endpoints/${W.id}/accept-device-secret`, { s: S.owen });
  check(r.status === 400, 'there is nothing an operator could accept (400)', msg(r));
  r = await req('GET', `/endpoints/${W.id}/inventory`, { s: S.owen });
  check(r.data?.secretRotation?.rotatedAway === true && !!r.data?.secretRotation?.retiredSecretSeenAt && r.data?.secretMismatch === null, 'the device page says it was rotated and that the old secret was offered', JSON.stringify(r.data?.secretRotation));
  r = await beat(W, W.secret);
  check(r.status === 200 && r.data?.authenticated === true && !r.data?.rotateSecret, 'the new secret heartbeats, and nothing more is asked', msg(r));

  section('Without a request, or after one is withdrawn, nothing rotates');
  r = await propose(W, W.secret, remember(newSecret()));
  check(r.status === 200 && r.data?.accepted === false && r.data?.reason === 'not_requested', 'a proposal nobody asked for is refused', msg(r));
  r = await req('POST', `/endpoints/${W.id}/rotate-device-secret`, { s: S.owen });
  check(r.status === 200 && r.data?.requested === true, 'asked again', msg(r));
  const W2 = remember(newSecret());
  r = await propose(W, W.secret, W2);
  check(r.data?.accepted === true, 'proposed', msg(r));
  r = await propose(W, W.secret, W.secret);
  check(r.data?.accepted === false && r.data?.reason === 'not_new', 'the current secret is not a new one', msg(r));
  r = await req('DELETE', `/endpoints/${W.id}/rotate-device-secret`, { s: S.owen });
  check(r.status === 200 && r.data?.canceled === true, 'the owner withdraws it', msg(r));
  a = await auditsEventually(W.id, 'ENDPOINT_DEVICE_SECRET_ROTATION_CANCELED', 1);
  check(a.length === 1 && a[0].metadata?.proposed === true, 'one ENDPOINT_DEVICE_SECRET_ROTATION_CANCELED row, saying a proposal went with it');
  r = await confirm(W, W2);
  check(r.status === 401, 'the withdrawn proposal cannot be confirmed (401)', msg(r));
  r = await beat(W, W.secret);
  check(r.status === 200 && !r.data?.rotateSecret, 'the agent keeps its secret and is asked for nothing', msg(r));

  // ── The Linux agent ──────────────────────────────────────────────────────
  section('The real Linux agent rotates, and survives lost answers');
  const L = await enrol(`rot-lx-${sfx}`, 'linux');
  const linux = await import(path.join(dist, 'public/linux-agent.js'));
  const macos = await import(path.join(dist, 'public/macos-agent.js'));
  const posix = await import(path.join(dist, 'public/posix-agent.js'));
  const agentText = linux.buildLinuxAgentScript(VERSION);
  const macText = macos.buildMacosAgentScript(VERSION);
  check(agentText.includes(posix.POSIX_ROTATE) && macText.includes(posix.POSIX_ROTATE), 'the Linux and macOS agents carry the same rotation fragment');
  for (const [name, text] of [['linux', agentText], ['macos', macText]]) {
    const f = path.join(ROOT, `agent-${name}.sh`); fs.writeFileSync(f, text);
    let err = ''; try { execFileSync('sh', ['-n', f], { stdio: 'pipe' }); } catch (e) { err = String(e.stderr); }
    check(!err, `the ${name} agent parses (sh -n)`, err);
  }
  const sb = path.join(ROOT, 'lx'); fs.mkdirSync(path.join(sb, 'bin'), { recursive: true }); fs.mkdirSync(path.join(sb, 'tmp'));
  const agentPath = path.join(sb, 'rem0te-agent'); fs.writeFileSync(agentPath, agentText, { mode: 0o755 });
  const secretFile = path.join(sb, 'secret'); fs.writeFileSync(secretFile, L.secret, { mode: 0o600 });
  fs.writeFileSync(path.join(sb, 'agent.conf'), `API_BASE=${API}\n`);
  fs.writeFileSync(path.join(sb, 'RustDesk.toml'), `id = '${L.rid}'\n`, { mode: 0o600 });
  const rotDir = path.join(sb, 'rot');
  const realCurl = execFileSync('sh', ['-c', 'command -v curl'], { encoding: 'utf8' }).trim();
  // A curl that loses the confirm's answer once, on request: before the server saw it, or after.
  const mode = path.join(sb, 'curl-mode');
  fs.writeFileSync(path.join(sb, 'bin', 'curl'), `#!/bin/sh
m=''
for a in "$@"; do case "$a" in */rotate-secret/confirm) m=$(cat '${mode}' 2>/dev/null); rm -f '${mode}';; esac; done
case "$m" in
  before) printf '000'; exit 7;;
  after) '${realCurl}' "$@" >/dev/null 2>&1; printf '000'; exit 7;;
esac
exec '${realCurl}' "$@"
`, { mode: 0o755 });
  for (const c of ['rustdesk', 'systemctl', 'reboot', 'shutdown']) fs.writeFileSync(path.join(sb, 'bin', c), `#!/bin/sh\necho "${c} $*" >> '${path.join(sb, 'markers.log')}'\n`, { mode: 0o755 });
  const runLx = () => new Promise((resolve) => {
    const p = spawn('sh', [agentPath], { cwd: sb, env: {
      PATH: `${path.join(sb, 'bin')}:${process.env.PATH}`, HOME: sb, TMPDIR: path.join(sb, 'tmp'), LANG: 'C',
      REM0TE_AGENT_CONF: path.join(sb, 'agent.conf'), REM0TE_AGENT_SECRET_FILE: secretFile, REM0TE_AGENT_ROT_DIR: rotDir,
      REM0TE_RUSTDESK_CONFIG: path.join(sb, 'RustDesk.toml'),
    }, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = ''; p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { out += d; });
    p.on('exit', (c) => resolve({ code: c, out }));
  });
  const cur = () => (fs.existsSync(path.join(rotDir, 'secret.current')) ? fs.readFileSync(path.join(rotDir, 'secret.current'), 'utf8') : null);
  const nxt = () => (fs.existsSync(path.join(rotDir, 'secret.next')) ? fs.readFileSync(path.join(rotDir, 'secret.next'), 'utf8') : null);
  const outs = [];
  let run = await runLx(); outs.push(run.out);
  check(run.code === 0 && /heartbeat ok/.test(run.out) && (await node(L.rid)).secretRotationProtocol === 1, 'the agent heartbeats and says it can rotate', run.out.slice(-400));
  r = await req('POST', `/endpoints/${L.id}/rotate-device-secret`, { s: S.owen });
  check(r.status === 200, 'the owner asks the Linux computer to rotate', msg(r));
  run = await runLx(); outs.push(run.out);
  const L1 = remember(cur());
  n = await node(L.rid);
  check(run.code === 0 && /device secret rotated/.test(run.out) && !!L1 && L1.length === 43 && L1 !== L.secret, 'the agent made a 43-character secret and rotated in one run', run.out.slice(-400));
  check(n.agentSecretHash === sha(L1) && n.retiredSecretHash === sha(L.secret) && nxt() === null, 'the server holds the new secret\'s digest and retired the old; nothing is left pending');
  check((fs.statSync(rotDir).mode & 0o777) === 0o700 && (fs.statSync(path.join(rotDir, 'secret.current')).mode & 0o777) === 0o600 && fs.readFileSync(secretFile, 'utf8') === L.secret,
    'its directory is 0700, the secret 0600; the installer\'s file is untouched (read-only to the agent under systemd)');
  run = await runLx(); outs.push(run.out);
  check(run.code === 0 && /heartbeat ok/.test(run.out) && !/refused/.test(run.out), 'the next run authenticates with the rotated secret', run.out.slice(-300));
  r = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: L.rid, agentSecret: L.secret, platform: 'linux', uptimeSeconds: 9 } });
  check(r.status === 401, 'the installer\'s old secret is refused (401)', msg(r));

  r = await req('POST', `/endpoints/${L.id}/rotate-device-secret`, { s: S.owen });
  check(r.status === 200, 'asked again', msg(r));
  fs.writeFileSync(mode, 'before');
  run = await runLx(); outs.push(run.out);
  const L2 = remember(nxt());
  n = await node(L.rid);
  check(!!L2 && cur() === L1 && n.agentSecretHash === sha(L1) && n.pendingSecretHash === sha(L2), 'confirm answer lost before the server saw it: both secrets kept, the current one still bound', JSON.stringify({ next: !!L2 }));
  run = await runLx(); outs.push(run.out);
  n = await node(L.rid);
  check(/device secret rotated/.test(run.out) && cur() === L2 && nxt() === null && n.agentSecretHash === sha(L2), 'the next run confirms it first, then heartbeats with it', run.out.slice(-300));

  r = await req('POST', `/endpoints/${L.id}/rotate-device-secret`, { s: S.owen });
  check(r.status === 200, 'and again', msg(r));
  fs.writeFileSync(mode, 'after');
  run = await runLx(); outs.push(run.out);
  const L3 = remember(nxt());
  n = await node(L.rid);
  check(!!L3 && cur() === L2 && n.agentSecretHash === sha(L3) && n.retiredSecretHash === sha(L2), 'confirm answer lost after the server swapped: the server holds the new secret, the agent still the old one beside it');
  run = await runLx(); outs.push(run.out);
  check(/device secret rotated/.test(run.out) && /heartbeat ok/.test(run.out) && cur() === L3 && nxt() === null, 'the next run is not locked out: the confirm is answered again and the new secret used', run.out.slice(-300));

  fs.writeFileSync(path.join(rotDir, 'secret.next'), remember(newSecret()), { mode: 0o600 });
  run = await runLx(); outs.push(run.out);
  check(/does not know the new device secret/.test(run.out) && nxt() === null && cur() === L3 && /heartbeat ok/.test(run.out), 'a pending secret the server does not know is dropped (401) and the current one kept', run.out.slice(-300));
  fs.writeFileSync(path.join(rotDir, 'secret.next'), remember(newSecret()), { mode: 0o644 });
  run = await runLx(); outs.push(run.out);
  check(nxt() === null && /heartbeat ok/.test(run.out), 'a pending secret others can read is dropped unsent', run.out.slice(-300));
  check(!fs.existsSync(path.join(sb, 'markers.log')) && fs.readdirSync(path.join(sb, 'tmp')).length === 0, 'nothing on the marker list ran, and the temp directory was cleaned');
  check(outs.every((o) => [...secrets].every((s) => !o.includes(s))), 'no secret in the agent\'s output');

  // ── The Windows heartbeat ────────────────────────────────────────────────
  section('The Windows heartbeat\'s rotation blocks, under pwsh');
  const ws = await import(path.join(dist, 'public/windows-script.js'));
  const legacy = ws.buildLegacyWindowsScript({ version: '1.4.2', host: 'relay.example.com', key: randomBytes(32).toString('base64'), agentVersion: VERSION, fallbackVersion: '1.4.2' });
  const signed = ws.buildSignedWindowsScript(VERSION);
  const bl = ws.secretRotationBlocks(legacy), bs = ws.secretRotationBlocks(signed);
  check(bl.finish === bs.finish && bl.asked === bs.asked, 'the standard and signed heartbeats carry the same rotation blocks');
  check(/\$body\['agentSecretRotation'\] = 1/.test(legacy) && /\$body\['agentSecretRotation'\] = 1/.test(signed), 'both heartbeats say they can rotate');
  if (!PWSH) {
    check(!process.env.CI, 'pwsh is not available here: the Windows blocks were not run (CI runs them)', 'pwsh is required in CI');
  } else {
    const W3 = await enrol(`ROT-PS-${sfx}`);
    const dir = path.join(ROOT, 'win'); fs.mkdirSync(dir);
    const stateFile = path.join(dir, 'heartbeat.dat');
    const writeState = (o) => fs.writeFileSync(stateFile, JSON.stringify(o));
    const readState = () => JSON.parse(fs.readFileSync(stateFile, 'utf8').replace(/^\uFEFF/, ''));
    const apiLine = "$R0_API = 'https://' + $state.host + '/api/v1'";
    check(bl.finish.includes(apiLine), 'the blocks call the pinned https portal (the harness points that one line at this API)');
    const harness = path.join(dir, 'harness.ps1');
    fs.writeFileSync(harness, `param([string]$StateFile, [string]$Api, [string]$Rid)
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$STATE_FILE = $StateFile
$state = Get-Content $STATE_FILE -Raw | ConvertFrom-Json
$id = $Rid
${bl.finish.replace(apiLine, '$R0_API = $Api')}
$body = @{ rustdeskId = $id; hostname = 'ROT-PS'; platform = 'Windows'; loggedOnUser = ''; uptimeSeconds = 100 }
if ($state.agentSecret) { $body['agentSecret'] = $state.agentSecret }
$body['agentSecretRotation'] = 1
$resp = $null
try { $resp = Invoke-RestMethod -Uri ($Api + '/enrollment/heartbeat') -Method Post -Body ($body | ConvertTo-Json -Compress) -ContentType 'application/json' -TimeoutSec 15 -ErrorAction Stop } catch { 'HEARTBEAT ' + [int]$_.Exception.Response.StatusCode; exit 3 }
'HEARTBEAT 200'
${bl.asked}
'DONE'
`);
    const runPs = () => { const p = spawnSync(PWSH, ['-NoProfile', '-NonInteractive', '-File', harness, stateFile, API, W3.rid], { encoding: 'utf8', timeout: 120_000 }); return { code: p.status, out: (p.stdout ?? '') + (p.stderr ?? '') }; };
    writeState({ host: 'relay.example.com', password: 'Perm2Pass9x', agentSecret: W3.secret, agentVersion: VERSION });
    let p = runPs();
    check(p.code === 0 && /HEARTBEAT 200/.test(p.out) && (await node(W3.rid)).secretRotationProtocol === 1, 'the heartbeat runs and reports that it can rotate', p.out.slice(-400));
    await req('POST', `/endpoints/${W3.id}/rotate-device-secret`, { s: S.owen });
    p = runPs();
    let st = readState();
    remember(st.agentSecret);
    n = await node(W3.rid);
    check(p.code === 0 && st.agentSecret !== W3.secret && /^[A-Za-z0-9_-]{43}$/.test(st.agentSecret) && st.pendingAgentSecret === undefined && n.agentSecretHash === sha(st.agentSecret) && n.retiredSecretHash === sha(W3.secret),
      'asked, it made a 43-character secret, proposed, confirmed and replaced heartbeat.dat\'s secret', p.out.slice(-400));
    check(st.password === 'Perm2Pass9x' && st.host === 'relay.example.com' && !fs.existsSync(stateFile + '.new'), 'the rest of heartbeat.dat is kept, and no temporary copy is left');
    const P1 = st.agentSecret;
    // The confirm's answer lost after the server swapped: the server has the new secret, heartbeat.dat both.
    await req('POST', `/endpoints/${W3.id}/rotate-device-secret`, { s: S.owen });
    const P2 = remember(newSecret());
    await propose(W3, P1, P2); await confirm(W3, P2);
    writeState({ ...st, pendingAgentSecret: P2 });
    p = runPs();
    st = readState();
    check(p.code === 0 && /HEARTBEAT 200/.test(p.out) && st.agentSecret === P2 && st.pendingAgentSecret === undefined, 'a rotation whose confirm answer was lost is finished before the heartbeat, which then authenticates', p.out.slice(-400));
    // A pending secret the server never heard of.
    writeState({ ...st, pendingAgentSecret: remember(newSecret()) });
    p = runPs();
    st = readState();
    check(p.code === 0 && /HEARTBEAT 200/.test(p.out) && st.agentSecret === P2 && st.pendingAgentSecret === undefined, 'a pending secret the server does not know is dropped (401), the current one kept', p.out.slice(-400));
    check([...secrets].every((s) => !p.out.includes(s)), 'no secret in the heartbeat\'s output');
  }

  // ── Nothing leaks ─────────────────────────────────────────────────────────
  section('No secret and no digest of one in a console answer, an audit row or the API log');
  const digests = [...secrets].map(sha);
  const endpointIds = [W.id, L.id];
  const rows = await prisma.activityLog.findMany({ where: { resourceId: { in: endpointIds } } });
  const rowText = JSON.stringify(rows, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
  check(rows.length > 5 && [...secrets, ...digests].every((x) => !rowText.includes(x)), `${rows.length} audit rows for these computers carry no secret and no digest`);
  const consoleAnswers = answers.join('\n');
  check([...secrets, ...digests].every((x) => !consoleAnswers.includes(x)), `${answers.length} API answers carry no secret and no digest`);
  check([...secrets, ...digests].every((x) => !api.log.includes(x)), 'the API log carries no secret and no digest');
}

let crashed = null;
try { await all(); } catch (e) { crashed = e; console.error(e); }
await stopApi();
// Archive the computers this suite enrolled (two are standard Windows agents
// that heartbeat): e2e-auto-migration, later in run-e2e.sh on the same
// database, refuses to run while standard Windows computers are checking in.
await prisma.endpoint.updateMany({ where: { id: { in: enrolled } }, data: { status: 'ARCHIVED', isOnline: false } }).catch((e) => console.error('cleanup:', e.message));
await prisma.$disconnect();
try { fs.rmSync(ROOT, { recursive: true, force: true }); } catch { /* best-effort */ }
if (crashed) { console.error(`\nCRASHED after ${pass} passed, ${fail} failed`); if (api?.log) console.error(api.log.slice(-2000)); process.exit(1); }
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { console.log(failures.map((f) => `  - ${f}`).join('\n')); process.exit(1); }
