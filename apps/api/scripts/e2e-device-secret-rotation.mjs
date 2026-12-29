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
 *   - 0.215 (§210, sec.agent-secret-rotation-approvals): the same blocks keep
 *     the enrolment identity across a rotation only when told to, and, with
 *     RELEASE_BIN and ACTION_SIM, a standing approval (a direct-mode
 *     automation schedule, the real signer and sweep, rem0te-action-sim
 *     reading heartbeat.dat) survives a rotation, a re-enrolment does not, and
 *     another computer never runs a plan. Signer ports 4914 and 4915.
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
import { createHash, randomBytes, randomInt } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fixtureSecret, fixtureVersion } from './lib/fixture-request.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.ROTATION_API_PORT ?? 4884);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const VERSION = fixtureVersion(JSON.parse(fs.readFileSync(path.resolve(here, '..', '..', '..', 'version.json'), 'utf8')).version);
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'rotation-e2e-password-123';
const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'rem0te-rotation-e2e-'));
const PWSH = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
// 0.215 (§210): the signed-plan proof needs the release tool and the agent's
// real verifier (rem0te-action-sim); CI sets both for every suite.
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
const SIGNER_PUBLIC = Number(process.env.ROTATION_SIGNER_PUBLIC_PORT ?? 4914);
const SIGNER_INTERNAL = Number(process.env.ROTATION_SIGNER_INTERNAL_PORT ?? 4915);
if ([SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 3201, 3202, 4000, 4001, 443].includes(p))) { console.error('refusing a production port'); process.exit(2); }
// The Windows heartbeat's rotation blocks under pwsh, set where pwsh is available.
let runHarness = null;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${randomInt(250)}.${randomInt(250)}.${1 + randomInt(250)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const rid = () => String(100000000 + randomInt(899999999));
const newSecret = () => randomBytes(32).toString('base64url');

// Every secret this suite makes or an agent made, for the leak check at the end.
const secrets = new Set();
const remember = (s) => { if (s) secrets.add(s); return s; };
// Every console and device answer, for the same check.
const answers = [];
// Every computer this suite enrolled, archived when it ends.
const enrolled = [];
// §210's business (Delta): its schedule, plans and 7-Zip catalog entry are removed at the end.
const fixtureBusinesses = [];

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
function startApi(env = apiEnv) {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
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
  // 0.305.1 (§210, linux.worker-identity-across-rotation): the enrolment identity the Linux agent carries.
  const idf = path.join(rotDir, 'enrolment.sha256');
  const ident = () => (fs.existsSync(idf) ? fs.readFileSync(idf, 'utf8') : null);
  const outs = [];
  let run = await runLx(); outs.push(run.out);
  check(run.code === 0 && /heartbeat ok/.test(run.out) && (await node(L.rid)).secretRotationProtocol === 1, 'the agent heartbeats and says it can rotate', run.out.slice(-400));
  check((await node(L.rid)).enrolmentIdentityProtocol === 1, '§210 (0.305.1): the Linux agent reports that it keeps its enrolment identity (no worker has polled)');
  r = await req('POST', `/endpoints/${L.id}/rotate-device-secret`, { s: S.owen });
  check(r.status === 200, 'the owner asks the Linux computer to rotate', msg(r));
  run = await runLx(); outs.push(run.out);
  const L1 = remember(cur());
  n = await node(L.rid);
  check(run.code === 0 && /device secret rotated/.test(run.out) && !!L1 && L1.length === 43 && L1 !== L.secret, 'the agent made a 43-character secret and rotated in one run', run.out.slice(-400));
  check(n.agentSecretHash === sha(L1) && n.retiredSecretHash === sha(L.secret) && nxt() === null, 'the server holds the new secret\'s digest and retired the old; nothing is left pending');
  check((fs.statSync(rotDir).mode & 0o777) === 0o700 && (fs.statSync(path.join(rotDir, 'secret.current')).mode & 0o777) === 0o600 && fs.readFileSync(secretFile, 'utf8') === L.secret,
    'its directory is 0700, the secret 0600; the installer\'s file is untouched (read-only to the agent under systemd)');
  check(ident() === sha(L.secret) && n.enrolmentSecretSha256 === sha(L.secret) && (fs.statSync(idf).mode & 0o777) === 0o600,
    '§210 (0.305.1): rotated with the identity kept: the agent wrote its old secret\'s digest (0600) and the server keeps the same', JSON.stringify({ local: ident() === sha(L.secret), server: n.enrolmentSecretSha256 === sha(L.secret) }));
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
  n = await node(L.rid);
  check(ident() === sha(L.secret) && n.enrolmentSecretSha256 === sha(L.secret) && n.agentSecretHash === sha(L3), '§210: after two more rotations, both with a lost answer, both sides still name the first enrolment');
  // A worker that polled without reporting the protocol: the sh agent's report is set aside, and the next rotation
  // carries nothing (0.201's behaviour), so the agent removes its record and both sides name the new secret.
  r = await req('POST', '/enrollment/worker/poll', { body: { rustdeskId: L.rid, agentSecret: L3, workerVersion: '0.300.0', workerSha256: 'a'.repeat(64), arch: 'amd64', actions: [], actionResults: [] } });
  check(r.status === 200, 'an older worker polls (no agentEnrolmentIdentity)', msg(r));
  run = await runLx(); outs.push(run.out);
  check((await node(L.rid)).enrolmentIdentityProtocol === null, '§210: the Linux agent\'s report is set aside while its worker does not report it');
  r = await req('POST', `/endpoints/${L.id}/rotate-device-secret`, { s: S.owen });
  check(r.status === 200, 'rotation was accepted with the legacy worker', 'HTTP ' + r.status);
  run = await runLx(); outs.push(run.out);
  const L4 = remember(cur());
  n = await node(L.rid);
  check(/device secret rotated/.test(run.out) && ident() === null && n.enrolmentSecretSha256 === null && n.agentSecretHash === sha(L4),
    '§210: not carried: the agent removed its record and the server dropped the identity (both name the new secret)', JSON.stringify({ local: ident(), server: n.enrolmentSecretSha256 }));
  r = await req('POST', '/enrollment/worker/poll', { body: { rustdeskId: L.rid, agentSecret: L4, workerVersion: '0.305.1', workerSha256: 'a'.repeat(64), arch: 'amd64', actions: [], actionResults: [], agentEnrolmentIdentity: 1 } });
  check(r.status === 200, 'the worker, updated, reports the protocol', msg(r));
  run = await runLx(); outs.push(run.out);
  r = await req('POST', `/endpoints/${L.id}/rotate-device-secret`, { s: S.owen });
  check(r.status === 200, 'rotation was accepted with the updated worker', 'HTTP ' + r.status);
  run = await runLx(); outs.push(run.out);
  const L5 = remember(cur());
  n = await node(L.rid);
  check(/device secret rotated/.test(run.out) && n.enrolmentIdentityProtocol === 1 && ident() === sha(L4) && n.enrolmentSecretSha256 === sha(L4) && n.agentSecretHash === sha(L5),
    '§210: with the worker reporting it, the next rotation carries again: both sides name the secret it replaced', JSON.stringify({ local: ident() === sha(L4), server: n.enrolmentSecretSha256 === sha(L4) }));
  const L3cur = L5;

  fs.writeFileSync(path.join(rotDir, 'secret.next'), remember(newSecret()), { mode: 0o600 });
  run = await runLx(); outs.push(run.out);
  check(/does not know the new device secret/.test(run.out) && nxt() === null && cur() === L3cur && /heartbeat ok/.test(run.out), 'a pending secret the server does not know is dropped (401) and the current one kept', run.out.slice(-300));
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
    fs.writeFileSync(harness, `param([string]$StateFile, [string]$Api, [string]$Rid, [string]$Extra = '')
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$STATE_FILE = $StateFile
$state = Get-Content $STATE_FILE -Raw | ConvertFrom-Json
$id = $Rid
${bl.finish.replace(apiLine, '$R0_API = $Api')}
$body = @{ rustdeskId = $id; hostname = 'ROT-PS'; platform = 'Windows'; loggedOnUser = ''; uptimeSeconds = 100 }
if ($state.agentSecret) { $body['agentSecret'] = $state.agentSecret }
$body['agentSecretRotation'] = 1
if ($Extra) { foreach ($xp in ($Extra | ConvertFrom-Json).PSObject.Properties) { $body[$xp.Name] = $xp.Value } }
$resp = $null
try { $resp = Invoke-RestMethod -Uri ($Api + '/enrollment/heartbeat') -Method Post -Body ($body | ConvertTo-Json -Compress) -ContentType 'application/json' -TimeoutSec 15 -ErrorAction Stop } catch { 'HEARTBEAT ' + [int]$_.Exception.Response.StatusCode; exit 3 }
'HEARTBEAT 200'
${bl.asked}
'DONE'
`);
    runHarness = (file, rid, extra = null) => { const p = spawnSync(PWSH, ['-NoProfile', '-NonInteractive', '-File', harness, file, API, rid, ...(extra ? [JSON.stringify(extra)] : [])], { encoding: 'utf8', timeout: 120_000 }); return { code: p.status, out: (p.stdout ?? '') + (p.stderr ?? '') }; };
    const runPs = () => runHarness(stateFile, W3.rid);
    // Keep these Windows fixtures independent of the preceding Windows and Linux
    // cases, which together consume nine of the ten requests per minute.
    const windowsOwner = { ...S.owen, ip: ip() };
    const requestWindowsRotation = async () => {
      const result = await req('POST', `/endpoints/${W3.id}/rotate-device-secret`, { s: windowsOwner });
      if (result.status !== 200) throw new Error('Windows rotation setup failed: HTTP ' + result.status);
    };
    writeState({ host: 'relay.example.com', password: 'Perm2Pass9x', agentSecret: W3.secret, agentVersion: VERSION });
    let p = runPs();
    check(p.code === 0 && /HEARTBEAT 200/.test(p.out) && (await node(W3.rid)).secretRotationProtocol === 1, 'the heartbeat runs and reports that it can rotate', p.out.slice(-400));
    await requestWindowsRotation();
    p = runPs();
    let st = readState();
    remember(st.agentSecret);
    n = await node(W3.rid);
    check(p.code === 0 && st.agentSecret !== W3.secret && /^[A-Za-z0-9_-]{43}$/.test(st.agentSecret) && st.pendingAgentSecret === undefined && n.agentSecretHash === sha(st.agentSecret) && n.retiredSecretHash === sha(W3.secret),
      'asked, it made a 43-character secret, proposed, confirmed and replaced heartbeat.dat\'s secret', p.out.slice(-400));
    check(st.password === 'Perm2Pass9x' && st.host === 'relay.example.com' && !fs.existsSync(stateFile + '.new'), 'the rest of heartbeat.dat is kept, and no temporary copy is left');
    const P1 = fixtureSecret(st.agentSecret, n.agentSecretHash);
    // The confirm's answer lost after the server swapped: the server has the new secret, heartbeat.dat both.
    await requestWindowsRotation();
    const P2 = remember(newSecret());
    r = await propose(W3, P1, P2);
    if (r.status !== 200 || r.data?.accepted !== true) throw new Error('Windows proposal failed: HTTP ' + r.status);
    r = await confirm(W3, P2);
    if (r.status !== 200 || r.data?.confirmed !== true) throw new Error('Windows confirmation failed: HTTP ' + r.status);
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

    // 0.215 (§210): the enrolment identity, written by the same blocks.
    const P3 = st.agentSecret;
    p = runHarness(stateFile, W3.rid, { agentEnrolmentIdentity: 1 });
    check(p.code === 0 && (await node(W3.rid)).enrolmentIdentityProtocol === 1, '§210: a heartbeat that reports agentEnrolmentIdentity records it', p.out.slice(-300));
    await req('POST', `/endpoints/${W3.id}/rotate-device-secret`, { s: { ...S.owen, ip: ip() } });
    p = runHarness(stateFile, W3.rid, { agentEnrolmentIdentity: 1 });
    st = readState(); remember(st.agentSecret);
    n = await node(W3.rid);
    check(p.code === 0 && st.agentSecret !== P3 && st.enrolmentSecretSha256 === sha(P3) && n.agentSecretHash === sha(st.agentSecret) && n.enrolmentSecretSha256 === sha(P3),
      '§210: rotated with the identity kept: heartbeat.dat and the server both hold the digest of the secret it replaced, in the same write as the new secret', JSON.stringify({ kept: st.enrolmentSecretSha256 === sha(P3), server: n.enrolmentSecretSha256 === sha(P3) }));
    const P4 = st.agentSecret;
    r = await req('POST', `/endpoints/${W3.id}/rotate-device-secret`, { s: { ...S.owen, ip: ip() } });
    p = runHarness(stateFile, W3.rid, { agentEnrolmentIdentity: 1 });
    st = readState(); remember(st.agentSecret);
    n = await node(W3.rid);
    check(p.code === 0 && st.agentSecret !== P4 && st.enrolmentSecretSha256 === sha(P3) && n.enrolmentSecretSha256 === sha(P3) && n.agentSecretHash === sha(st.agentSecret),
      '§210: a second rotation keeps the same identity, never the digest of the secret it just replaced',
      `${msg(r)} | ${p.out.slice(-300)} | ${JSON.stringify({ rotated: st.agentSecret !== P4, local: st.enrolmentSecretSha256 === sha(P3), server: n.enrolmentSecretSha256 === sha(P3), bound: n.agentSecretHash === sha(st.agentSecret), requested: !!n.secretRotationRequestedAt, pending: !!n.pendingSecretHash })}`);
    const currentSecret = fixtureSecret(st.agentSecret, n.agentSecretHash);
    // The confirm's answer lost after the server swapped: the next run's confirm is answered again, with the same flag.
    await req('POST', `/endpoints/${W3.id}/rotate-device-secret`, { s: { ...S.owen, ip: ip() } });
    const P5 = remember(newSecret());
    await beat(W3, currentSecret, { agentEnrolmentIdentity: 1 });
    await propose(W3, currentSecret, P5);
    r = await req('POST', '/enrollment/rotate-secret/confirm', { body: { rustdeskId: W3.rid, agentSecret: P5, enrolmentIdentity: 1 } });
    check(r.status === 200 && r.data?.confirmed === true && r.data?.keepEnrolment === true && Object.keys(r.data).sort().join() === 'confirmed,keepEnrolment', '§210: the confirm answers two flags and no value', msg(r));
    writeState({ ...st, pendingAgentSecret: P5 });
    p = runHarness(stateFile, W3.rid, { agentEnrolmentIdentity: 1 });
    st = readState();
    check(p.code === 0 && /HEARTBEAT 200/.test(p.out) && st.agentSecret === P5 && st.enrolmentSecretSha256 === sha(P3), '§210: a lost confirm answer is finished with the identity kept', p.out.slice(-300));
    // An agent that stops reporting the protocol: the next rotation carries nothing, and the record goes.
    await req('POST', `/endpoints/${W3.id}/rotate-device-secret`, { s: { ...S.owen, ip: ip() } });
    p = runHarness(stateFile, W3.rid);
    st = readState(); remember(st.agentSecret);
    n = await node(W3.rid);
    check(p.code === 0 && st.agentSecret !== P5 && st.enrolmentSecretSha256 === undefined && n.enrolmentSecretSha256 === null && n.agentSecretHash === sha(st.agentSecret),
      '§210: without the protocol a rotation carries nothing (0.201\'s behaviour): the identity is the new secret\'s digest on both sides', JSON.stringify({ local: st.enrolmentSecretSha256 ?? null, server: n.enrolmentSecretSha256 }));
    check([...secrets].every((x) => !p.out.includes(x)), '§210: no secret in the heartbeat\'s output');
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

  await identityProof({ tenant, roleOwner, hash });
}

// ── §210 (0.215): standing approvals across a rotation ─────────────────────
// A real approval signer, the compiled API with its automation sweep, a
// signed release repository, and rem0te-action-sim: the agent's real plan
// verifier, reading its identity from heartbeat.dat as the Windows agent does.
// One standing approval (a direct-mode automation schedule naming three
// computers) across: a rotation that carries the identity (NEW), one by an
// agent that does not report it (OLD), and a re-enrolment of NEW.
async function identityProof({ tenant, roleOwner, hash }) {
  section('§210: a standing approval survives a rotation; a re-enrolment and another computer do not');
  if (!BIN || !SIM) {
    check(!process.env.CI, 'RELEASE_BIN / ACTION_SIM are not set here: the signed-plan proof was not run (CI runs it)', 'required in CI');
    return;
  }
  const work = path.join(ROOT, 'identity'); fs.mkdirSync(work);
  const keys = path.join(work, 'keys'); fs.mkdirSync(keys);
  const repo = path.join(work, 'repo');
  const files = path.join(work, 'files'); fs.mkdirSync(files);
  const signerDir = path.join(work, 'signer'); fs.mkdirSync(signerDir, { mode: 0o700 });
  const rel = (...a) => execFileSync(BIN, a, { encoding: 'utf8' });
  const signerCli = (args) => spawnSync(process.execPath, [path.join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: signerDir } });
  for (const k of ['r1', 'r2', 'r3', 'targets', 'snapshot', 'timestamp']) rel('keygen', '-out', path.join(keys, `${k}.pem`));
  rel('init', '-repo', repo, '-root-key', path.join(keys, 'r1.pem'), '-root-key', path.join(keys, 'r2.pem'), '-root-key', path.join(keys, 'r3.pem'),
    '-root-threshold', '2', '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'));
  const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.215 '), randomBytes(64), Buffer.from('REM0TE_INST_URL:'), Buffer.alloc(240)]);
  fs.writeFileSync(path.join(files, 'agent.exe'), agentBin);
  const AGENT_SHA = sha(agentBin);
  const kg = signerCli(['keygen']);
  if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
  fs.writeFileSync(path.join(files, 'approval-keys.json'), kg.stdout);
  rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
    '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${path.join(files, 'approval-keys.json')}`);

  const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
  const signerEnv = { ...process.env, APPROVAL_SIGNER_DIR: signerDir, APPROVAL_ORIGIN: ORIGIN, APPROVAL_RP_ID: '127.0.0.1', APPROVAL_PUBLIC_PORT: String(SIGNER_PUBLIC), APPROVAL_INTERNAL_PORT: String(SIGNER_INTERNAL) };
  delete signerEnv.DATABASE_URL;
  const signer = spawn(process.execPath, [path.join(dist, 'approval-signer', 'main.js'), 'serve'], { env: signerEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  signer.log = ''; signer.stdout.on('data', (d) => { signer.log += d; }); signer.stderr.on('data', (d) => { signer.log += d; });
  try {
    for (let i = 0; ; i++) { try { if ((await fetch(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`)).status < 500) break; } catch { /* not yet */ } if (i > 120) throw new Error(`signer did not come up: ${signer.log.slice(-2000)}`); await sleep(300); }

    section('§210 fixtures (synthetic): Delta in direct mode; NEW (reports the identity), OLD (does not), OTHER; a 7-Zip schedule naming all three');
    const delta = await prisma.customer.create({ data: { tenantId: tenant.id, name: `ROT Delta ${sfx}` } });
    fixtureBusinesses.push(delta.id);
    const pol = signerCli(['policy', 'set', '--business', delta.id, '--approval', 'direct']);
    check(pol.status === 0, 'the signer CLI puts Delta in direct mode (a standing approval with no passkeys in this suite)', pol.stderr);
    const mkUser = (tag) => prisma.user.create({ data: { email: `rot-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'ROT', lastName: tag, status: 'ACTIVE' } });
    const sam = await mkUser('sam-tech'), dora = await mkUser('dora-owner');
    await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: delta.id, userId: sam.id, capabilities: ['computers:view', 'actions:request', 'scripts:author'] } });
    await prisma.membership.create({ data: { userId: dora.id, tenantId: tenant.id, customerId: delta.id, roleId: roleOwner.id } });
    const SEVEN = { id: '7zip.7zip', version: '24.08', bytes: '7-Zip 24.08 x64 installer (synthetic)' };
    const entry = await prisma.softwareCatalogEntry.create({ data: {
      scope: 'BUSINESS', tenantId: tenant.id, customerId: delta.id, packageId: SEVEN.id, name: '7-Zip', publisher: 'Igor Pavlov', version: SEVEN.version,
      installerSha256: sha(SEVEN.bytes), hashSource: 'ADMIN_PASTED', architecture: 'x64',
      detection: { kind: 'display_name', name: '7-Zip', match: 'prefix', compare: 'gte', version: '24.08' }, createdById: dora.id, updatedById: dora.id,
    } });
    // The simulated winget: 7-Zip offered, not installed.
    const freshWinget = (dir) => fs.writeFileSync(path.join(dir, 'winget.json'), JSON.stringify({ version: 'v1.9.25200', packages: { [`${SEVEN.id}@${SEVEN.version}`]: { installer: SEVEN.bytes, displayName: '7-Zip 24.08 (x64)', displayVersion: '24.08', uninstallKey: '7-Zip' } } }));
    const ACTIONS = ['windows.service.start@1', 'windows.software.install@1', 'windows.software.uninstall@1'];
    const mkEp = async (hostname, reportsIdentity) => {
      const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: delta.id, name: hostname, hostname, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
      const d = { id: e.id, rid: rid(), host: hostname, secret: remember(newSecret()), reportsIdentity, state: path.join(work, `agent-${hostname}`) };
      await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: d.rid, agentSecretHash: sha(d.secret) } });
      fs.mkdirSync(d.state);
      d.hb = path.join(d.state, 'heartbeat.dat');
      // As the installer writes it: the relay, the password, the secret.
      fs.writeFileSync(d.hb, JSON.stringify({ host: 'relay.example.com', password: 'Perm2Pass9x', agentSecret: d.secret, agentVersion: VERSION }));
      freshWinget(d.state);
      return d;
    };
    const NEW = await mkEp(`ROT-NEW-${sfx}`, true), OLD = await mkEp(`ROT-OLD-${sfx}`, false), OTHER = await mkEp(`ROT-OTHER-${sfx}`, true);
    const original = { NEW: sha(NEW.secret), OLD: sha(OLD.secret) };
    const hbState = (d) => JSON.parse(fs.readFileSync(d.hb, 'utf8').replace(/^\uFEFF/, ''));
    // A signed agent's heartbeat as heartbeat.ps1 sends it; NEW also reports agent-status.json's enrolmentIdentity.
    const signedBeat = async (d, extra = {}) => req('POST', '/enrollment/heartbeat', { body: {
      rustdeskId: d.rid, agentSecret: fixtureSecret(hbState(d).agentSecret, (await node(d.rid))?.agentSecretHash), platform: 'Windows', hostname: d.host, loggedOnUser: '', uptimeSeconds: 1000, agentSecretRotation: 1,
      updateChannel: 'signed', agentActions: ACTIONS, agentSha256: AGENT_SHA, ...(d.reportsIdentity ? { agentEnrolmentIdentity: 1 } : {}), ...extra,
    } });
    const results = (d) => { const dir = path.join(d.state, 'actions', 'results'); return fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => /^[0-9a-f]{32}\.json$/.test(f)).map((f) => JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'))) : []; };
    const report = async (d) => { const h = await signedBeat(d, { actionResults: results(d) }); for (const a of h.data?.actionAcks ?? []) fs.rmSync(path.join(d.state, 'actions', 'results', `${a}.json`), { force: true }); return h; };
    const deliver = async (d, jobId) => ((await signedBeat(d)).data?.actions ?? []).find((x) => x.jobId === jobId);
    let keysFile = null;
    // The agent's real verifier: identity from heartbeat.dat (or, for an agent before 0.215, the secret alone).
    // `fresh`: an agent state directory with no journal (a reinstalled computer, or another build), so the
    // verdict is the verifier's and not the journal's answer for a job this directory already ran.
    const runAgent = (d, jobId, item, { asRid = d.rid, hb = d.hb, legacySecret = null, fresh = false } = {}) => {
      let state = d.state;
      if (fresh) { state = path.join(work, `fresh-${randomBytes(3).toString('hex')}`); fs.mkdirSync(state); freshWinget(state); }
      const envFile = path.join(work, `env-${jobId}-${randomBytes(3).toString('hex')}.json`);
      fs.writeFileSync(envFile, JSON.stringify(item.envelope));
      const who = legacySecret ? ['-secret', legacySecret] : ['-heartbeat-dat', hb];
      const out = execFileSync(SIM, ['-state', state, '-keys', keysFile, '-job', jobId, '-envelope', envFile, '-rustdesk-id', asRid, ...who, '-product-type', '1', '-self-sha', AGENT_SHA,
        '-winget', path.join(state, 'winget.json'), '-portal', `127.0.0.1:${PORT}`], { encoding: 'utf8', timeout: 120_000 });
      return JSON.parse(out.trim());
    };
    const otherState = (d, extra) => { const f = path.join(work, `hb-${randomBytes(3).toString('hex')}.dat`); fs.writeFileSync(f, JSON.stringify({ ...hbState(d), ...extra })); return f; };

    await stopApi();
    startApi({ ...apiEnv, UPDATE_REPO_DIR: repo, APPROVAL_SIGNER_INTERNAL_URL: `http://127.0.0.1:${SIGNER_INTERNAL}`, AUTOMATION_SWEEP: 'on', AUTOMATION_SWEEP_SECONDS: '2', SCRIPT_AUTO_PROPOSE: 'off', GEOIP_DB_PATH: path.join(work, 'no-geoip.mmdb') });
    await waitUp();
    {
      const metas = fs.readdirSync(path.join(repo, 'metadata')).filter((f) => /^\d+\.targets\.json$/.test(f)).sort((a, b) => parseInt(b) - parseInt(a));
      const targets = await (await fetch(`${API}/public/updates/metadata/${metas[0]}`)).json();
      const t = targets.signed.targets['approval/keys.json'];
      keysFile = path.join(work, 'keys.json');
      fs.writeFileSync(keysFile, Buffer.from(await (await fetch(`${API}/public/updates/targets/approval/${t.hashes.sha256}.keys.json`)).arrayBuffer()));
    }
    const S = { sam: await login(sam.email, { stepUp: true }), dora: await login(dora.email, { stepUp: true }) };
    for (const d of [NEW, OLD, OTHER]) await signedBeat(d);
    let n = await node(NEW.rid);
    check(n.enrolmentIdentityProtocol === 1 && n.enrolmentSecretSha256 === null && (await node(OLD.rid)).enrolmentIdentityProtocol === null,
      'NEW\'s signed agent reports the enrolment identity; OLD\'s does not; neither has rotated');
    const occRows = (policyId) => prisma.automationOccurrence.findMany({ where: { policyId }, orderBy: [{ occurrenceKey: 'asc' }, { attempt: 'asc' }] });
    const plansOf = async (policyId) => (await occRows(policyId)).filter((o) => o.jobId);
    const waitFor = async (fn, ms = 30_000) => { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v || Date.now() > end) return v; await sleep(500); } };
    // "The next occurrence", simulated: this occurrence's records become last
    // hour's and its plans' windows are closed, on the portal and in the
    // signer's own ledger (the suite's scratch signer directory), as an hour
    // passing would leave them. Nothing about identity is touched.
    const nextOccurrence = async (policyId) => {
      // The sweep runs every 2 s. A tick in flight while these records move
      // can write this occurrence's note (computed from the plans it read
      // before they moved) and a refused lastProposal after it is cleared,
      // and the 10-minute retry pause then holds every later tick: the next
      // occurrence never comes. So the schedule is held (pausedAt, which the
      // sweep skips) until any tick in flight has finished, and released once
      // everything has moved.
      await prisma.automationPolicy.update({ where: { id: policyId }, data: { pausedAt: new Date() } });
      await sleep(5000);
      const closed = new Date(Date.now() - 1000);
      for (const o of await occRows(policyId)) {
        await prisma.automationOccurrence.update({ where: { id: o.id }, data: { occurrenceKey: new Date(Date.parse(o.occurrenceKey) - 3_600_000).toISOString() } });
        if (o.jobId) await prisma.actionJob.updateMany({ where: { id: o.jobId, notBefore: { lt: closed } }, data: { notAfter: closed } });
      }
      await prisma.automationPolicy.update({ where: { id: policyId }, data: { lastProposal: null } });
      const f = path.join(signerDir, 'automations', `${policyId}.json`);
      const rec = JSON.parse(fs.readFileSync(f, 'utf8'));
      rec.ledger = (rec.ledger ?? []).map((e) => ({ ...e, notAfter: closed.toISOString(), occurrence: new Date(Date.parse(e.occurrence) - 3_600_000).toISOString() }));
      fs.writeFileSync(f, JSON.stringify(rec, null, 2), { mode: 0o600 });
      await prisma.automationPolicy.update({ where: { id: policyId }, data: { pausedAt: null } });
    };
    const consoleReq = (method, p, s, body) => {
      const h = { 'content-type': 'application/json', 'x-forwarded-for': s.ip, cookie: s.minting ?? s.cookie, 'x-rem0te-business': delta.id };
      return fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined }).then(async (x) => { const t = await x.text(); let j; try { j = JSON.parse(t); } catch { j = t; } return { status: x.status, body: j, data: j?.data }; });
    };
    const minute = (new Date().getUTCMinutes() + 59) % 60;
    let r = await consoleReq('POST', '/automation/schedules', S.sam, {
      businessId: delta.id, name: `Delta 7-Zip ${sfx}`, task: { kind: 'software', entryId: entry.id, operation: 'install' },
      targets: { kind: 'computers', endpointIds: [NEW.id, OLD.id, OTHER.id] }, recurrence: { kind: 'hourly', everyHours: 1, minute, windowMinutes: 60, timezone: 'UTC' },
      offline: { mode: 'skip_if_offline' }, expiresInDays: 3, reason: 'Delta keeps 7-Zip',
    });
    const sched = r.data;
    check(r.status === 201 && sched?.status === 'ACTIVE' && sched.direct === true && sched.document.targets.computers.length === 3, 'the schedule is approved once (direct mode) and names three computers by their identity', msg(r));
    const named = Object.fromEntries((sched?.document?.targets?.computers ?? []).map((c) => [c.endpointId, c.deviceSecretSha256]));
    check(named[NEW.id] === original.NEW && named[OLD.id] === original.OLD, 'before any rotation the identity each names is its secret\'s digest, as before 0.215');

    section('§210: plan 1 is delivered; NEW rotates while it is in flight, OLD is held');
    const p1 = await waitFor(async () => { const p = await plansOf(sched.id); return p.length ? p : null; });
    const job1 = p1?.[0]?.jobId;
    check(!!job1 && p1[0].targets === 3, 'the sweep has the signer sign this occurrence\'s plan for all three', JSON.stringify(p1));
    const items = {};
    for (const d of [NEW, OLD, OTHER]) items[d.host] = await deliver(d, job1);
    check(!!items[NEW.host] && !!items[OLD.host] && !!items[OTHER.host], 'the plan is delivered to all three (in flight)');
    for (const d of [NEW, OLD]) {
      r = await consoleReq('POST', `/endpoints/${d.id}/rotate-device-secret`, S.dora);
      check(r.status === 200, `the owner asks ${d === NEW ? 'NEW' : 'OLD'} to rotate`, `HTTP ${r.status}`);
    }
    r = await signedBeat(OLD);
    check(r.status === 200 && !r.data?.rotateSecret, 'OLD (no identity reported) is held while the plan is in flight, exactly as in 0.201', msg(r));
    // NEW rotates, by the Windows heartbeat's own blocks under pwsh where there is one.
    const n0 = NEW.secret;
    if (runHarness) {
      const p = runHarness(NEW.hb, NEW.rid, { updateChannel: 'signed', agentActions: ACTIONS, agentSha256: AGENT_SHA, agentEnrolmentIdentity: 1 });
      check(p.code === 0 && /HEARTBEAT 200/.test(p.out), 'NEW\'s heartbeat (pwsh, the served blocks) is told to rotate with the plan in flight, and rotates', p.out.slice(-300));
    } else {
      check(!process.env.CI, 'pwsh is not available here: NEW\'s rotation is driven over HTTP and heartbeat.dat written as the blocks write it (CI runs the blocks)', 'pwsh is required in CI');
      r = await signedBeat(NEW);
      check(r.data?.rotateSecret === true, 'NEW (reports the identity) is told to rotate although a plan is in flight', msg(r));
      const next = newSecret();
      await req('POST', '/enrollment/rotate-secret', { body: { rustdeskId: NEW.rid, agentSecret: n0, newSecretSha256: sha(next) } });
      r = await req('POST', '/enrollment/rotate-secret/confirm', { body: { rustdeskId: NEW.rid, agentSecret: next, enrolmentIdentity: 1 } });
      if (r.data?.keepEnrolment === true) fs.writeFileSync(NEW.hb, JSON.stringify({ ...hbState(NEW), agentSecret: next, enrolmentSecretSha256: sha(n0) }));
    }
    const nst = hbState(NEW); remember(nst.agentSecret);
    n = await node(NEW.rid);
    check(nst.agentSecret !== n0 && nst.enrolmentSecretSha256 === original.NEW && n.agentSecretHash === sha(nst.agentSecret) && n.enrolmentSecretSha256 === original.NEW && n.retiredSecretHash === original.NEW,
      'NEW rotated: a new secret on both sides, and both keep the identity the approval names', JSON.stringify({ local: nst.enrolmentSecretSha256 === original.NEW, server: n.enrolmentSecretSha256 === original.NEW }));

    section('§210: the plan approved before the rotation runs after it');
    let res = runAgent(NEW, job1, items[NEW.host]);
    check(res.outcome === 'succeeded', 'NEW\'s agent verifies plan 1 (signed before the rotation) against its identity and installs', JSON.stringify(res).slice(0, 300));
    res = runAgent(OLD, job1, items[OLD.host]);
    check(res.outcome === 'succeeded', 'OLD runs plan 1 too (it has not rotated)', JSON.stringify(res).slice(0, 300));
    res = runAgent(OTHER, job1, items[OTHER.host]);
    check(res.outcome === 'succeeded', 'and OTHER', JSON.stringify(res).slice(0, 300));
    for (const d of [NEW, OLD, OTHER]) await report(d);
    const t1 = await prisma.actionTarget.findMany({ where: { jobId: job1 } });
    const byEp = Object.fromEntries(t1.map((t) => [t.endpointId, t.status]));
    check(byEp[NEW.id] === 'SUCCEEDED' && byEp[OLD.id] === 'SUCCEEDED', 'both results are accepted: NEW\'s, sent under its new secret, is not "device identity changed"', JSON.stringify(byEp));

    section('§210: OLD rotates once nothing is in flight, and keeps 0.201\'s behaviour');
    r = await signedBeat(OLD);
    check(r.data?.rotateSecret === true, 'OLD is told to rotate now', msg(r));
    const o1 = remember(newSecret());
    await req('POST', '/enrollment/rotate-secret', { body: { rustdeskId: OLD.rid, agentSecret: OLD.secret, newSecretSha256: sha(o1) } });
    // An agent before 0.215 sends the new secret alone.
    r = await req('POST', '/enrollment/rotate-secret/confirm', { body: { rustdeskId: OLD.rid, agentSecret: o1 } });
    check(r.status === 200 && r.data?.confirmed === true && r.data?.keepEnrolment === false, 'its confirm is answered keepEnrolment false', msg(r));
    // Even asked for, it is not kept for an agent whose heartbeat did not report it.
    fs.writeFileSync(OLD.hb, JSON.stringify({ ...hbState(OLD), agentSecret: o1 }));
    n = await node(OLD.rid);
    check(n.agentSecretHash === sha(o1) && n.enrolmentSecretSha256 === null, 'OLD\'s identity is its new secret\'s digest, as in 0.201');

    section('§210: the next occurrence: the approval still covers NEW, not OLD');
    await nextOccurrence(sched.id);
    const p2 = await waitFor(async () => { const p = await plansOf(sched.id); return p.length > 1 ? p : null; });
    const job2 = p2?.[p2.length - 1]?.jobId;
    const j2 = job2 ? await prisma.actionJob.findUnique({ where: { id: job2 } }) : null;
    const t2 = (j2?.plan?.targets ?? []);
    if (!job2) console.log('      lastProposal:', JSON.stringify((await prisma.automationPolicy.findUnique({ where: { id: sched.id } }))?.lastProposal), JSON.stringify(await occRows(sched.id)).slice(0, 800));
    check(!!job2 && t2.some((t) => t.endpointId === NEW.id && t.deviceSecretSha256 === original.NEW) && !t2.some((t) => t.endpointId === OLD.id),
      'plan 2 names NEW by the identity approved before its rotation; OLD is left out', JSON.stringify(t2.map((t) => [t.hostname, t.deviceSecretSha256 === original.NEW])));
    const skipped2 = (await occRows(sched.id)).filter((o) => o.jobId === job2).flatMap((o) => o.skipped ?? []);
    check(skipped2.some((k) => k.endpointId === OLD.id && /re-enrolled since the schedule was approved/.test(k.why)), 'OLD is left out as re-enrolled since the schedule was approved (0.201\'s cost, unchanged for an agent that does not report the identity)', JSON.stringify(skipped2));
    freshWinget(NEW.state); // 7-Zip was removed since plan 1, so plan 2 has something to do
    const item2 = job2 ? await deliver(NEW, job2) : null;
    if (!item2) throw new Error('plan 2 was not delivered to NEW');
    res = runAgent(NEW, job2, item2);
    check(res.outcome === 'succeeded', 'NEW runs plan 2, signed after its rotation, under the same standing approval', JSON.stringify(res).slice(0, 300));
    await report(NEW);

    section('§210: never another computer');
    res = runAgent(OTHER, job2, item2, { asRid: NEW.rid });
    check(res.outcome === 'refused' && res.reason === 'wrong_target', 'OTHER\'s agent, even claiming NEW\'s RustDesk ID, refuses NEW\'s plan (its identity differs)', JSON.stringify(res));
    res = runAgent(OTHER, job2, item2, { asRid: NEW.rid, hb: otherState(OTHER, { enrolmentSecretSha256: sha(nst.agentSecret) }) });
    check(res.outcome === 'refused' && res.reason === 'wrong_target', '… nor with an identity that is NEW\'s current secret\'s digest: the plan names the enrolment identity, one value', JSON.stringify(res));
    res = runAgent(NEW, job2, item2, { legacySecret: nst.agentSecret, fresh: true });
    check(res.outcome === 'refused' && res.reason === 'wrong_target', 'an agent before 0.215 on NEW (identity = its current secret\'s digest) refuses it: the server carries only for an agent that reports it', JSON.stringify(res));

    section('§210: a re-enrolment is a new identity and needs approving again');
    // An installer re-run with the same secret is the same enrolment: the identity it carried stays.
    const sameClaim = await consoleReq('POST', '/enrollment/tokens', S.dora, { businessId: delta.id, endpointId: NEW.id });
    r = await req('POST', '/enrollment/claim', { body: { token: sameClaim.data?.token, rustdeskId: NEW.rid, hostname: NEW.host, platform: 'Windows', password: 'Perm2Pass9x', agentSecret: fixtureSecret(nst.agentSecret, (await node(NEW.rid))?.agentSecretHash) } });
    n = await node(NEW.rid);
    check(r.status === 200 && n.agentSecretHash === sha(nst.agentSecret) && n.enrolmentSecretSha256 === original.NEW, 'an installer re-run with the same secret keeps the carried identity (the same enrolment)', `${msg(r)} ${n.enrolmentSecretSha256 === original.NEW}`);
    const tok = await consoleReq('POST', '/enrollment/tokens', S.dora, { businessId: delta.id, endpointId: NEW.id });
    const reSecret = remember(newSecret());
    r = await req('POST', '/enrollment/claim', { body: { token: tok.data?.token, rustdeskId: NEW.rid, hostname: NEW.host, platform: 'Windows', password: 'Perm2Pass9x', agentSecret: reSecret } });
    // The installer writes heartbeat.dat afresh with a new secret: no carried identity.
    fs.writeFileSync(NEW.hb, JSON.stringify({ host: 'relay.example.com', password: 'Perm2Pass9x', agentSecret: reSecret, agentVersion: VERSION }));
    n = await node(NEW.rid);
    check(r.status === 200 && n.agentSecretHash === sha(reSecret) && n.enrolmentSecretSha256 === null, 'NEW re-enrolled with a new secret: the server clears the identity it carried', `${msg(r)} ${n.enrolmentSecretSha256}`);
    res = runAgent(NEW, job2, item2, { fresh: true });
    check(res.outcome === 'refused' && res.reason === 'wrong_target', 'the re-enrolled computer refuses the plan approved for its old identity', JSON.stringify(res));
    await signedBeat(NEW);
    await nextOccurrence(sched.id);
    const p3 = await waitFor(async () => { const rows = await occRows(sched.id); return rows.find((o) => Date.parse(o.occurrenceKey) > Date.now() - 3_600_000 && (o.skipped ?? []).some((k) => k.endpointId === NEW.id)) ?? null; });
    if (!p3) console.log('      lastProposal:', JSON.stringify((await prisma.automationPolicy.findUnique({ where: { id: sched.id } }))?.lastProposal), JSON.stringify(await occRows(sched.id)).slice(0, 1500));
    check(!!p3 && (p3.skipped ?? []).some((k) => k.endpointId === NEW.id && /re-enrolled since the schedule was approved/.test(k.why)), 'the next occurrence leaves NEW out as re-enrolled: approve it again', JSON.stringify(p3?.skipped ?? null));
    await consoleReq('POST', `/automation/schedules/${sched.id}/revoke`, S.sam, { reason: 'end of test' });
  } finally {
    await new Promise((res) => { if (signer.exitCode !== null) return res(); signer.once('exit', res); signer.kill('SIGTERM'); });
  }
}

let crashed = null;
try { await all(); } catch (e) { crashed = e; console.error(e); }
await stopApi();
// Archive the computers this suite enrolled (two are standard Windows agents
// that heartbeat): e2e-auto-migration, later in run-e2e.sh on the same
// database, refuses to run while standard Windows computers are checking in.
await prisma.endpoint.updateMany({ where: { id: { in: enrolled } }, data: { status: 'ARCHIVED', isOnline: false } }).catch((e) => console.error('cleanup:', e.message));
// §210's schedule, plans and catalog entry go too: later suites on the same
// database (software-deploy counts every 7-Zip entry; the browser suite expects
// an empty schedule list) must not find them.
if (fixtureBusinesses.length) {
  try {
    await prisma.automationPolicy.deleteMany({ where: { customerId: { in: fixtureBusinesses } } });
    await prisma.actionJob.deleteMany({ where: { customerId: { in: fixtureBusinesses } } });
    await prisma.softwareCatalogEntry.deleteMany({ where: { customerId: { in: fixtureBusinesses } } });
  } catch (e) { console.error('cleanup:', e.message); }
}
await prisma.$disconnect();
try { fs.rmSync(ROOT, { recursive: true, force: true }); } catch { /* best-effort */ }
if (crashed) { console.error(`\nCRASHED after ${pass} passed, ${fail} failed`); if (api?.log) console.error(api.log.slice(-2000)); process.exit(1); }
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { console.log(failures.map((f) => `  - ${f}`).join('\n')); process.exit(1); }
