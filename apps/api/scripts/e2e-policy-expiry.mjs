#!/usr/bin/env node
/**
 * End-to-end proof of signed policy expiry (0.188, §178, the owner's R05
 * decision of 2026-12-10), and of the R05 races the earlier suites did not
 * run concurrently.
 *
 *   - A new patch policy, company-wide policy or restart window expires
 *     after 90 days unless it asks for fewer: the signed document carries the
 *     date, and no "never".
 *   - "Never expires" is the exception: refused without a fresh sign-in
 *     (policy.neverexpire, ask by default, even with every other key off),
 *     written to the audit log (POLICY_NEVER_EXPIRE_GRANTED) before the
 *     document goes to the signer, recorded on the policy with its review
 *     date, and nothing is written when it is refused.
 *   - Reviews: listed for the customer's Business Owner, not another
 *     customer's; recording one asks the same confirmation, is audited, and
 *     two at once record exactly one.
 *   - The upgrade (0160's own statement, scoped to one row): a policy that
 *     never expired before 0.188 is kept, flagged and due for review in 30
 *     days.
 *   - Reminders (the patch policy sweep, every 2 s): held under a
 *     `notifications` pause, then sent once per threshold to confirmed
 *     recipients of the policy's scope (an expiry at 3 days, a review at 14),
 *     with the claim unique and never updated.
 *   - R05 races: one approval prompt used twice at once; one approver
 *     deciding twice at once; approve against cancel; two heartbeats
 *     dispatching the same plan at once, and the agent's journal against a
 *     second run; an `actions` pause against dispatch.
 *
 * Self-contained: a signed update repository from the offline release tool,
 * the approval signer as its own process, the compiled API on 4801 (signer
 * 4802 public, 4803 internal, the SMTP sink 4804; 4805–4809 reserved), a
 * scratch database, synthetic passkeys through the signer's real WebAuthn
 * verification, and rem0te-action-sim — the agent's real verifier and
 * executor against a simulated Windows.
 *
 *   cd apps/api && npx nest build
 *   RELEASE_BIN=/tmp/rem0te-release ACTION_SIM=/tmp/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-policy-expiry.mjs
 *
 * FIXTURE-TESTED: no signed policy has expired, been reminded about or been
 * reviewed on a real fleet.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';
import { createSmtpSink } from './lib/smtp-sink.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
if (!BIN || !SIM) { console.error('RELEASE_BIN (rem0te-release) and ACTION_SIM (rem0te-action-sim) are required'); process.exit(2); }
const PORT = Number(process.env.POLICY_EXPIRY_API_PORT ?? 4801);
const SIGNER_PUBLIC = Number(process.env.POLICY_EXPIRY_SIGNER_PUBLIC_PORT ?? 4802);
const SIGNER_INTERNAL = Number(process.env.POLICY_EXPIRY_SIGNER_INTERNAL_PORT ?? 4803);
const SINK_PORT = Number(process.env.POLICY_EXPIRY_SMTP_PORT ?? 4804);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL, SINK_PORT].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const INTERNAL = `http://127.0.0.1:${SIGNER_INTERNAL}`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'policy-expiry-e2e-password-123';
const DAY = 86_400_000;
const SEC = '0fa1201d-4330-4fa8-8ae9-b877473b6441';
const ALL6 = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const J = (x) => JSON.stringify(x);
const daysFromNow = (d) => (new Date(d).getTime() - Date.now()) / DAY;

// ── The release machine ─────────────────────────────────────────────────────
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-policy-expiry-'));
const keys = path.join(work, 'keys'); mkdirSync(keys);
const repo = path.join(work, 'repo');
const files = path.join(work, 'files'); mkdirSync(files);
const signerDir = path.join(work, 'signer'); mkdirSync(signerDir, { mode: 0o700 });
const rel = (...a) => execFileSync(BIN, a, { encoding: 'utf8' });
const signerCli = (args) => spawnSync(process.execPath, [path.join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: signerDir } });
for (const k of ['r1', 'r2', 'r3', 'targets', 'snapshot', 'timestamp']) rel('keygen', '-out', path.join(keys, `${k}.pem`));
rel('init', '-repo', repo, '-root-key', path.join(keys, 'r1.pem'), '-root-key', path.join(keys, 'r2.pem'), '-root-key', path.join(keys, 'r3.pem'),
  '-root-threshold', '2', '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'));
const slot = Buffer.concat([Buffer.from('REM0TE_INST_URL:'), Buffer.alloc(240)]);
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.188 '), randomBytes(64), slot]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
writeFileSync(path.join(files, 'approval-keys.json'), kg.stdout);
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${path.join(files, 'approval-keys.json')}`);

// ── Processes ───────────────────────────────────────────────────────────────
const kids = {};
function start(name, script, env) {
  const p = spawn(process.execPath, [script, ...(name === 'signer' ? ['serve'] : [])], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  p.log = ''; p.stdout.on('data', (d) => { p.log += d; }); p.stderr.on('data', (d) => { p.log += d; });
  kids[name] = p; return p;
}
async function stop(name) { const p = kids[name]; if (!p || p.exitCode !== null || p.signalCode !== null) return; await new Promise((r) => { p.once('exit', r); p.kill('SIGTERM'); }); }
const signerEnv = { ...process.env, APPROVAL_SIGNER_DIR: signerDir, APPROVAL_ORIGIN: ORIGIN, APPROVAL_RP_ID: '127.0.0.1', APPROVAL_PUBLIC_PORT: String(SIGNER_PUBLIC), APPROVAL_INTERNAL_PORT: String(SIGNER_INTERNAL) };
delete signerEnv.DATABASE_URL;
const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, UPDATE_REPO_DIR: repo,
  WEBAUTHN_RP_ID: '127.0.0.1', APPROVAL_SIGNER_INTERNAL_URL: INTERNAL,
  // The patch policy sweep carries the reminders: on and fast, for this API only.
  PATCH_POLICY_SWEEP: 'on', PATCH_POLICY_SWEEP_SECONDS: '2',
  MONITOR_SWEEP: 'off', AUTOMATION_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', AUDIT_SEALER: 'off', SMTP_ALLOW_LOCAL_RELAY: 'loopback',
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
async function waitUp(url, name) {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(url); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`${name} did not come up:\n${kids[name]?.log.slice(-3000)}`);
}
const { sink, server } = createSmtpSink();

// ── HTTP helpers ────────────────────────────────────────────────────────────
async function req(method, p, { s, body, business } = {}) {
  await sleep(50);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const biz = business ?? s?.business;
  if (biz) h['x-rem0te-business'] = biz;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${m[1]}`;
  return s;
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: m[1] };
}
const plain = (s) => ({ ...s, stepUp: undefined });
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const action = (r) => r.body?.action ?? r.body?.message?.action ?? r.body?.error?.action;
const isStepUp = (r, a) => r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && action(r) === a;
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const sj = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* html */ } return { status: r.status, body: b }; };
const signerPost = (id, p, body) => sj(`${ORIGIN}/approve/${id}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: J(body) });
const challenge = (jobId) => signerPost(jobId, '/challenge', { decision: 'approve', role: 'approver' });
const decide = (jobId, challengeId, assertion) => signerPost(jobId, '/decide', { challengeId, assertion });
async function approve(jobId, who) {
  const c = await challenge(jobId);
  if (c.status !== 200) return c;
  return decide(jobId, c.body.challengeId, who.assert(c.body.options, { origin: ORIGIN }));
}
const heartbeat = (ep, extra = {}) => req('POST', '/enrollment/heartbeat', {
  body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows', updateChannel: 'signed', agentActions: ALL6, agentSha256: AGENT_SHA, ...extra },
});
function resultsOf(ep) {
  const d = path.join(ep.state, 'actions', 'results');
  if (!existsSync(d)) return [];
  return readdirSync(d).filter((f) => /^[0-9a-f]{32}\.json$/.test(f)).map((f) => JSON.parse(readFileSync(path.join(d, f), 'utf8')));
}
function clearAcked(ep, acks) { for (const a of acks ?? []) rmSync(path.join(ep.state, 'actions', 'results', `${a}.json`), { force: true }); }
let keysFile;
function runAgent(ep, jobId, envelope) {
  const envFile = path.join(work, `env-${jobId}-${randomBytes(3).toString('hex')}.json`);
  writeFileSync(envFile, J(envelope));
  const args = ['-state', ep.state, '-keys', keysFile, '-job', jobId, '-envelope', envFile, '-rustdesk-id', ep.rid, '-secret', ep.secret, '-product-type', '1', '-self-sha', AGENT_SHA, '-portal', `127.0.0.1:${PORT}`];
  return JSON.parse(execFileSync(SIM, args, { encoding: 'utf8' }).trim());
}
const simService = (ep, v) => writeFileSync(path.join(ep.state, 'sim-service'), v);
const simServiceNow = (ep) => readFileSync(path.join(ep.state, 'sim-service'), 'utf8');
async function until(f, ms = 30_000) { const end = Date.now() + ms; for (;;) { const v = await f(); if (v || Date.now() > end) return v; await sleep(500); } }

const created = { businesses: [], users: [], pauses: [] };
const saved = { smtp: undefined, confirm: [] };
// Every other key the suite's requests name is relaxed, so the only question each one asks is policy.neverexpire.
const RELAX = ['patching.policy', 'restart.window', 'actions.direct'];

async function all() {
  await new Promise((r, j) => { server.once('error', j); server.listen(SINK_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme (signed mode) and Delta (direct mode), owners, an L3 technician, two approvers, a Platform Admin');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PX Acme ${sfx}` } });
  const delta = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PX Delta ${sfx}` } });
  created.businesses.push(acme.id, delta.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `px-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'PX', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-owner'), dora = await mkUser('dora-delta-owner'), vic = await mkUser('vic-user'), sam = await mkUser('sam-l3');
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: dora.id, tenantId: tenant.id, customerId: delta.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: vic.id, tenantId: tenant.id, customerId: delta.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const mkEp = async (biz, hostname) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: biz.id, name: hostname, hostname, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    const state = path.join(work, `agent-${hostname}`); mkdirSync(state);
    return { id: e.id, rid, secret, state, hostname };
  };
  const pc1 = await mkEp(acme, 'PX-PC1'), pc2 = await mkEp(acme, 'PX-PC2'), pc3 = await mkEp(acme, 'PX-PC3');
  const fd = await mkEp(acme, 'PX-FRONTDESK'), rc = await mkEp(acme, 'PX-RECEPTION');
  const dpc = await mkEp(delta, 'PX-DELTA-PC');
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'PX olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'PX quinn' }) };
  for (const k of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: k.userId, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  // The confirm policy: relax every other key this suite asks; policy.neverexpire keeps its default (no row: ask).
  saved.confirm = await prisma.confirmPolicy.findMany({ where: { key: { in: [...RELAX, 'policy.neverexpire'] } } });
  await prisma.confirmPolicy.deleteMany({ where: { key: { in: [...RELAX, 'policy.neverexpire'] } } });
  for (const key of RELAX) await prisma.confirmPolicy.create({ data: { key, value: 'off', updatedById: admin.id } });
  // Outbound mail to the sink; confirmed recipients: Delta's owner (its list), the Platform Admin (global), and an unconfirmed one.
  saved.smtp = await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } });
  if (saved.smtp) await prisma.smtpSettings.delete({ where: { id: 'singleton' } });
  await prisma.smtpSettings.create({ data: { id: 'singleton', enabled: true, host: '127.0.0.1', port: SINK_PORT, tlsMode: 'none', fromAddress: `rem0te-${sfx}@example.test`, fromName: 'rem0te', updatedById: admin.id } });
  await prisma.emailRecipient.createMany({ data: [
    { scopeKey: `b:${delta.id}`, customerId: delta.id, address: dora.email.toLowerCase(), verifiedAt: new Date(), addedById: dora.id },
    { scopeKey: 'global', customerId: null, address: admin.email.toLowerCase(), verifiedAt: new Date(), addedById: admin.id },
    { scopeKey: `b:${acme.id}`, customerId: acme.id, address: owen.email.toLowerCase(), verifiedAt: new Date(), addedById: owen.id },
  ] });
  check(true, 'two customers, six devices, seven people; outbound mail to a loopback sink');

  const set = signerCli(['policy', 'set', '--business', delta.id, '--approval', 'direct']);
  check(set.status === 0, 'the signer CLI puts Delta in direct mode', set.stderr);
  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`${INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  // The built-in presets are written when the API boots.
  const l3 = await until(() => prisma.technicianPreset.findUnique({ where: { key: 'l3-senior' } }), 20_000);
  if (!l3) throw new Error('built-in presets missing after the API booted');
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: sam.id, presetId: l3.id, capabilities: [] } });
  const S = {};
  for (const [k, u] of Object.entries({ owen, dora, vic, sam, admin, olivia, quinn })) S[k] = await login(u.email);
  S.owen.business = acme.id; S.sam.business = acme.id; S.dora.business = delta.id; S.vic.business = delta.id;
  for (const who of ['olivia', 'quinn']) {
    const list = await req('GET', '/auth/passkeys', { s: S[who] });
    const mine = (list.body?.data ?? list.body ?? [])[0];
    const add = signerCli(['roster', 'add', '--export', mine.approvalExport, '--approve', '*', '--confirm-fingerprint', mine.approvalFingerprint]);
    if (add.status !== 0) throw new Error(`roster add ${who}: ${add.stderr}`);
  }
  {
    const metas = readdirSync(path.join(repo, 'metadata')).filter((f) => /^\d+\.targets\.json$/.test(f)).sort((a, b) => parseInt(b) - parseInt(a));
    const targets = await (await fetch(`${API}/public/updates/metadata/${metas[0]}`)).json();
    const t = targets.signed.targets['approval/keys.json'];
    const buf = Buffer.from(await (await fetch(`${API}/public/updates/targets/approval/${t.hashes.sha256}.keys.json`)).arrayBuffer());
    keysFile = path.join(work, 'keys.json'); writeFileSync(keysFile, buf);
  }
  for (const ep of [pc1, pc2, pc3, fd, rc, dpc]) await heartbeat(ep);
  const caps = await sj(`${INTERNAL}/internal/v1/capabilities`);
  check(caps.body?.neverExpires === 1 && caps.body?.patchStaging === 1 && caps.body?.restartWindows === 1, 'the signer is unchanged and still signs both a date and "never" (neverExpires: 1)', J(caps.body));
  const cp = await req('GET', '/security/confirm-policy', { s: S.owen });
  check(cp.data?.values?.['policy.neverexpire'] === 'ask' && cp.data.catalog.find((f) => f.key === 'policy.neverexpire')?.default === 'ask', 'policy.neverexpire asks by default (no row)', J(cp.data?.values?.['policy.neverexpire']));

  const window = { days: ['sun'], start: '01:00', end: '02:00', timezone: 'UTC' };
  const polBody = (pc, over = {}) => ({ businessId: acme.id, name: `PX ${pc.hostname}`, rings: [[pc.id]], allow: { classifications: [SEC] }, soakHours: 0, failureThreshold: 0, window, staging: 'none', reason: 'Security updates on Sunday night', ...over });

  section('The default: a patch policy proposed with no expiry expires after 90 days');
  let p90;
  {
    let r = await req('POST', '/patching/policies', { s: S.owen, body: polBody(pc1, { expiresInDays: 91 }) });
    check(r.status === 400, 'an expiry beyond 90 days is refused', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owen, body: polBody(pc1, { expiresInDays: 30, neverExpires: true }) });
    check(r.status === 400 && code(r) === 'EXPIRY_CONFLICT', 'a date and "never" together: 400 EXPIRY_CONFLICT', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owen, body: polBody(pc1, { neverExpires: false }) });
    check(r.status === 400, '"neverExpires": false is refused (true or absent)', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owen, body: polBody(pc1) });
    p90 = r.data;
    const row = p90?.id ? await prisma.patchPolicy.findUnique({ where: { id: p90.id } }) : null;
    check(r.status === 201 && typeof p90.document.expiresAt === 'string' && !('expiry' in p90.document) && Math.abs(daysFromNow(p90.document.expiresAt) - 90) < 0.01,
      'no expiry asked for: the signed document carries a date 90 days on, and no "never"', msg(r));
    check(row?.expiresAt?.toISOString() === p90?.document?.expiresAt && row.neverExpireAt === null && row.reviewDueAt === null, '…the row mirrors the date and carries no exception', J(row && { e: row.expiresAt, n: row.neverExpireAt }));
    const page = p90?.approvalUrl ? await (await fetch(p90.approvalUrl)).text() : '';
    check(!/<strong>Never<\/strong>/.test(page), 'the signer\'s approval page does not say it never expires');
    check(!(await prisma.activityLog.findFirst({ where: { resourceId: p90?.id ?? '-', action: 'POLICY_NEVER_EXPIRE_GRANTED' } })), 'no exception is recorded for it');
  }

  section('The exception: never expires asks policy.neverexpire, is audited before the signer sees it, and is recorded on the policy');
  let pNever;
  {
    const before = await prisma.patchPolicy.count({ where: { customerId: acme.id } });
    let r = await req('POST', '/patching/policies', { s: plain(S.owen), body: polBody(pc2, { neverExpires: true }) });
    check(isStepUp(r, 'policy.neverexpire'), 'without a fresh sign-in: 403 STEP_UP_REQUIRED naming policy.neverexpire (every other key is off)', msg(r));
    check((await prisma.patchPolicy.count({ where: { customerId: acme.id } })) === before && !(await prisma.activityLog.findFirst({ where: { customerId: acme.id, action: 'POLICY_NEVER_EXPIRE_GRANTED' } })), 'nothing was written: no policy, no exception');
    S.owenF = await stepUp(S.owen);
    r = await req('POST', '/patching/policies', { s: S.owenF, body: polBody(pc2, { neverExpires: true }) });
    pNever = r.data;
    const row = pNever?.id ? await prisma.patchPolicy.findUnique({ where: { id: pNever.id } }) : null;
    check(r.status === 201 && pNever.document.expiry === 'never' && !('expiresAt' in pNever.document) && row?.expiresAt === null, 'with one: the document signs expiry "never"', msg(r));
    check(row?.neverExpireById === owen.id && row.neverExpireAt && Math.abs(daysFromNow(row.reviewDueAt) - 90) < 0.01 && row.neverExpireLegacy === false, 'the row records who and when, and a review due in 90 days', J(row && { by: row.neverExpireById, at: row.neverExpireAt, due: row.reviewDueAt }));
    const a = await prisma.activityLog.findFirst({ where: { resourceId: pNever?.id ?? '-', action: 'POLICY_NEVER_EXPIRE_GRANTED' } });
    check(!!a && a.actorId === owen.id && a.metadata?.kind === 'patch_policy' && a.metadata.policyId === pNever.id && !!a.metadata.reviewDueAt, 'POLICY_NEVER_EXPIRE_GRANTED: who, which policy, when, the review date', J(a?.metadata));
    check(!!a && a.createdAt.getTime() <= row.createdAt.getTime(), '…written before the policy row (and so before the signer saw it)', J({ audit: a?.createdAt, row: row?.createdAt }));
    const view = (await req('GET', `/patching/policies?businessId=${acme.id}`, { s: S.owen })).data;
    const listed = (view?.policies ?? view ?? []).find?.((p) => p.id === pNever?.id);
    check(listed?.neverExpire?.grantedById === owen.id && listed.neverExpire.keptFromBeforeUpgrade === false && listed.neverExpire.review === 'reviewed', 'the policy shows the exception and its review', J(listed?.neverExpire));
  }

  section('A company-wide policy and a restart window take the same rule');
  let series, dWin, dOwn;
  {
    const sb = { businessId: acme.id, scope: 'assigned', name: `PX assignable ${sfx}`, allow: { classifications: [SEC] }, soakHours: 0, failureThreshold: 0, window, reboot: 'never', reason: 'Servers, Sunday night', staging: 'none' };
    let r = await req('POST', '/patching/series', { s: plain(S.owen), body: { ...sb, neverExpires: true } });
    check(isStepUp(r, 'policy.neverexpire') && !(await prisma.patchPolicySeries.findFirst({ where: { customerId: acme.id } })), 'a series that never expires without a fresh sign-in: refused, and no series row', msg(r));
    r = await req('POST', '/patching/series', { s: S.owenF, body: { ...sb, expiresInDays: 30 } });
    check(r.status === 400, 'a series still takes no expiresInDays (each revision is 90 days, renewed by revision)', msg(r));
    r = await req('POST', '/patching/series', { s: S.owenF, body: { ...sb, neverExpires: true } });
    series = r.data;
    const srow = series?.id ? await prisma.patchPolicySeries.findUnique({ where: { id: series.id } }) : null;
    check(r.status === 201 && srow?.neverExpireById === owen.id && srow.settings?.neverExpires === true && !!srow.reviewDueAt, 'with one: the series records the exception; its revisions will sign "never"', msg(r));
    check(!!(await prisma.activityLog.findFirst({ where: { resourceId: series?.id ?? '-', action: 'POLICY_NEVER_EXPIRE_GRANTED' } })), 'and it is audited');

    const OPEN = { days: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], start: '01:00', end: '05:00', timezone: 'UTC' };
    r = await req('PUT', `/restart-windows/businesses/${delta.id}`, { s: S.dora, body: { mode: 'window', rule: 'if_required', window: OPEN } });
    dWin = r.data?.business?.window;
    const wrow = dWin?.id ? await prisma.automationPolicy.findUnique({ where: { id: dWin.id } }) : null;
    check(r.status === 200 && dWin?.status === 'ACTIVE' && Math.abs(daysFromNow(wrow.expiresAt) - 90) < 0.01 && typeof wrow.document.expiresAt === 'string', 'Delta\'s restart window (direct mode, active at once) expires in 90 days', msg(r));
    r = await req('PUT', `/restart-windows/computers/${dpc.id}`, { s: plain(S.dora), body: { mode: 'window', rule: 'always', window: OPEN, neverExpires: true } });
    check(isStepUp(r, 'policy.neverexpire'), 'a restart window that never expires asks policy.neverexpire', msg(r));
    S.doraF = await stepUp(S.dora);
    r = await req('PUT', `/restart-windows/computers/${dpc.id}`, { s: S.doraF, body: { mode: 'window', rule: 'always', window: OPEN, neverExpires: true } });
    dOwn = r.data?.own?.window;
    const orow = dOwn?.id ? await prisma.automationPolicy.findUnique({ where: { id: dOwn.id } }) : null;
    check(r.status === 200 && orow?.expiresAt === null && orow.document.expiry === 'never' && orow.neverExpireById === dora.id && dOwn.neverExpire?.grantedById === dora.id, 'with one: the computer\'s window never expires, recorded and shown', msg(r));
  }

  section('Reviews: listed for the customer, recorded with a fresh sign-in, once');
  {
    let r = await req('GET', '/policy-reviews', { s: S.owen });
    const ids = (r.data ?? []).map((x) => x.id);
    check(r.status === 200 && ids.includes(pNever.id) && ids.includes(series.id) && !ids.includes(dOwn.id) && !ids.includes(p90.id), 'Acme\'s owner sees Acme\'s two exceptions, not Delta\'s, and not an expiring policy', J(ids));
    r = await req('GET', '/policy-reviews', { s: S.vic });
    check(r.status === 403, 'a Business User is refused', msg(r));
    r = await req('GET', '/policy-reviews', { s: S.admin });
    check(r.status === 200 && (r.data ?? []).some((x) => x.id === dOwn.id) && (r.data ?? []).some((x) => x.id === pNever.id), 'a Platform Admin sees both customers\'', msg(r));
    r = await req('POST', `/policy-reviews/automation_policy/${dOwn.id}/reviewed`, { s: S.owenF });
    check(r.status === 404, 'Acme\'s owner recording a review of Delta\'s window: 404', msg(r));
    r = await req('POST', `/policy-reviews/patch_policy/${pNever.id}/reviewed`, { s: plain(S.owen) });
    check(isStepUp(r, 'policy.neverexpire'), 'recording a review asks policy.neverexpire', msg(r));
    const due0 = (await prisma.patchPolicy.findUnique({ where: { id: pNever.id } })).reviewDueAt;
    S.owenF = await stepUp(S.owen);
    const [x, y] = await Promise.all([1, 2].map(() => req('POST', `/policy-reviews/patch_policy/${pNever.id}/reviewed`, { s: S.owenF })));
    const codes = [x, y].map((q) => q.status).sort();
    const row = await prisma.patchPolicy.findUnique({ where: { id: pNever.id } });
    const audits = await prisma.activityLog.findMany({ where: { resourceId: pNever.id, action: 'POLICY_REVIEWED' }, orderBy: { createdAt: 'asc' } });
    // Each review writes only over the due date it read. Two that overlap: one wins, the other is 409 REVIEW_CHANGED.
    // Two the server happened to run one after the other are two reviews, the second over the first's date: never two over one.
    const overlapped = J(codes) === '[200,409]' && [x, y].some((q) => code(q) === 'REVIEW_CHANGED') && audits.length === 1 && audits[0].metadata?.previousDueAt === due0.toISOString();
    const chained = J(codes) === '[200,200]' && audits.length === 2 && audits[0].metadata?.previousDueAt === due0.toISOString() && audits[1].metadata?.previousDueAt === audits[0].metadata?.reviewDueAt;
    check(overlapped || chained, `race: two reviews at once never both write over the same date (${overlapped ? 'one 409 REVIEW_CHANGED' : chained ? 'run one after the other, chained' : 'neither'})`, J([msg(x), msg(y), audits.map((a) => a.metadata)]));
    check(row.reviewedById === owen.id && row.reviewDueAt > due0 && row.reviewDueAt.toISOString() === audits.at(-1)?.metadata?.reviewDueAt && Math.abs(daysFromNow(row.reviewDueAt) - 90) < 0.01, 'every review is audited (POLICY_REVIEWED), and the next is due 90 days on', J({ due: row.reviewDueAt, audits: audits.length }));
  }

  section('The upgrade: 0160 keeps a policy that never expired before 0.188 and flags it for review in 30 days');
  let pOld;
  {
    const r = await req('POST', '/patching/policies', { s: S.owenF, body: polBody(pc3, { neverExpires: true }) });
    pOld = r.data;
    // As it was before 0.188: "never" with no exception on record.
    await prisma.patchPolicy.update({ where: { id: pOld.id }, data: { neverExpireById: null, neverExpireAt: null, reviewDueAt: null, reviewedAt: null, reviewedById: null } });
    const sql = readFileSync(path.join(here, '..', 'prisma', 'migrations', '0160_policy_expiry', 'migration.sql'), 'utf8');
    const stmt = sql.match(/UPDATE "PatchPolicy" SET "neverExpireLegacy" = true[^;]*/)?.[0];
    check(!!stmt, '0160 has the statement', sql.slice(0, 200));
    const n = await prisma.$executeRawUnsafe(`${stmt} AND "id" = '${pOld.id.replace(/[^0-9a-f]/g, '')}'`);
    const row = await prisma.patchPolicy.findUnique({ where: { id: pOld.id } });
    check(n === 1 && row.expiresAt === null && row.status === pOld.status && row.neverExpireLegacy && row.neverExpireById === null && Math.abs(daysFromNow(row.reviewDueAt) - 30) < 0.01,
      '0160\'s own statement: kept (still never expires, same status), flagged, review due in 30 days', J({ n, legacy: row.neverExpireLegacy, due: row.reviewDueAt }));
    const l = (await req('GET', '/policy-reviews', { s: S.owen })).data?.find((x) => x.id === pOld.id);
    check(l?.state === 'needs_review' && l.legacy === true, 'it is listed as needing review, kept from before 0.188', J(l));
    S.owenF = await stepUp(S.owen);
    const rv = await req('POST', `/policy-reviews/patch_policy/${pOld.id}/reviewed`, { s: S.owenF });
    const after = await prisma.patchPolicy.findUnique({ where: { id: pOld.id } });
    check(rv.status === 200 && after.neverExpireLegacy === false && Math.abs(daysFromNow(after.reviewDueAt) - 90) < 0.01, 'a review clears the flag; the next is due in 90 days', msg(rv));
  }

  section('Reminders: held under a notifications pause, then once per threshold, to confirmed recipients of the policy\'s scope');
  {
    const now = Date.now();
    // Delta's business window: made 80 days ago, expiring in 2 days → the 3-day reminder.
    await prisma.automationPolicy.update({ where: { id: dWin.id }, data: { createdAt: new Date(now - 80 * DAY), expiresAt: new Date(now + 2 * DAY) } });
    // Delta's computer window (never expires): granted 80 days ago, review due in 10 days → the 14-day reminder.
    await prisma.automationPolicy.update({ where: { id: dOwn.id }, data: { neverExpireAt: new Date(now - 80 * DAY), reviewDueAt: new Date(now + 10 * DAY) } });
    const claims = (id) => prisma.policyExpiryReminder.findMany({ where: { policyId: id } });
    const pause = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: delta.id, kinds: ['notifications'], reason: `PX ${sfx}: incident`, setById: admin.id, setBy: 'msp' } });
    created.pauses.push(pause.id);
    const mark = sink.messages.length;
    await sleep(7000);
    check((await claims(dWin.id)).length === 0 && (await claims(dOwn.id)).length === 0 && !sink.messages.slice(mark).some((m) => m.text?.includes(dWin.id) || m.text?.includes(dOwn.id)), 'Delta is paused: nothing claimed, nothing sent');
    await prisma.containmentPause.update({ where: { id: pause.id }, data: { clearedAt: new Date(), clearedById: admin.id, clearReason: 'over' } });
    const cw = await until(async () => { const c = await claims(dWin.id); return c.length ? c : null; });
    const co = await until(async () => { const c = await claims(dOwn.id); return c.length ? c : null; });
    check(cw?.length === 1 && cw[0].reason === 'expiry' && cw[0].days === 3 && cw[0].recipients === 2, 'the expiring window: one 3-day expiry reminder, for two confirmed recipients (Delta\'s owner, the Platform Admin)', J(cw));
    check(co?.length === 1 && co[0].reason === 'review' && co[0].days === 14 && co[0].recipients === 2, 'the never-expiring window: one 14-day review reminder', J(co));
    const mails = await until(async () => { const m = sink.messages.slice(mark).filter((x) => x.text?.includes(dWin.id) || x.text?.includes(dOwn.id)); return m.length >= 4 ? m : null; }, 20_000) ?? [];
    const to = (id) => mails.filter((m) => m.text.includes(id)).flatMap((m) => m.to);
    check(to(dWin.id).includes(dora.email.toLowerCase()) && to(dWin.id).includes(admin.email.toLowerCase()) && !to(dWin.id).includes(owen.email.toLowerCase()), 'mailed to Delta\'s owner and the Platform Admin, never Acme\'s owner', J(to(dWin.id)));
    const exp = mails.find((m) => m.text.includes(dWin.id)), revm = mails.find((m) => m.text.includes(dOwn.id));
    check(/approved as before/.test(exp?.text ?? '') && /not an expiry/.test(revm?.text ?? ''), 'the expiry mail says renewing is approved as before; the review mail says a review is not an expiry', J([exp?.text?.slice(0, 300), revm?.text?.slice(0, 300)]));
    const audits = await prisma.activityLog.count({ where: { resourceId: { in: [dWin.id, dOwn.id] }, action: 'POLICY_EXPIRY_REMINDED' } });
    check(audits === 2, 'each claim has its POLICY_EXPIRY_REMINDED', String(audits));
    await sleep(5000);
    check((await claims(dWin.id)).length === 1 && (await claims(dOwn.id)).length === 1, 'two sweeps later: still one each (once per threshold)');
    let dup = 'accepted';
    try { await prisma.policyExpiryReminder.create({ data: { ...cw[0], id: randomBytes(16).toString('hex') } }); } catch (e) { dup = /Unique constraint/i.test(e.message) ? 'unique' : e.message.slice(0, 120); }
    let upd = 'accepted';
    try { await prisma.policyExpiryReminder.update({ where: { id: cw[0].id }, data: { recipients: 9 } }); } catch (e) { upd = /never changed/.test(e.message) ? 'trigger' : e.message.slice(0, 120); }
    check(dup === 'unique' && upd === 'trigger', 'the database refuses a second claim of a threshold (unique) and any change to a claim (trigger)', J({ dup, upd }));
  }

  section('R05 races: approvals, cancel and dispatch, each at once');
  const ask = (ep, over = {}) => req('POST', `/endpoints/${ep.id}/actions`, { s: { ...S.sam, ip: ip() }, body: { actionId: 'windows.service.start', version: 1, params: { service: 'Spooler' }, reason: 'Ticket 77: nothing prints', ...over } });
  const job = (id) => prisma.actionJob.findUnique({ where: { id } });
  const view = async (id) => (await req('GET', `/actions/${id}`, { s: S.sam })).body?.data;
  const delivered = async (ep, id) => ((await heartbeat(ep)).data?.actions ?? []).find((d) => d.jobId === id)?.envelope ?? null;
  {
    // One prompt, used twice at once. Starting the Spooler is low impact: one approval signs it.
    let r = await ask(fd);
    const j1 = r.data;
    check(r.status === 201 && j1?.status === 'AWAITING_APPROVAL', 'a request awaits its approval', msg(r));
    const c = await challenge(j1.id);
    const assertion = pk.olivia.assert(c.body.options, { origin: ORIGIN });
    const both = await Promise.all([decide(j1.id, c.body.challengeId, assertion), decide(j1.id, c.body.challengeId, assertion)]);
    const ok = both.filter((x) => x.status === 200);
    check(ok.length === 1 && both.some((x) => x.status !== 200 && ['challenge_used', 'already_decided', 'not_awaiting'].includes(x.body?.error)), 'race: one approval prompt posted twice at once counts once', J(both.map((x) => [x.status, x.body?.error])));
    check((await view(j1.id))?.status === 'APPROVED', 'and the plan is signed once');

    // The same approver, two prompts, at once, on a high-impact plan that needs two people.
    r = await ask(fd, { actionId: 'windows.service.restart', params: { service: 'wuauserv' }, reason: 'Ticket 79: Windows Update stuck' });
    const jq = r.data;
    check(r.status === 201 && jq?.status === 'AWAITING_APPROVAL', 'a service restart (high impact) awaits two approvals', msg(r));
    const [c1, c2] = await Promise.all([challenge(jq.id), challenge(jq.id)]);
    const twice = await Promise.all([
      c1.status === 200 ? decide(jq.id, c1.body.challengeId, pk.olivia.assert(c1.body.options, { origin: ORIGIN })) : c1,
      c2.status === 200 ? decide(jq.id, c2.body.challengeId, pk.olivia.assert(c2.body.options, { origin: ORIGIN })) : c2,
    ]);
    check(twice.filter((x) => x.status === 200).length === 1 && (await view(jq.id))?.status === 'AWAITING_APPROVAL', 'race: one approver deciding twice at once counts once; it still awaits a second person', J(twice.map((x) => [x.status, x.body?.error])));
    r = await approve(jq.id, pk.olivia);
    check(r.status !== 200 && (await view(jq.id))?.status === 'AWAITING_APPROVAL', 'the same approver again: refused (already_decided)', J([r.status, r.body?.error]));
    await req('POST', `/actions/${jq.id}/cancel`, { s: S.sam });

    // Two dispatchers at once, then the agent's journal against a second run.
    simService(fd, 'stopped');
    const hbs = await Promise.all([heartbeat(fd), heartbeat(fd)]);
    const envs = hbs.map((h) => (h.data?.actions ?? []).find((d) => d.jobId === j1.id)?.envelope ?? null);
    const t = await prisma.actionTarget.findFirst({ where: { jobId: j1.id } });
    check(envs.some(Boolean) && envs.filter(Boolean).every((e) => J(e) === J(envs.find(Boolean))) && t.deliveredAt !== null, 'race: two heartbeats at once hand out the one signed envelope (the same bytes), never two plans', J({ got: envs.map(Boolean), deliveredAt: t.deliveredAt }));
    const env = envs.find(Boolean);
    const first = runAgent(fd, j1.id, env);
    check(first.outcome === 'succeeded' && simServiceNow(fd) === 'running', 'the agent runs it once', J(first));
    simService(fd, 'stopped');
    const second = runAgent(fd, j1.id, envs.filter(Boolean).at(-1));
    check(second.outcome === 'succeeded' && simServiceNow(fd) === 'stopped', 'the second copy is answered from the journal: the service is not started again', J(second));
    const hb = await heartbeat(fd, { actionResults: resultsOf(fd) }); clearAcked(fd, hb.data?.actionAcks);

    // Approve against cancel.
    r = await ask(rc, { actionId: 'windows.service.restart', params: { service: 'Spooler' }, reason: 'Ticket 80: the spooler hangs' });
    const j2 = r.data;
    await approve(j2.id, pk.olivia);
    check((await view(j2.id))?.status === 'AWAITING_APPROVAL', 'a second high-impact plan has one of its two approvals');
    const [ap, ca] = await Promise.all([approve(j2.id, pk.quinn), req('POST', `/actions/${j2.id}/cancel`, { s: S.sam })]);
    await view(j2.id);
    const env2 = await delivered(rc, j2.id);
    const row2 = await job(j2.id);
    const consistent = row2.status === 'CANCELED' ? env2 === null : (ca.status === 409 && env2 !== null);
    check(consistent, `race: approve and cancel at once end consistently (here: ${row2.status}; cancel ${ca.status}, approve ${ap.status}) — a canceled plan is never handed out`, J({ status: row2.status, cancel: ca.status, approve: [ap.status, ap.body?.error], delivered: !!env2 }));
    if (row2.status === 'CANCELED') {
      await sleep(500);
      check((await delivered(rc, j2.id)) === null && (await prisma.actionTarget.findFirst({ where: { jobId: j2.id } })).status === 'CANCELED', '…and a later heartbeat still hands nothing out');
    } else if (env2) {
      simService(rc, 'running'); runAgent(rc, j2.id, env2);
      const h2 = await heartbeat(rc, { actionResults: resultsOf(rc) }); clearAcked(rc, h2.data?.actionAcks);
    }

    // An actions pause against dispatch.
    r = await ask(rc, { reason: 'Ticket 78: nothing prints again' });
    const j3 = r.data;
    await approve(j3.id, pk.olivia);
    check((await view(j3.id))?.status === 'APPROVED', 'a third plan is approved');
    const [pz, hb3] = await Promise.all([
      prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: acme.id, kinds: ['actions'], reason: `PX ${sfx}: incident`, setById: admin.id, setBy: 'msp' } }),
      heartbeat(rc),
    ]);
    created.pauses.push(pz.id);
    const raced = (hb3.data?.actions ?? []).some((d) => d.jobId === j3.id);
    const later = await delivered(rc, j3.id);
    check(raced || later === null, `race: a pause set while a heartbeat dispatches — ${raced ? 'that heartbeat won and handed it out before the pause' : 'nothing handed out'}; once the pause is in, no heartbeat hands it out`, J({ raced, later: !!later }));
    if (!raced) {
      await prisma.containmentPause.update({ where: { id: pz.id }, data: { clearedAt: new Date(), clearedById: admin.id, clearReason: 'over' } });
      check(!!(await delivered(rc, j3.id)), 'lifted: the plan is handed out then (the pause held it, it did not drop it)');
    }
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  await new Promise((r) => server.close(() => r()));
  try {
    if (created.businesses.length) {
      const where = { customerId: { in: created.businesses } };
      await prisma.containmentPause.deleteMany({ where });
      await prisma.actionJob.deleteMany({ where: { ...where, retryOfId: { not: null } } });
      await prisma.actionJob.deleteMany({ where });
      await prisma.restartWindowAttempt.deleteMany({ where });
      await prisma.restartWindowSetting.deleteMany({ where });
      await prisma.automationPolicy.deleteMany({ where });
      await prisma.endpoint.updateMany({ where, data: { patchPolicyMode: 'inherit', patchPolicySeriesId: null } });
      await prisma.patchPolicy.deleteMany({ where });
      await prisma.patchPolicySeries.deleteMany({ where });
      await prisma.patchPolicyRevisionClaim.deleteMany({ where });
      await prisma.technicianAssignment.deleteMany({ where });
      await prisma.emailRecipient.deleteMany({ where: { OR: [where, { address: { endsWith: `-${sfx}@test.invalid` } }] } });
      const eps = await prisma.endpoint.findMany({ where, select: { id: true } });
      await prisma.endpointCommand.deleteMany({ where: { endpointId: { in: eps.map((e) => e.id) } } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: eps.map((e) => e.id) } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: eps.map((e) => e.id) } } });
      await prisma.membership.deleteMany({ where });
      await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    }
    if (created.users.length) {
      await prisma.userMfaMethod.deleteMany({ where: { userId: { in: created.users } } });
      await prisma.confirmPolicy.deleteMany({ where: { key: { in: [...RELAX, 'policy.neverexpire'] } } });
      for (const row of saved.confirm) await prisma.confirmPolicy.create({ data: row });
      await prisma.user.deleteMany({ where: { id: { in: created.users } } });
    }
    await prisma.smtpSettings.deleteMany({});
    if (saved.smtp) await prisma.smtpSettings.create({ data: saved.smtp });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
  rmSync(work, { recursive: true, force: true });
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (kids.api) console.error(kids.api.log.slice(-3000)); if (kids.signer) console.error(kids.signer.log.slice(-1500)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  });
