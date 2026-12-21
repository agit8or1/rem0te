#!/usr/bin/env node
/**
 * End-to-end proof of patch blackout windows (0.117, pm.lifecycle, §111):
 * the portal holds the first delivery of a plan a blackout covers while the
 * blackout is in force — for the customer's own blackout and for every
 * customer's — and hands it over once the blackout is ended; a person's own
 * request is never held; a redelivery is never held. Setting one never asks
 * to confirm it is you; ending one does (patching.blackout, set to ask here).
 *
 * Self-contained, like e2e-action-retry.mjs: a signed update repository from
 * the offline release tool, the approval signer as its own process, the
 * compiled API on its own port (4121), a scratch database, synthetic passkeys
 * through the signer's real WebAuthn verification, and rem0te-action-sim.
 *
 *   cd apps/api && npx nest build
 *   RELEASE_BIN=/tmp/rem0te-release ACTION_SIM=/tmp/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-blackouts.mjs
 *
 * A held plan is made here by marking an approved service-restart plan as
 * held (blackoutHeld), which is what createPlan stores for an update install,
 * a deployment ring or a plan under an approved schedule; those paths need
 * scan data and policies this suite does not build. createPlan's refusal
 * (BLACKOUT_ACTIVE) and the sweeps' checks are held by unit-blackouts.mjs
 * and §111. FIXTURE-TESTED: nothing here ran on real Windows.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import { seedBuiltInPresets } from './lib/presets.mjs';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const C = require(path.join(dist, 'integration/crypto.js'));
const { canonicalJson } = C;

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
if (!BIN || !SIM) { console.error('RELEASE_BIN (rem0te-release) and ACTION_SIM (rem0te-action-sim) are required'); process.exit(2); }
const PORT = Number(process.env.BLACKOUT_API_PORT ?? 4121);
const SIGNER_PUBLIC = Number(process.env.BLACKOUT_SIGNER_PUBLIC_PORT ?? 4122);
const SIGNER_INTERNAL = Number(process.env.BLACKOUT_SIGNER_INTERNAL_PORT ?? 4123);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ROOT = `http://127.0.0.1:${PORT}`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'blackout-e2e-password-123';
const ALL_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');

// ── The release machine ─────────────────────────────────────────────────────
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-blackout-'));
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
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.117 '), randomBytes(64), slot]);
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
async function stop(name) { const p = kids[name]; if (!p || p.exitCode !== null) return; await new Promise((r) => { p.once('exit', r); p.kill('SIGTERM'); }); }
const signerEnv = { ...process.env, APPROVAL_SIGNER_DIR: signerDir, APPROVAL_ORIGIN: ORIGIN, APPROVAL_RP_ID: '127.0.0.1', APPROVAL_PUBLIC_PORT: String(SIGNER_PUBLIC), APPROVAL_INTERNAL_PORT: String(SIGNER_INTERNAL) };
delete signerEnv.DATABASE_URL;

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, UPDATE_REPO_DIR: repo, MONITOR_SWEEP: 'off',
  WEBAUTHN_RP_ID: '127.0.0.1', APPROVAL_SIGNER_INTERNAL_URL: `http://127.0.0.1:${SIGNER_INTERNAL}`,
  ACTION_RETRY_SWEEP: 'off',
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
async function waitUp(url, name) {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(url); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`${name} did not come up:\n${kids[name]?.log.slice(-3000)}`);
}

// ── HTTP helpers ────────────────────────────────────────────────────────────
async function req(method, p, { s, body, business } = {}) {
  await sleep(60);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${JSON.stringify(r.body)}`);
  return { ...s, stepUp: m[1] };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${m[1]}`;
  return s;
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 300)}`;
const sj = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* html */ } return { status: r.status, body: b }; };
const signerPost = (id, p, body) => sj(`${ORIGIN}/approve/${id}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
async function approve(jobId, who, { decision = 'approve', role = 'approver' } = {}) {
  const c = await signerPost(jobId, '/challenge', { decision, role });
  if (c.status !== 200) return c;
  return signerPost(jobId, '/decide', { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}
const heartbeat = (ep, extra = {}) => req('POST', '/enrollment/heartbeat', {
  body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows', updateChannel: 'signed', agentActions: ep.actions, agentSha256: AGENT_SHA, ...extra },
});


const created = { businesses: [], users: [], blackouts: [] };
const ALL6 = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1'];
const iso = (ms) => new Date(Date.now() + ms).toISOString();
const H = 3_600_000;

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const leftovers = await prisma.patchBlackout.count({ where: { customerId: null, endedAt: null, endsAt: { gt: new Date() } } });
  if (leftovers) throw new Error(`refusing: this database has ${leftovers} open blackout(s) for every customer, which would hold other suites' plans`);
  await confirmEverythingAsks(prisma);
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme with FRONTDESK, Birch; an owner, a viewer, an L3 technician, two approvers');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `BO Acme ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `BO Birch ${sfx}` } });
  created.businesses.push(acme.id, birch.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `bo-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'BO', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const sam = await mkUser('sam-l3'), owen = await mkUser('owen-owner'), vic = await mkUser('vic-viewer'), bea = await mkUser('bea-birch');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: vic.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  await prisma.membership.create({ data: { userId: bea.id, tenantId: tenant.id, customerId: birch.id, roleId: roleOwner.id, capabilities: [] } });
  await seedBuiltInPresets(prisma); // §248: the API seeds the built-in presets at start-up; run alone, none has yet
  const l3 = await prisma.technicianPreset.findUnique({ where: { key: 'l3-senior' } });
  if (!l3) throw new Error('built-in presets missing: boot the API once against this database (run-e2e.sh does)');
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: sam.id, presetId: l3.id, capabilities: [] } });
  const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: acme.id, name: 'FRONTDESK', hostname: 'FRONTDESK', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
  const fd = { id: e.id, rid: String(100000000 + ((Math.random() * 899999999) | 0)), secret: randomBytes(24).toString('hex'), productType: 1, hostname: 'FRONTDESK', actions: ALL6, channel: 'signed' };
  await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: fd.rid, agentSecretHash: sha(fd.secret) } });
  fd.state = path.join(work, 'agent-FRONTDESK'); mkdirSync(fd.state);
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'BO olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'BO quinn' }) };
  for (const k of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: k.userId, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = {};
  for (const [k, u] of Object.entries({ sam, owen, vic, bea, olivia, quinn })) S[k] = await login(u.email);
  for (const who of ['olivia', 'quinn']) {
    const list = await req('GET', '/auth/passkeys', { s: S[who] });
    const mine = (list.body?.data ?? list.body ?? [])[0];
    const add = signerCli(['roster', 'add', '--export', mine.approvalExport, '--approve', '*', '--confirm-fingerprint', mine.approvalFingerprint]);
    if (add.status !== 0) throw new Error(`roster add ${who}: ${add.stderr}`);
  }
  await heartbeat(fd);
  check(true, 'two customers, one device, six people; approvers on the signer\'s roster');

  const post = (s, body) => req('POST', '/patching/blackouts', { s, body });
  const list = (s, biz) => req('GET', `/patching/blackouts?businessId=${biz}`, { s, business: biz });
  const endIt = (s, id) => req('POST', `/patching/blackouts/${id}/end`, { s });

  section('Setting one: who may, and what is refused');
  let acmeBo;
  {
    let r = await post(S.vic, { businessId: acme.id, name: 'Quarter close', startsAt: iso(-60_000), endsAt: iso(2 * H) });
    check(r.status === 403 && code(r) === 'NOT_ALLOWED', 'a Business User without ownership → 403', msg(r));
    r = await post(S.bea, { businessId: acme.id, name: 'Quarter close', startsAt: iso(-60_000), endsAt: iso(2 * H) });
    check(r.status === 403 || r.status === 404, 'another customer\'s owner → refused', msg(r));
    r = await post(S.owen, { businessId: null, name: 'Everyone', startsAt: iso(-60_000), endsAt: iso(2 * H) });
    check(r.status === 403 && code(r) === 'NOT_ALLOWED', 'a blackout for every customer, by a Business Owner → 403 (Platform Admin only)', msg(r));
    r = await post(S.owen, { businessId: acme.id, name: 'Too long', startsAt: iso(H), endsAt: iso(H + 32 * 24 * H) });
    check(r.status === 409 && code(r) === 'BLACKOUT_TOO_LONG', 'longer than 31 days → BLACKOUT_TOO_LONG', msg(r));
    r = await post(S.owen, { businessId: acme.id, name: 'Past', startsAt: iso(-3 * H), endsAt: iso(-H) });
    check(r.status === 409 && code(r) === 'BAD_BLACKOUT_TIME', 'one already over → BAD_BLACKOUT_TIME', msg(r));
    r = await post(S.owen, { businessId: acme.id, name: 'x', startsAt: iso(H), endsAt: iso(2 * H), extra: true });
    check(r.status === 409 && code(r) === 'BAD_BLACKOUT', 'an unknown field → BAD_BLACKOUT', msg(r));
    check((await prisma.patchBlackout.count({ where: { customerId: { in: created.businesses } } })) === 0, 'nothing was stored by any refusal');
    r = await post(S.owen, { businessId: acme.id, name: 'Quarter close', startsAt: iso(-60_000), endsAt: iso(2 * H) });
    check(r.status === 201 && r.body?.data?.state === 'in_force', 'the owner sets one, no fresh sign-in asked (setting never asks)', msg(r));
    acmeBo = r.body?.data;
    if (acmeBo) created.blackouts.push(acmeBo.id);
    const a = await prisma.activityLog.findFirst({ where: { resourceId: acmeBo?.id, action: 'PATCH_BLACKOUT_SET' } });
    check(a?.customerId === acme.id && a.metadata?.scope === 'customer', 'PATCH_BLACKOUT_SET audited');
    const l = await list(S.sam, acme.id);
    check(l.status === 200 && l.body?.data?.active?.id === acmeBo?.id && l.body.data.canEdit === false && /whole customer/.test(l.body.data.refusal ?? ''), 'the L3 technician reads it as in force; without computers:edit and actions:request over the whole customer, may not edit it (restart windows\' rule)', JSON.stringify({ canEdit: l.body?.data?.canEdit, refusal: l.body?.data?.refusal }));
    const lb = await list(S.bea, acme.id);
    check(lb.status === 403 || lb.status === 404, 'another customer\'s owner cannot read Acme\'s', msg(lb));
    const lbb = await list(S.bea, birch.id);
    check(lbb.status === 200 && lbb.body?.data?.active === null, 'Birch is not held by Acme\'s blackout', msg(lbb));
  }

  const restart = { actionId: 'windows.service.restart', version: 1, params: { service: 'Spooler' }, reason: 'Ticket 31: print queue stuck' };
  async function approvedPlan() {
    const r = await req('POST', `/endpoints/${fd.id}/actions`, { s: { ...S.sam, ip: ip() }, business: acme.id, body: restart });
    if (r.status !== 201) throw new Error(`request: ${msg(r)}`);
    await approve(r.body.data.id, pk.olivia); await approve(r.body.data.id, pk.quinn);
    return r.body.data.id;
  }
  const delivered = async (jobId) => ((await heartbeat(fd)).body?.data?.actions ?? []).some((d) => d.jobId === jobId);
  const finish = async (jobId) => prisma.actionTarget.updateMany({ where: { jobId }, data: { status: 'CANCELED', statusReason: 'test_done' } }).then(() => prisma.actionJob.update({ where: { id: jobId }, data: { status: 'CANCELED' } }));

  section('A person\'s own request is not held');
  {
    const id = await approvedPlan();
    const job = await prisma.actionJob.findUnique({ where: { id } });
    check(job.blackoutHeld === false, 'a service restart asked for on the Actions tab is not a held plan');
    check(await delivered(id), 'it is handed over during the blackout');
    await finish(id);
  }

  section('A held plan waits for the blackout, and goes once it is ended (which asks to confirm)');
  {
    const id = await approvedPlan();
    await prisma.actionJob.update({ where: { id }, data: { blackoutHeld: true } });
    check(!(await delivered(id)) && !(await delivered(id)), 'held: not handed over on two heartbeats');
    const t = await prisma.actionTarget.findFirst({ where: { jobId: id } });
    check(t.status === 'PENDING', 'it waits PENDING (not cancelled)', t.status);
    let r = await endIt(S.owen, acmeBo.id);
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'ending it without a fresh sign-in → 403 STEP_UP_REQUIRED (patching.blackout)', msg(r));
    r = await endIt(await stepUp(S.vic), acmeBo.id);
    check(r.status === 403 && code(r) === 'NOT_ALLOWED', 'a Business User cannot end it, even freshly signed in', msg(r));
    r = await endIt(await stepUp(S.owen), acmeBo.id);
    check(r.status === 200 && r.body?.data?.state === 'ended', 'the owner, freshly signed in, ends it', msg(r));
    const a = await prisma.activityLog.findFirst({ where: { resourceId: acmeBo.id, action: 'PATCH_BLACKOUT_ENDED' } });
    check(a?.metadata?.started === true, 'PATCH_BLACKOUT_ENDED audited');
    r = await endIt(await stepUp(S.owen), acmeBo.id);
    check(r.status === 409 && code(r) === 'BLACKOUT_OVER', 'ending it twice → BLACKOUT_OVER', msg(r));
    check(await delivered(id), 'the held plan is handed over at the next heartbeat');
    section('Redelivery is never held');
    const g = await prisma.patchBlackout.create({ data: { tenantId: tenant.id, customerId: acme.id, name: 'Late', startsAt: new Date(Date.now() - 60_000), endsAt: new Date(Date.now() + H), createdById: owen.id } });
    created.blackouts.push(g.id);
    check(await delivered(id), 'a plan already handed over is handed over again during a new blackout');
    await prisma.patchBlackout.update({ where: { id: g.id }, data: { endedAt: new Date(), endedById: owen.id } });
    await finish(id);
  }

  section('Every customer\'s blackout holds this customer too');
  {
    const id = await approvedPlan();
    await prisma.actionJob.update({ where: { id }, data: { blackoutHeld: true } });
    const g = await prisma.patchBlackout.create({ data: { tenantId: tenant.id, customerId: null, name: `BO everyone ${sfx}`, startsAt: new Date(Date.now() - 60_000), endsAt: new Date(Date.now() + H), createdById: owen.id } });
    created.blackouts.push(g.id);
    try {
      check(!(await delivered(id)), 'held by the blackout for every customer');
      const l = await list(S.owen, acme.id);
      check(l.body?.data?.active?.scope === 'all' && l.body.data.canEditAll === false, 'the owner sees it, and may not end it', msg(l));
      const r = await endIt(await stepUp(S.owen), g.id);
      check(r.status === 404, 'ending every customer\'s blackout is not the owner\'s (404)', msg(r));
    } finally {
      await prisma.patchBlackout.update({ where: { id: g.id }, data: { endedAt: new Date(), endedById: owen.id } });
    }
    check(await delivered(id), 'once ended, the plan is handed over');
    await finish(id);
  }

  section('The database keeps a blackout as it was set');
  {
    let refused = false;
    try { await prisma.patchBlackout.update({ where: { id: acmeBo.id }, data: { name: 'renamed' } }); } catch { refused = true; }
    check(refused, '0112 refuses an edit to an ended blackout');
    const fresh = await prisma.patchBlackout.create({ data: { tenantId: tenant.id, customerId: birch.id, name: 'Future', startsAt: new Date(Date.now() + H), endsAt: new Date(Date.now() + 2 * H), createdById: bea.id } });
    created.blackouts.push(fresh.id);
    refused = false;
    try { await prisma.patchBlackout.update({ where: { id: fresh.id }, data: { endsAt: new Date(Date.now() + 3 * H) } }); } catch { refused = true; }
    check(refused, '0112 refuses moving an open blackout\'s end (end it and set another)');
    refused = false;
    try { await prisma.patchBlackout.create({ data: { tenantId: tenant.id, customerId: birch.id, name: 'Long', startsAt: new Date(), endsAt: new Date(Date.now() + 40 * 24 * H), createdById: bea.id } }); } catch { refused = true; }
    check(refused, '0112 refuses a span over 31 days');
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  try {
    if (created.blackouts.length) await prisma.patchBlackout.deleteMany({ where: { id: { in: created.blackouts } } });
    if (created.businesses.length) {
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: eps.map((x) => x.id) } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: eps.map((x) => x.id) } } });
      await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    }
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
  rmSync(work, { recursive: true, force: true });
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (kids.api) console.error(kids.api.log.slice(-2500)); if (kids.signer) console.error(kids.signer.log.slice(-1500)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  });
