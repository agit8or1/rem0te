#!/usr/bin/env node
/**
 * End-to-end proof of KB holds, the effective patch policy and per-device
 * patch states (0.169, patch.kb-hold, patch.effective-policy,
 * patch.device-states, patch.external-exclusion-proof, §159).
 *
 * The compiled API on its own port (4681), a scratch database, and a signed
 * update repository from the offline release tool so a stand-in signed agent
 * counts as ready. No approval signer runs: every refusal proved here comes
 * before the signer is asked, so a request that is *not* refused fails at
 * the signer (APPROVAL_SIGNER_ERROR), which is how this suite tells the two
 * apart. Nothing here runs an agent, and nothing ran on real Windows.
 *
 *   cd apps/api && npx nest build
 *   RELEASE_BIN=/tmp/rem0te-release \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-kb-holds.mjs
 *
 * Proves: who may set a hold and over what scope (never another business),
 * the step-up (patching.kbhold, set to ask here) and the audit row with no
 * reason text; the affected devices; a ring request and an Install naming a
 * held KB refused KB_HELD with no plan or deployment stored; a device another
 * tool manages refused MANAGED_ELSEWHERE by createPlan with no plan stored;
 * ending early never asks; expiry recorded by the policy sweep; the database
 * refusing an edit or a delete; the effective policy route scoped and naming
 * the hold and the exclusion; the deployment view's device states in words.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const BIN = process.env.RELEASE_BIN;
if (!BIN) { console.error('RELEASE_BIN (rem0te-release) is required'); process.exit(2); }
const PORT = Number(process.env.KB_HOLD_API_PORT ?? 4681);
if ([3000, 3001, 443, 4000, 4001].includes(PORT) || PORT < 4681 || PORT > 4689) { console.error('refusing a port outside 4681–4689'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'kbhold-e2e-password-123';
const ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1'];
const SECURITY = '0fa1201d-4330-4fa8-8ae9-b877473b6441';
const U1 = { updateId: '11111111-2222-4333-8444-555555555551', revision: 200 };
const U2 = { updateId: '11111111-2222-4333-8444-555555555552', revision: 201 };

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const DAY = 86_400_000;

// ── The release machine: a published signed agent, so readiness passes ───────
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-kbhold-'));
const keys = path.join(work, 'keys'); mkdirSync(keys);
const repo = path.join(work, 'repo');
const files = path.join(work, 'files'); mkdirSync(files);
const rel = (...a) => execFileSync(BIN, a, { encoding: 'utf8' });
for (const k of ['r1', 'r2', 'r3', 'targets', 'snapshot', 'timestamp']) rel('keygen', '-out', path.join(keys, `${k}.pem`));
rel('init', '-repo', repo, '-root-key', path.join(keys, 'r1.pem'), '-root-key', path.join(keys, 'r2.pem'), '-root-key', path.join(keys, 'r3.pem'),
  '-root-threshold', '2', '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'));
const slot = Buffer.concat([Buffer.from('REM0TE_INST_URL:'), Buffer.alloc(240)]);
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.169 '), randomBytes(64), slot]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`);

// ── The API ─────────────────────────────────────────────────────────────────
let api = null;
const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, UPDATE_REPO_DIR: repo, MONITOR_SWEEP: 'off',
  // No signer: a request that passes the portal's holds fails there, never signs.
  APPROVAL_SIGNER_INTERNAL_URL: `http://127.0.0.1:${PORT + 1}`,
  ACTION_RETRY_SWEEP: 'off', PATCH_POLICY_SWEEP: 'on', PATCH_POLICY_SWEEP_SECONDS: '2',
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api?.log.slice(-3000)}`);
}

async function req(method, p, { s, body, business } = {}) {
  await sleep(40);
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

const update = (u, kb) => ({ ...u, kb, title: `${kb} Cumulative Update (stand-in)`, classification: SECURITY, className: 'Security Updates', severity: 'Critical', downloaded: false, rebootBehavior: 1, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 1000 });
const posture = (managers = []) => ({
  schema: 'rem0te-patch-posture/1', scannedAt: new Date().toISOString(), updates: [update(U1, 'KB5034441'), update(U2, 'KB5000001')],
  history: [], reboot: { pending: false, sources: [] }, managers, autoUpdate: 'enabled',
});
const heartbeat = (pc, extra = {}) => req('POST', '/enrollment/heartbeat', {
  body: { rustdeskId: pc.rid, agentSecret: pc.secret, hostname: pc.hostname, platform: 'Windows', updateChannel: 'signed', agentActions: ACTIONS, agentSha256: AGENT_SHA, ...extra },
});

const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  await confirmEverythingAsks(prisma);
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme with FRONTDESK, BACKOFFICE and INTUNE-PC, Birch with BIRCH-PC');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `KH Acme ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `KH Birch ${sfx}` } });
  created.businesses.push(acme.id, birch.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `kh-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'KH', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const sam = await mkUser('sam-tech'), owen = await mkUser('owen-owner'), vic = await mkUser('vic-viewer'), bea = await mkUser('bea-birch');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: vic.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  await prisma.membership.create({ data: { userId: bea.id, tenantId: tenant.id, customerId: birch.id, roleId: roleOwner.id, capabilities: [] } });
  // A grant with no preset: the patching capabilities a hold needs, over the whole customer (no preset produces computers:edit).
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: sam.id, capabilities: ['computers:view', 'computers:edit', 'actions:request'] } });
  const site = await prisma.site.create({ data: { tenantId: tenant.id, customerId: acme.id, name: 'KH HQ' } });
  const pcs = {};
  for (const [name, biz, siteId] of [['FRONTDESK', acme, site.id], ['BACKOFFICE', acme, null], ['INTUNE-PC', acme, null], ['BIRCH-PC', birch, null]]) {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: biz.id, siteId, name, hostname: name, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    const pc = { id: e.id, rid: String(100000000 + ((Math.random() * 899999999) | 0)), secret: randomBytes(24).toString('hex'), hostname: name };
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: pc.rid, agentSecretHash: sha(pc.secret) } });
    pcs[name] = pc;
  }
  const group = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `KH ring ${sfx}` } });
  await prisma.endpointGroupMember.create({ data: { endpointGroupId: group.id, endpointId: pcs.BACKOFFICE.id } });
  const birchGroup = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: birch.id, name: `KH birch ${sfx}` } });

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const S = {};
  for (const [k, u] of Object.entries({ sam, owen, vic, bea })) S[k] = await login(u.email);
  for (const pc of Object.values(pcs)) {
    const hb = await heartbeat(pc, { patchPosture: posture() });
    if (!hb.body?.data?.patchPostureAck) throw new Error(`posture not stored for ${pc.hostname}: ${msg(hb)}`);
  }
  check(true, 'two customers, four devices with a signed scan offering KB5034441 and KB5000001, four people');

  // A deployment made before any hold, over FRONTDESK (ring 0) and INTUNE-PC (ring 1), all at once.
  const dep = await req('POST', '/patching/deployments', { s: S.sam, body: { businessId: acme.id, name: 'December updates', updates: [U1, U2], rings: [[pcs.FRONTDESK.id], [pcs['INTUNE-PC'].id]], staging: 'none', windowHours: 4 } });
  check(dep.status === 201, 'a deployment over FRONTDESK and INTUNE-PC is stored before any hold', msg(dep));
  const depId = dep.body?.data?.id;
  const jobs = () => prisma.actionJob.count({ where: { customerId: acme.id } });

  section('Externally managed devices are excluded, and createPlan proves it');
  {
    let r = await req('POST', '/patching/deployments', { s: S.sam, body: { businessId: acme.id, name: 'Has Intune', updates: [U1], rings: [[pcs['INTUNE-PC'].id]], staging: 'none' } });
    check(r.status === 201, 'before Intune: a deployment may name INTUNE-PC', msg(r));
    // Now its scan says Intune manages its updates.
    await heartbeat(pcs['INTUNE-PC'], { patchPosture: posture(['mdm_policy']) });
    r = await req('POST', '/patching/deployments', { s: S.sam, body: { businessId: acme.id, name: 'After Intune', updates: [U1], rings: [[pcs['INTUNE-PC'].id]], staging: 'none' } });
    check(r.status === 409 && code(r) === 'MANAGED_ELSEWHERE', 'a new deployment naming it → MANAGED_ELSEWHERE', msg(r));
    const before = await jobs();
    r = await req('POST', `/patching/deployments/${depId}/rings/1/request`, { s: S.sam, body: { reason: 'December window' } });
    check(r.status === 409 && code(r) === 'MANAGED_ELSEWHERE', 'requesting the ring that names it (deployment made before) → createPlan refuses MANAGED_ELSEWHERE', msg(r));
    check((await jobs()) === before, 'no plan (ActionJob) was stored for the externally managed device');
    const e = await req('GET', `/endpoints/${pcs['INTUNE-PC'].id}/effective-patch-policy`, { s: S.owen });
    check(e.status === 200 && /MDM \(Intune\)/.test(e.body?.data?.managedElsewhere?.text ?? ''), 'its effective policy says it is excluded, managed by MDM (Intune)', msg(e));
  }

  section('Setting a hold: who may, over what, and what is refused');
  const post = (s, body) => req('POST', '/patching/kb-holds', { s, body });
  const good = { businessId: acme.id, scope: 'customer', targetId: null, kb: 'KB5034441', reason: 'Breaks the label printer driver', expiresInDays: 14 };
  let hold;
  {
    let r = await post(await stepUp(S.vic), good);
    check(r.status === 403 && code(r) === 'NOT_ALLOWED', 'a Business User with only View computers → 403', msg(r));
    r = await post(await stepUp(S.bea), good);
    check(r.status === 404 || r.status === 403, 'another customer\'s owner → refused', msg(r));
    r = await post(await stepUp(S.owen), { ...good, scope: 'group', targetId: birchGroup.id });
    check(r.status === 404, 'a group of another business → 404, never held across businesses', msg(r));
    r = await post(await stepUp(S.owen), { ...good, scope: 'endpoint', targetId: pcs['BIRCH-PC'].id });
    check(r.status === 404, 'a device of another business → 404', msg(r));
    for (const [bad, c] of [[{ kb: 'KB12' }, 'BAD_KB'], [{ reason: 'no' }, 'BAD_KB_HOLD_REASON'], [{ expiresInDays: 91 }, 'BAD_KB_HOLD_EXPIRY'], [{ expiresInDays: 0 }, 'BAD_KB_HOLD_EXPIRY'], [{ extra: 1 }, 'BAD_KB_HOLD']]) {
      r = await post(await stepUp(S.owen), { ...good, ...bad });
      check(r.status === 400 && code(r) === c, `${JSON.stringify(bad)} → ${c}`, msg(r));
    }
    check((await prisma.patchKbHold.count({ where: { customerId: { in: created.businesses } } })) === 0, 'nothing was stored by any refusal');
    r = await post(S.owen, good);
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'without a fresh sign-in → 403 STEP_UP_REQUIRED (patching.kbhold, set to ask here)', msg(r));
    r = await post(await stepUp(S.owen), good);
    check(r.status === 201 && r.body?.data?.state === 'in_force' && r.body.data.kb === 'KB5034441', 'the owner, freshly signed in, holds KB5034441 for the whole customer for 14 days', msg(r));
    hold = r.body?.data;
    const a = await prisma.activityLog.findFirst({ where: { resourceId: hold?.id, action: 'PATCH_KB_HOLD_SET' } });
    check(a?.customerId === acme.id && a.metadata?.kb === 'KB5034441' && a.metadata?.hasReason === true && !JSON.stringify(a.metadata).includes('label printer'), 'PATCH_KB_HOLD_SET audited with ids and the KB, never the reason');
    r = await post(await stepUp(S.owen), good);
    check(r.status === 409 && code(r) === 'KB_HOLD_EXISTS', 'the same hold twice → KB_HOLD_EXISTS', msg(r));
    r = await post(await stepUp(S.sam), { ...good, scope: 'group', targetId: group.id, kb: 'KB5000001' });
    check(r.status === 201, 'the technician holds KB5000001 on a device group', msg(r));
    const l = await req('GET', `/patching/kb-holds?businessId=${acme.id}`, { s: S.vic, business: acme.id });
    const mine = l.body?.data?.holds?.find((h) => h.id === hold?.id);
    check(l.status === 200 && mine?.affected === 3 && mine.mayEnd === false, 'a viewer sees the hold, that three visible devices are offered it, and may not end it', msg(l));
    const af = await req('GET', `/patching/kb-holds/${hold?.id}/affected`, { s: S.owen });
    const names = (af.body?.data?.devices ?? []).map((d) => d.hostname).sort().join();
    check(af.status === 200 && names === 'BACKOFFICE,FRONTDESK,INTUNE-PC', 'affected: the covered devices whose last scan offers the KB, never BIRCH-PC', `${msg(af)} ${names}`);
    const bl = await req('GET', `/patching/kb-holds?businessId=${acme.id}`, { s: S.bea, business: acme.id });
    check(bl.status === 403 || bl.status === 404, 'another customer\'s owner cannot list Acme\'s holds', msg(bl));
  }

  section('A held KB is never installed where it is held');
  {
    const before = await jobs();
    let r = await req('POST', `/patching/deployments/${depId}/rings/0/request`, { s: S.sam, body: { reason: 'December window' } });
    check(r.status === 409 && code(r) === 'KB_HELD' && /KB5034441 is held on FRONTDESK/.test(r.body?.message ?? ''), 'requesting a ring that names the held KB → KB_HELD, before the signer is asked', msg(r));
    check((await jobs()) === before, 'no plan was stored');
    const deps = await prisma.patchDeployment.count({ where: { customerId: acme.id } });
    r = await req('POST', `/endpoints/${pcs.FRONTDESK.id}/patches/install`, { s: await stepUp(S.sam), body: { updates: [U1], reason: 'Install now please' } });
    check(r.status === 409 && code(r) === 'KB_HELD', 'Install updates on the device naming the held KB → KB_HELD', msg(r));
    check((await prisma.patchDeployment.count({ where: { customerId: acme.id } })) === deps, 'and no one-device deployment was stored for it');
    const d = await req('GET', `/patching/deployments/${depId}`, { s: S.sam });
    const fd = d.body?.data?.rings?.[0]?.computers?.find((c) => c.endpointId === pcs.FRONTDESK.id);
    check(d.status === 200 && fd?.kbHeld?.[0]?.kb === 'KB5034441', 'the deployment view says KB5034441 is held on FRONTDESK', msg(d));
    check(fd?.deviceState?.state === 'not_planned' && typeof fd.deviceState.words === 'string', 'and gives its state in words (not planned: no plan exists)', JSON.stringify(fd?.deviceState));
    const intune = d.body?.data?.rings?.[1]?.computers?.find((c) => c.endpointId === pcs['INTUNE-PC'].id);
    check(intune?.deviceState?.state === 'managed_elsewhere', 'INTUNE-PC reads Managed elsewhere', JSON.stringify(intune?.deviceState));
    check(Array.isArray(d.body?.data?.deviceStates) && d.body.data.deviceStates.some((x) => x.state === 'managed_elsewhere'), 'the deployment tallies its devices by state');
  }

  section('The effective patch policy of one device');
  {
    let r = await req('GET', `/endpoints/${pcs.FRONTDESK.id}/effective-patch-policy`, { s: S.vic });
    const v = r.body?.data;
    check(r.status === 200 && v?.source?.kind === 'none' && v.state === 'none'
      && v.candidates?.map((c) => c.kind).join(',') === 'device_setting,hand_made,target,company_wide,none'
      && v.candidates.filter((c) => c.won).length === 1 && v.candidates[4].won, 'a viewer reads it: nothing names FRONTDESK, so no automatic patching, with every source listed', msg(r));
    check(v?.kbHolds?.some((h) => h.kb === 'KB5034441') && !v.kbHolds.some((h) => h.kb === 'KB5000001'), 'it lists the customer hold, and not the group hold FRONTDESK is outside');
    check(v?.managedElsewhere === null, 'FRONTDESK is not managed elsewhere');
    r = await req('GET', `/endpoints/${pcs.BACKOFFICE.id}/effective-patch-policy`, { s: S.owen });
    check(r.body?.data?.kbHolds?.length === 2, 'BACKOFFICE, in the group, has both holds', msg(r));
    r = await req('GET', `/endpoints/${pcs.FRONTDESK.id}/effective-patch-policy`, { s: S.bea });
    check(r.status === 404 || r.status === 403, 'another customer\'s owner → refused', msg(r));
    r = await req('GET', `/endpoints/not-an-id!/effective-patch-policy`, { s: S.owen });
    check(r.status === 404 || r.status === 403, 'a malformed id → refused', msg(r));
  }

  section('Ending a hold early never asks; expiry is recorded by the sweep');
  {
    let r = await req('POST', `/patching/kb-holds/${hold.id}/end`, { s: S.vic });
    check(r.status === 403 && code(r) === 'NOT_ALLOWED', 'a viewer cannot end it', msg(r));
    r = await req('POST', `/patching/kb-holds/${hold.id}/end`, { s: S.owen });
    check(r.status === 200 && r.body?.data?.state === 'revoked', 'the owner ends it with no fresh sign-in', msg(r));
    const a = await prisma.activityLog.findFirst({ where: { resourceId: hold.id, action: 'PATCH_KB_HOLD_ENDED' } });
    check(a?.metadata?.endReason === 'revoked' || a?.metadata?.cause === 'revoked', 'PATCH_KB_HOLD_ENDED audited as revoked', JSON.stringify(a?.metadata));
    r = await req('POST', `/patching/kb-holds/${hold.id}/end`, { s: S.owen });
    check(r.status === 409 && code(r) === 'KB_HOLD_OVER', 'ending it twice → KB_HOLD_OVER', msg(r));
    r = await req('POST', `/patching/deployments/${depId}/rings/0/request`, { s: S.sam, body: { reason: 'December window' } });
    check(code(r) !== 'KB_HELD' && r.status >= 400, 'with the hold ended the ring passes the hold and reaches the signer (not running here)', msg(r));
    // A hold already past its expiry, written as the database allows (made two days ago for one day).
    const old = await prisma.patchKbHold.create({ data: { tenantId: tenant.id, customerId: acme.id, scope: 'endpoint', endpointId: pcs.FRONTDESK.id, kb: 'KB5099999', reason: 'An old hold', createdAt: new Date(Date.now() - 2 * DAY), expiresAt: new Date(Date.now() - DAY + 60_000), createdById: owen.id } });
    let ended = null;
    for (let i = 0; i < 30 && !ended?.endedAt; i++) { await sleep(500); ended = await prisma.patchKbHold.findUnique({ where: { id: old.id } }); }
    check(ended?.endReason === 'expired' && ended.endedById === null, 'the policy sweep records it as expired, by nobody', JSON.stringify(ended));
    const e = await prisma.activityLog.findFirst({ where: { resourceId: old.id, action: 'PATCH_KB_HOLD_ENDED' } });
    check(!!e, 'and audits the end');
  }

  section('The database keeps a hold as it was set');
  {
    let refused = false;
    try { await prisma.patchKbHold.update({ where: { id: hold.id }, data: { reason: 'rewritten' } }); } catch { refused = true; }
    check(refused, '0150 refuses an edit');
    refused = false;
    try { await prisma.patchKbHold.delete({ where: { id: hold.id } }); } catch { refused = true; }
    check(refused, '0150 refuses deleting a hold while its customer exists');
    refused = false;
    try { await prisma.patchKbHold.create({ data: { tenantId: tenant.id, customerId: acme.id, scope: 'customer', kb: 'KB5011111', reason: 'Too long', expiresAt: new Date(Date.now() + 91 * DAY), createdById: owen.id } }); } catch { refused = true; }
    check(refused, '0150 refuses an expiry over 90 days');
    refused = false;
    try { await prisma.patchKbHold.create({ data: { tenantId: tenant.id, customerId: acme.id, scope: 'endpoint', endpointId: pcs['BIRCH-PC'].id, kb: 'KB5011112', reason: 'Wrong business', expiresAt: new Date(Date.now() + 9 * DAY), createdById: owen.id } }); } catch { refused = true; }
    check(refused, '0150 refuses a hold naming another business\'s device');
  }
}

async function cleanup() {
  if (api && api.exitCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); });
  try {
    if (created.businesses.length) {
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.patchDeployment.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: eps.map((x) => x.id) } } });
      await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: eps.map((x) => x.id) } } });
      await prisma.endpointGroup.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: eps.map((x) => x.id) } } });
      await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
      const left = await prisma.patchKbHold.count({ where: { customerId: { in: created.businesses } } });
      if (left) console.error(`cleanup: ${left} hold(s) left`);
    }
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
  rmSync(work, { recursive: true, force: true });
}

all()
  .catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  });
