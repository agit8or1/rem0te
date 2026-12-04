#!/usr/bin/env node
/**
 * End-to-end proof of security policies in audit mode (v0.127,
 * sec.policy-engine, §120):
 *   - reading needs security:view; creating, revising and assigning need
 *     security:configure with whole-customer reach (a Business User with a
 *     per-device grant gets SCOPE_TOO_WIDE); a global policy is a Platform
 *     Admin's;
 *   - with the policy set to ask, create, revise and assign ask to confirm
 *     it is you (security.policy) and write nothing until it is confirmed;
 *     removing an assignment never asks;
 *   - a revision is checked strictly: an observation, an unknown field
 *     (a smuggled "mode") and enforce mode are refused; the same document
 *     again is REVISION_UNCHANGED; an exported revision imports with the
 *     same digest;
 *   - the audit rows carry ids and the digest, never the reason's text;
 *   - the effective policy on a device: the most specific assignment wins
 *     with its reason; two groups disagreeing are a conflict, never
 *     resolved; an exclusion removes a policy; OS and device type
 *     assignments; another platform's settings are not counted;
 *   - compliance: a current pass is compliant, a failure not compliant, a
 *     stale finding unknown, an excepted failure excepted; per-policy
 *     counts on the compliance route;
 *   - another business's ids are a 404; a device the reader cannot see is
 *     a 404;
 *   - the database refuses enforce mode, an edit of a policy or revision,
 *     a deleted revision, an edited assignment and an assignment in
 *     another business.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-policies.mjs
 *
 * Port 4201 (the API; 4202–4203 are reserved for this suite). Every sweep it
 * does not need is off. The suite sets every confirmation to ask for its run
 * and puts the rows it found back afterwards. A global policy can never be
 * deleted (0118), so the one this suite makes stays in the scratch database
 * with its assignments ended; its name carries the run's suffix.
 *
 * INTEGRATION, not Windows: findings are written to the database the way
 * SecurityFindingsService writes them.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_POLICIES_API_PORT ?? 4201);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(path.join(dist, 'security-center', 'controls.js'));
const P = require(path.join(dist, 'security-center', 'policies.js'));
const { confirmEverythingAsks } = await import(path.join(here, 'lib', 'confirm-asks.mjs'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'secpol-e2e-password-123';
const HOUR = 3_600_000, DAY = 24 * HOUR;
const REASON = `Quarterly security review ${sfx} for the accounts team`;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: m[1] };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const created = { businesses: [], users: [], endpoints: [], groups: [], sites: [], globalPolicies: [] };
let savedPolicy = null;
const doc = (...settings) => ({ schema: 1, settings: settings.map(([control, value = 'required']) => ({ control, value })) });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, owners, a Platform Admin, Business Users with and without security:configure');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SP Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SP Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `sp-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SP', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const admin = await mkUser('admin', null, null, { admin: true });
  const viewer = await mkUser('viewer', A, roleUser, { capabilities: ['computers:view', 'security:view'] });
  const userCfg = await mkUser('user-cfg', A, roleUser, { capabilities: ['computers:view', 'security:view', 'security:configure'] });

  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;
  const site = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `SP HQ ${sfx}` } });
  created.sites.push(site.id);
  const mkEp = async (hostname, { customer = A, platform = 'Windows 11 Pro', deviceClass = 'WORKSTATION', siteId = null } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, siteId, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass, agentVersion: version } });
    created.endpoints.push(e.id);
    return e;
  };
  const pc1 = await mkEp(`SP-PC1-${sfx}`, { siteId: site.id });
  const srv = await mkEp(`SP-SRV-${sfx}`, { deviceClass: 'SERVER' });
  const mac = await mkEp(`SP-MAC-${sfx}`, { platform: 'macOS 15.1' });
  const pcB = await mkEp(`SP-PCB-${sfx}`, { customer: B });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc1.id, userId: userCfg.id } });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc1.id, userId: viewer.id } });
  const mkGroup = async (name, customer, members) => {
    const g = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: customer.id, name: `${name} ${sfx}`, kind: 'STATIC' } });
    created.groups.push(g.id);
    for (const m of members) await prisma.endpointGroupMember.create({ data: { endpointGroupId: g.id, endpointId: m.id } });
    return g;
  };
  const gRelax = await mkGroup('SP relaxed', A, [pc1]);
  const gStrict = await mkGroup('SP strict', A, [pc1]);
  const gB = await mkGroup('SP other', B, [pcB]);

  // Findings: every control of each device's platform passes, except SMB 1.0 server on pc1 (fail), Guest on srv (fail, later excepted)
  // and the public firewall profile on srv (stale: checked five days ago).
  const SMB = 'win.smb1.server_disabled', FW = 'win.firewall.profile.public', GUEST = 'win.guest.disabled', UAC = 'win.uac.enabled', MACFW = 'mac.firewall.enabled';
  const setFindings = async (ep, platform, fails = {}, stale = []) => {
    await prisma.endpointSecurityFinding.createMany({
      data: K.CONTROLS.filter((c) => c.platform === platform).map((c) => {
        const at = new Date(Date.now() - (stale.includes(c.id) ? 5 * DAY : HOUR));
        const status = fails[c.id] ? 'fail' : 'pass';
        return {
          endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity,
          status, evidence: `fixture ${c.id}`, basis: { fixture: status }, fingerprint: K.fingerprintOf(c.id, status, { fixture: status }),
          method: c.method, checkedAt: at, statusSince: at,
        };
      }),
    });
  };
  await setFindings(pc1, 'windows', { [SMB]: true });
  await setFindings(srv, 'windows', { [GUEST]: true }, [FW]);
  await setFindings(mac, 'macos');
  await setFindings(pcB, 'windows');

  savedPolicy = await prisma.confirmPolicy.findMany();
  const asks = await confirmEverythingAsks(prisma);
  check(asks > 30, `every confirmation set to ask for this run (${asks} functions)`);

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), admin: await login(admin.email), viewer: await login(viewer.email), userCfg: await login(userCfg.email) };
  const t0 = new Date(Date.now() - 1000);
  const audits = (action) => prisma.activityLog.findMany({ where: { action, createdAt: { gte: t0 }, OR: [{ customerId: { in: [A.id, B.id] } }, { customerId: null, actorId: admin.id }] }, orderBy: { createdAt: 'asc' } });
  const policiesOfA = () => prisma.securityPolicy.findMany({ where: { customerId: A.id } });
  const ownerFresh = await stepUp(s.ownerA);
  const adminFresh = await stepUp(s.admin);

  section('The catalog: settable controls and the two templates');
  let r = await req('GET', '/security/policies/catalog', { s: s.viewer });
  const tpl = r.data?.templates?.find((t) => t.id === 'basic-endpoint-security');
  check(r.status === 200 && J(r.data.modes) === J(['audit']) && r.data.controls.every((c) => K.CONTROLS.find((k) => k.id === c.id)?.desired === 'state')
    && !r.data.controls.some((c) => c.id === 'win.defender.signatures') && r.data.templates.length === 2 && !!tpl,
  'audit is the only mode; only settable controls are offered; two templates', msg(r));

  section('Who may create');
  r = await req('POST', '/security/policies', { s: s.viewer, body: { name: `Baseline ${sfx}`, document: { schema: 1, settings: tpl.settings }, reason: REASON } });
  check(r.status === 403, 'a Business User with security:view only: 403', msg(r));
  r = await req('POST', '/security/policies', { s: await stepUp(s.userCfg), body: { name: `Baseline ${sfx}`, document: { schema: 1, settings: tpl.settings }, reason: REASON } });
  check(r.status === 403 && code(r) === 'SCOPE_TOO_WIDE', 'a Business User with security:configure on one device: 403 SCOPE_TOO_WIDE', msg(r));
  r = await req('POST', '/security/policies', { s: s.ownerA, body: { name: `Baseline ${sfx}`, document: { schema: 1, settings: tpl.settings }, reason: REASON } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'the owner without a fresh sign-in: 403 STEP_UP_REQUIRED', msg(r));
  check((await policiesOfA()).length === 0 && (await audits('SECURITY_POLICY_CREATED')).length === 0, 'and nothing was written or audited');

  section('A revision is checked strictly; enforce is not a mode');
  r = await req('POST', '/security/policies', { s: ownerFresh, body: { name: `Bad ${sfx}`, document: doc(['win.defender.signatures']), reason: REASON } });
  check(r.status === 400 && code(r) === 'BAD_REVISION' && /observation, not a setting/.test(r.body?.message ?? ''), 'an observation (signature age): 400 not_a_setting', msg(r));
  r = await req('POST', '/security/policies', { s: ownerFresh, body: { name: `Bad ${sfx}`, document: { ...doc([SMB]), mode: 'enforce' }, reason: REASON } });
  check(r.status === 400 && code(r) === 'BAD_REVISION' && /exactly two fields/.test(r.body?.message ?? ''), 'a "mode" smuggled into the document: 400 unknown_field', msg(r));
  r = await req('POST', '/security/policies', { s: ownerFresh, body: { name: `Bad ${sfx}`, mode: 'enforce', document: doc([SMB]), reason: REASON } });
  check(r.status === 400 && code(r) === 'MODE_NOT_AVAILABLE', 'mode enforce: 400 MODE_NOT_AVAILABLE', msg(r));
  r = await req('POST', '/security/policies', { s: ownerFresh, body: { name: `Bad ${sfx}`, document: doc([SMB]), reason: 'ab' } });
  check(r.status === 400 && code(r) === 'BAD_REASON', 'a reason under 3 characters: 400 BAD_REASON', msg(r));
  check((await policiesOfA()).length === 0, 'nothing was written');

  section('Create from a template, freshly signed in');
  r = await req('POST', '/security/policies', { s: ownerFresh, body: { name: `Baseline ${sfx}`, document: { schema: 1, settings: tpl.settings }, reason: REASON } });
  const base = r.data;
  const want = P.digestOf(P.parseRevision({ schema: 1, settings: tpl.settings }).doc);
  check(r.status === 201 && base?.mode === 'audit' && base.current?.number === 1 && base.current.digest === want && base.revisions[0].reason === REASON, 'created: audit mode, revision 1, the digest of the template\'s document', msg(r));
  let a = await audits('SECURITY_POLICY_CREATED');
  check(a.length === 1 && a[0].resourceId === base.id && a[0].metadata?.digest === want && a[0].metadata.hasReason === true && a[0].metadata.mode === 'audit',
    'audited: SECURITY_POLICY_CREATED with ids, the digest and hasReason', J(a.map((x) => x.metadata)));
  r = await req('POST', '/security/policies', { s: ownerFresh, body: { name: `baseline ${sfx}`, document: doc([SMB]), reason: REASON } });
  check(r.status === 409 && code(r) === 'POLICY_NAME_TAKEN', 'the same name in another case: 409 POLICY_NAME_TAKEN', msg(r));
  r = await req('GET', `/security/policies/${base.id}`, { s: s.ownerB });
  check(r.status === 404, 'another business\'s owner reads it: 404', msg(r));
  r = await req('POST', `/security/policies/${base.id}/revisions`, { s: await stepUp(s.ownerB), body: { document: doc([SMB]), reason: REASON } });
  check(r.status === 404, 'nor revises it: 404', msg(r));
  r = await req('GET', '/security/policies', { s: s.viewer });
  check(r.status === 200 && r.data?.policies?.some((p) => p.id === base.id && p.settings === tpl.settings.length) && r.data.canCreate === false, 'the viewer lists it, and may not create', msg(r));

  section('Assign, which asks; the effective policy on a device');
  r = await req('POST', `/security/policies/${base.id}/assignments`, { s: s.ownerA, body: { scope: 'customer' } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'assigning without a fresh sign-in: 403 STEP_UP_REQUIRED', msg(r));
  r = await req('POST', `/security/policies/${base.id}/assignments`, { s: ownerFresh, body: { scope: 'global' } });
  check(r.status === 400 && code(r) === 'BAD_SCOPE', 'a customer\'s policy to every device: 400 BAD_SCOPE', msg(r));
  r = await req('POST', `/security/policies/${base.id}/assignments`, { s: ownerFresh, body: { scope: 'endpoint', endpointId: pcB.id } });
  check(r.status === 404, 'to another business\'s device: 404', msg(r));
  r = await req('POST', `/security/policies/${base.id}/assignments`, { s: ownerFresh, body: { scope: 'group', groupId: gB.id } });
  check(r.status === 404, 'to another business\'s group: 404', msg(r));
  r = await req('POST', `/security/policies/${base.id}/assignments`, { s: ownerFresh, body: { scope: 'os', value: 'beos' } });
  check(r.status === 400 && code(r) === 'BAD_VALUE', 'an OS not on the list: 400 BAD_VALUE', msg(r));
  r = await req('POST', `/security/policies/${base.id}/assignments`, { s: ownerFresh, body: { scope: 'customer' } });
  check(r.status === 201 && r.data?.assignments?.filter((x) => !x.endedAt).length === 1, 'assigned to the customer', msg(r));
  const baseAssign = r.data.assignments[0];
  r = await req('POST', `/security/policies/${base.id}/assignments`, { s: ownerFresh, body: { scope: 'customer' } });
  check(r.status === 409 && code(r) === 'ASSIGNMENT_EXISTS', 'again: 409 ASSIGNMENT_EXISTS', msg(r));
  a = await audits('SECURITY_POLICY_ASSIGNED');
  check(a.length === 1 && a[0].metadata?.assignmentId === baseAssign.id && a[0].metadata.scope === 'customer' && a[0].metadata.exclude === false, 'audited: SECURITY_POLICY_ASSIGNED', J(a.map((x) => x.metadata)));

  const eff = async (sess, ep) => req('GET', `/security/policies/devices/${ep.id}/effective`, { s: sess });
  r = await eff(s.ownerA, pc1);
  const setOf = (res, id) => res.data?.settings?.find((x) => x.controlId === id);
  check(r.status === 200 && r.data.mode === 'audit' && setOf(r, SMB)?.compliance === 'not_compliant' && setOf(r, FW)?.compliance === 'compliant' && r.data.state === 'not_compliant',
    'pc1: SMB 1.0 required and failing (not compliant), the firewall compliant; the device is not compliant', msg(r));
  check(/^Baseline .* \(assigned to the customer\) requires it; nothing else applies here\.$/.test(setOf(r, SMB)?.reason ?? ''), 'with the reason in words', setOf(r, SMB)?.reason);
  check(!setOf(r, MACFW) && r.data.otherPlatform > 0, 'the template\'s macOS settings are not counted on Windows', msg(r));
  r = await eff(s.ownerA, mac);
  check(r.status === 200 && setOf(r, MACFW)?.compliance === 'compliant' && !setOf(r, FW) && r.data.state === 'compliant', 'the Mac: its own settings only, compliant', msg(r));
  r = await eff(s.ownerA, srv);
  check(r.status === 200 && setOf(r, FW)?.compliance === 'unknown' && setOf(r, GUEST)?.compliance === 'not_compliant', 'the server: a stale firewall finding is unknown, Guest not compliant', msg(r));

  section('An exception on a failure is excepted, never compliant');
  const gf = await prisma.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: srv.id, controlId: GUEST } } });
  await prisma.securityException.create({ data: { id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: A.id, controlId: GUEST, scopeKind: 'endpoint', endpointId: srv.id, fingerprint: gf.fingerprint, reason: 'fixture exception', createdById: ownerA.id, expiresAt: new Date(Date.now() + 30 * DAY) } });
  r = await eff(s.ownerA, srv);
  check(setOf(r, GUEST)?.compliance === 'excepted' && r.data.state === 'unknown', 'Guest is excepted; the device is unknown (the stale firewall), never compliant', msg(r));

  section('Precedence, conflicts and exclusions');
  const mk = async (name, settings) => {
    const x = await req('POST', '/security/policies', { s: ownerFresh, body: { name: `${name} ${sfx}`, document: doc(...settings), reason: REASON } });
    if (x.status !== 201) throw new Error(`create ${name}: ${msg(x)}`);
    return x.data;
  };
  const assign = (p, body, sess = ownerFresh) => req('POST', `/security/policies/${p.id}/assignments`, { s: sess, body });
  const relax = await mk('Relaxed', [[SMB, 'not_required']]);
  r = await assign(relax, { scope: 'group', groupId: gRelax.id });
  check(r.status === 201, 'a policy saying SMB 1.0 is not required, assigned to a group pc1 is in', msg(r));
  r = await eff(s.ownerA, pc1);
  check(setOf(r, SMB)?.state === 'set' && setOf(r, SMB).value === 'not_required' && setOf(r, SMB).compliance === 'not_required' && setOf(r, SMB).candidates.map((c) => c.outcome).join() === 'won,more_specific',
    'the group beats the customer: not required on pc1', msg(r));
  const strict = await mk('Strict', [[SMB, 'required']]);
  await assign(strict, { scope: 'group', groupId: gStrict.id });
  r = await eff(s.ownerA, pc1);
  check(setOf(r, SMB)?.state === 'conflict' && setOf(r, SMB).value === null && setOf(r, SMB).compliance === 'conflict' && r.data.state === 'conflict'
    && /^Conflict: at the same level/.test(setOf(r, SMB).reason) && setOf(r, SMB).candidates.filter((c) => c.outcome === 'conflict').length === 2,
  'a second group saying the opposite: a conflict, not judged, and the device is in conflict', msg(r));
  r = await req('GET', `/security/policies/compliance?customerId=${A.id}`, { s: s.ownerA });
  const tallyOf = (res, p) => res.data?.policies?.find((x) => x.id === p.id)?.devices;
  check(r.status === 200 && tallyOf(r, strict)?.conflict === 1 && tallyOf(r, relax)?.conflict === 1 && r.data.overall.conflict === 1,
    'the compliance route counts pc1 in conflict under both policies', msg(r));
  r = await assign(strict, { scope: 'endpoint', endpointId: pc1.id, exclude: true });
  check(r.status === 201, 'excluding the strict policy on pc1', msg(r));
  const exclusion = r.data.assignments.find((x) => x.exclude && !x.endedAt);
  r = await eff(s.ownerA, pc1);
  check(setOf(r, SMB)?.state === 'set' && setOf(r, SMB).value === 'not_required' && r.data.excluded.some((x) => x.policyId === strict.id && x.assignmentId === exclusion.id),
    'the conflict is gone, and the effective view says which exclusion removed the strict policy', msg(r));
  const osPol = await mk('Servers', [[UAC, 'not_required']]);
  await assign(osPol, { scope: 'os', value: 'windows' });
  const typePol = await mk('Server type', [[UAC, 'required']]);
  await assign(typePol, { scope: 'deviceType', value: 'server' });
  r = await eff(s.ownerA, srv);
  check(setOf(r, UAC)?.value === 'required' && setOf(r, UAC).candidates[0].policyId === typePol.id && setOf(r, UAC).candidates.some((c) => c.policyId === osPol.id && c.outcome === 'more_specific'),
    'on the server, its device type beats its OS (UAC required)', msg(r));
  r = await eff(s.ownerA, pc1);
  check(setOf(r, UAC)?.value === 'not_required' && setOf(r, UAC).candidates[0].policyId === osPol.id, 'on a workstation the OS assignment decides (UAC not required)', msg(r));

  section('Revisions: a new one asks, the same one is refused, an export imports with its digest');
  r = await req('POST', `/security/policies/${base.id}/revisions`, { s: s.ownerA, body: { document: doc([SMB], [FW]), reason: REASON } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'revising without a fresh sign-in: 403', msg(r));
  r = await req('POST', `/security/policies/${base.id}/revisions`, { s: ownerFresh, body: { document: doc([SMB], [FW]), reason: REASON } });
  check(r.status === 201 && r.data?.current?.number === 2 && r.data.revisions.length === 2 && r.data.current.settings.length === 2, 'revision 2, and revision 1 kept', msg(r));
  r = await req('POST', `/security/policies/${base.id}/revisions`, { s: ownerFresh, body: { document: doc([FW], [SMB]), reason: REASON } });
  check(r.status === 409 && code(r) === 'REVISION_UNCHANGED', 'the same settings in another order: 409 REVISION_UNCHANGED', msg(r));
  a = await audits('SECURITY_POLICY_REVISED');
  check(a.length === 1 && a[0].metadata?.revision === 2 && a[0].metadata.previousDigest === want && /^[0-9a-f]{64}$/.test(a[0].metadata.digest), 'audited: SECURITY_POLICY_REVISED with both digests', J(a.map((x) => x.metadata)));
  r = await req('GET', `/security/policies/${base.id}/revisions/1/export`, { s: s.viewer });
  check(r.status === 200 && r.data?.format === 'rem0te-security-policy' && r.data.digest === want && r.data.revision === 1, 'revision 1 exports with its digest (a reader may export)', msg(r));
  const exported = r.data;
  r = await req('POST', '/security/policies', { s: ownerFresh, body: { name: `Imported ${sfx}`, document: exported.document, reason: REASON } });
  check(r.status === 201 && r.data?.current?.digest === exported.digest, 'importing it as a new policy gives the same digest', msg(r));

  section('Removing an assignment never asks');
  r = await req('POST', `/security/policies/assignments/${exclusion.id}/remove`, { s: s.viewer });
  check(r.status === 403, 'a reader cannot remove one: 403', msg(r));
  r = await req('POST', `/security/policies/assignments/${exclusion.id}/remove`, { s: s.ownerB });
  check(r.status === 403 || r.status === 404, 'another business\'s owner cannot (403 or 404)', msg(r));
  r = await req('POST', `/security/policies/assignments/${exclusion.id}/remove`, { s: s.ownerA });
  check(r.status === 200 && r.data?.assignments?.find((x) => x.id === exclusion.id)?.endedAt, 'the owner removes the exclusion without a fresh sign-in, every confirmation set to ask', msg(r));
  r = await req('POST', `/security/policies/assignments/${exclusion.id}/remove`, { s: s.ownerA });
  check(r.status === 409 && code(r) === 'ASSIGNMENT_ENDED', 'again: 409 ASSIGNMENT_ENDED', msg(r));
  a = await audits('SECURITY_POLICY_UNASSIGNED');
  check(a.length === 1 && a[0].metadata?.assignmentId === exclusion.id && a[0].actorId === ownerA.id, 'audited with who removed it', J(a.map((x) => x.metadata)));
  r = await eff(s.ownerA, pc1);
  check(setOf(r, SMB)?.state === 'conflict', 'and the conflict is back', msg(r));

  section('A Platform Admin\'s global policy');
  r = await req('POST', '/security/policies', { s: adminFresh, body: { name: `Global ${sfx}`, document: doc([GUEST]), reason: REASON } });
  const glob = r.data;
  if (glob?.id) created.globalPolicies.push(glob.id);
  check(r.status === 201 && glob.global === true && glob.customer === null, 'created with no customer', msg(r));
  r = await req('POST', `/security/policies/${glob.id}/revisions`, { s: ownerFresh, body: { document: doc([FW]), reason: REASON } });
  check(r.status === 403 && code(r) === 'SCOPE_TOO_WIDE', 'a business owner cannot revise a global policy: 403', msg(r));
  r = await assign(glob, { scope: 'global' }, adminFresh);
  check(r.status === 201, 'assigned to every device', msg(r));
  const globAssign = r.data.assignments.find((x) => x.scopeKind === 'global' && !x.endedAt);
  r = await eff(s.ownerB, pcB);
  check(r.status === 200 && setOf(r, GUEST)?.candidates[0].policyId === glob.id && setOf(r, GUEST).compliance === 'compliant', 'it reaches the other business\'s device', msg(r));
  r = await req('GET', '/security/policies', { s: s.ownerB });
  check(r.status === 200 && r.data.policies.some((p) => p.id === glob.id) && !r.data.policies.some((p) => p.id === base.id), 'the other owner sees the global policy and none of Acme\'s', msg(r));
  r = await req('POST', `/security/policies/assignments/${globAssign.id}/remove`, { s: s.ownerA });
  check(r.status === 404, 'a business owner cannot remove a global assignment (404)', msg(r));
  r = await req('POST', `/security/policies/assignments/${globAssign.id}/remove`, { s: s.admin });
  check(r.status === 200, 'the Platform Admin removes it, without a fresh sign-in', msg(r));

  section('Readers and visibility');
  r = await eff(s.viewer, srv);
  check(r.status === 404, 'a Business User who cannot see the server: 404 on its effective policy', msg(r));
  r = await eff(s.viewer, pc1);
  check(r.status === 200, 'but reads pc1\'s', msg(r));
  r = await eff(s.ownerB, pc1);
  check(r.status === 404, 'another business\'s device: 404', msg(r));
  r = await req('GET', `/security/policies/compliance?customerId=${A.id}&policyId=${base.id}`, { s: s.viewer });
  check(r.status === 200 && r.data.devices === 1 && r.data.policyDevices?.length === 1 && r.data.policyDevices[0].id === pc1.id, 'the viewer\'s compliance counts only the device it can see', msg(r));
  r = await req('GET', `/security/policies/compliance?customerId=${B.id}`, { s: s.viewer });
  check(r.status === 404, 'naming another customer: 404', msg(r));

  section('The database refuses what the service never does');
  const refused = async (fn, re) => { try { await fn(); return 'accepted'; } catch (e) { return re.test(String(e)) ? true : String(e).slice(0, 200); } };
  let x = await refused(() => prisma.securityPolicy.create({ data: { id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: A.id, name: `Enforcer ${sfx}`, mode: 'enforce', createdById: ownerA.id } }), /SecurityPolicy_mode_check/);
  check(x === true, 'a policy in enforce mode: refused by the CHECK', String(x));
  x = await refused(() => prisma.securityPolicy.update({ where: { id: base.id }, data: { name: `Renamed ${sfx}` } }), /never edited/);
  check(x === true, 'editing a policy: refused', String(x));
  const rev1 = await prisma.securityPolicyRevision.findFirst({ where: { policyId: base.id, number: 1 } });
  x = await refused(() => prisma.securityPolicyRevision.update({ where: { id: rev1.id }, data: { reason: 'rewritten' } }), /never edited/);
  check(x === true, 'editing a revision: refused', String(x));
  x = await refused(() => prisma.securityPolicyRevision.delete({ where: { id: rev1.id } }), /never deleted/);
  check(x === true, 'deleting a revision: refused', String(x));
  x = await refused(() => prisma.securityPolicyAssignment.update({ where: { id: baseAssign.id }, data: { exclude: true } }), /only ended, never edited/);
  check(x === true, 'editing an assignment: refused', String(x));
  x = await refused(() => prisma.securityPolicyAssignment.delete({ where: { id: baseAssign.id } }), /never deleted/);
  check(x === true, 'deleting an assignment: refused', String(x));
  x = await refused(() => prisma.securityPolicyAssignment.create({ data: { id: randomBytes(16).toString('hex'), policyId: base.id, tenantId: tenant.id, customerId: A.id, scopeKind: 'endpoint', endpointId: pcB.id, createdById: ownerA.id } }), /not a computer of business/);
  check(x === true, 'an assignment to another business\'s computer: refused', String(x));
  x = await refused(() => prisma.securityPolicyAssignment.create({ data: { id: randomBytes(16).toString('hex'), policyId: base.id, tenantId: tenant.id, customerId: B.id, scopeKind: 'customer', createdById: ownerA.id } }), /belongs to business/);
  check(x === true, 'a business\'s policy assigned in another business: refused', String(x));

  section('No audit row holds the reason');
  const allMeta = J((await prisma.activityLog.findMany({ where: { createdAt: { gte: t0 }, action: { in: ['SECURITY_POLICY_CREATED', 'SECURITY_POLICY_REVISED', 'SECURITY_POLICY_ASSIGNED', 'SECURITY_POLICY_UNASSIGNED'] } } })).map((l) => l.metadata));
  check(allMeta.length > 20 && !allMeta.includes(REASON) && !allMeta.includes('Quarterly'), 'none of this run\'s policy audit rows carries the reason text', allMeta.slice(0, 300));
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.endpoints;
    if (savedPolicy) {
      await prisma.confirmPolicy.deleteMany({});
      for (const p of savedPolicy) await prisma.confirmPolicy.create({ data: { key: p.key, value: p.value, updatedById: p.updatedById } });
    }
    // A global policy is never deleted (0118): end its assignments so it governs nothing.
    if (created.globalPolicies.length && created.users.length) {
      await prisma.securityPolicyAssignment.updateMany({ where: { policyId: { in: created.globalPolicies }, endedAt: null }, data: { endedAt: new Date(), endedById: created.users[0] } });
    }
    await prisma.securityException.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointGroupMember.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointGroup.deleteMany({ where: { id: { in: created.groups } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.site.deleteMany({ where: { id: { in: created.sites } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    // The customers take their policies, revisions and assignments with them (0118's triggers allow only that).
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    check((await prisma.securityPolicy.count({ where: { customerId: { in: created.businesses } } })) === 0, 'cleanup: deleting the customers took their policies with them');
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 6000 characters)\n${api.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
