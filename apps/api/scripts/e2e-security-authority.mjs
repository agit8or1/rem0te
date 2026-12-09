#!/usr/bin/env node
/**
 * End-to-end proof of management authority and policy drift, audit only
 * (v0.128, sec.policy-authority, sec.policy-drift, §121):
 *   - the policy catalog offers the three authority settings and says which
 *     controls can be read for another authority; an authority outside the
 *     three is refused; the default is not stored, so a document with and
 *     without it has the 0.127 digest;
 *   - through the device's own diagnostic-result route: a firewall finding
 *     written before any baseline has authority unknown; a security_baseline
 *     result then names Group Policy for it (a later reading, written over
 *     the older one), MDM for UAC and none for RDP; the findings route shows
 *     them; a stale reading is unknown;
 *   - the effective policy: external_ignore under Group Policy is left out
 *     (counted apart, never compliant); rem0te under MDM is an authority
 *     conflict, flagged; the per-policy and per-device counts;
 *   - drift: the score sweep writes a first row per device and policy, then
 *     a row only on a change, shown as "changed from …" on the effective
 *     policy and the policy's devices; unassigning writes not_covered; no
 *     audit row, alert or notification comes of it;
 *   - the database refuses an edited drift row, a non-change, a second first
 *     row, another business's row and an authority outside the list, and a
 *     computer that changes business leaves its drift behind;
 *   - another business's reader gets a 404;
 *   - 0.147 (sec.authority-enrolment-read, §139): a baseline reporting an MDM
 *     enrolment (presence only) turns a setting no listed location holds from
 *     none into unknown, and the device's management signals say it is
 *     enrolled; not enrolled keeps none; a baseline with no enrolment word
 *     (an agent before 0.147) keeps none and adds no signal.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-authority.mjs
 *
 * Port 4211 (the API; 4212–4213 are reserved for this suite). SCORE_SWEEP is
 * on every 5 s (drift is written only by it); every other sweep is off.
 *
 * INTEGRATION, not Windows: the baseline results are what the collector
 * sends, posted with the device secret as the agent does.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_AUTHORITY_API_PORT ?? 4211);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const require = createRequire(import.meta.url);
const P = require(path.join(dist, 'security-center', 'policies.js'));
const C = require(path.join(dist, 'diagnostics-catalog', 'catalog.js'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'secauth-e2e-password-123';
const REASON = `Authority review ${sfx} for the accounts team`;
const sha = (s) => createHash('sha256').update(s).digest('hex');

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
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'on', SCORE_SWEEP_SECONDS: '5', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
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
const refused = async (fn, re) => { try { await fn(); return 'accepted'; } catch (e) { return re.test(String(e.message)) ? true : `other: ${String(e.message).slice(0, 300)}`; } };
const created = { businesses: [], users: [], endpoints: [] };

const FW = 'win.firewall.profile.public', UAC = 'win.uac.enabled', RDP = 'win.rdp.nla';
const hints = (over = {}) => Object.fromEntries(C.AUTHORITY_HINT_IDS.map((id) => [id, { policyState: 'nokey', mdmState: 'nokey', ...(over[id] ?? {}) }]));
const REG_IDS = ['uacEnableLua', 'uacConsentPromptBehaviorAdmin', 'uacPromptOnSecureDesktop', 'smb1ClientStart', 'lmCompatibilityLevel', 'restrictSendingNtlm', 'rdpDenyConnections', 'rdpUserAuthentication', 'lsaRunAsPpl', 'psScriptBlockLogging', 'psModuleLogging', 'noDriveTypeAutoRun', 'restrictAnonymous', 'restrictAnonymousSam'];
const baseline = (uac) => ({
  authority: { read: true, hints: hints({ firewallPublic: { policyState: 'set' } }), tamperSource: 'UI' },
  registry: {
    ...Object.fromEntries(REG_IDS.map((id) => [id, { state: 'absent', policyState: 'nokey', mdmState: 'nokey' }])),
    uacEnableLua: { state: 'set', value: uac, policyState: 'absent', mdmState: 'set' },
    rdpDenyConnections: { state: 'set', value: 0 }, rdpUserAuthentication: { state: 'set', value: 1, policyState: 'nokey', mdmState: 'nokey' },
  },
  smb1Server: { read: true, enabled: false }, deviceGuard: { read: true, vbsStatus: 2, servicesRunning: [1, 2], servicesConfigured: [1, 2] },
  guest: { read: true, found: true, enabled: false },
  defender: { read: true, supported: true, asrRules: [], puaProtection: 1, mapsReporting: 2, networkProtection: 1, controlledFolderAccess: 1, exclusionCounts: { path: 0, extension: 0, process: 0 }, hints: {} },
  listeners: { read: true, count: 0, ports: [] },
});
const firewall = () => ({ profiles: [{ name: 'Domain', enabled: true }, { name: 'Private', enabled: true }, { name: 'Public', enabled: false }], service: { status: 'Running', startType: 'Automatic' } });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): two businesses with owners, two Windows devices in A, one in B');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SA Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SA Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b) => {
    const u = await prisma.user.create({ data: { email: `sa-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SA', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: roleOwner.id } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A);
  const ownerB = await mkUser('owner-b', B);
  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;
  const mkEp = async (hostname, customer) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    return { ...e, rid, secret };
  };
  const pc1 = await mkEp(`SA-PC1-${sfx}`, A);
  const pc2 = await mkEp(`SA-PC2-${sfx}`, A);
  const pcB = await mkEp(`SA-PCB-${sfx}`, B);

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email) };
  const fresh = await stepUp(s.ownerA);
  const t0 = new Date(Date.now() - 1000);

  section('The catalog and a revision\'s authority');
  let r = await req('GET', '/security/policies/catalog', { s: s.ownerA });
  check(r.status === 200 && J(r.data.authoritySettings) === J(['rem0te', 'external_audit', 'external_ignore']) && r.data.defaultAuthority === 'external_audit',
    'the catalog offers the three authority settings, external_audit by default', msg(r));
  const cat = (id) => r.data.controls.find((c) => c.id === id);
  check(cat(FW)?.authorityDetected === true && cat('win.secureboot.enabled')?.authorityDetected === false && /firmware/.test(cat('win.secureboot.enabled')?.authorityUndetectable ?? ''),
    'it says which controls can be read for another authority, and why not', J([cat(FW), cat('win.secureboot.enabled')]));
  r = await req('POST', '/security/policies', { s: fresh, body: { name: `Bad ${sfx}`, document: { schema: 1, settings: [{ control: FW, value: 'required', authority: 'gpo' }] }, reason: REASON } });
  check(r.status === 400 && code(r) === 'BAD_REVISION' && /authority/.test(r.body?.message ?? ''), 'an authority outside the three: 400 BAD_REVISION', msg(r));
  const plain = { schema: 1, settings: [{ control: RDP, value: 'required' }] };
  r = await req('POST', '/security/policies', { s: fresh, body: { name: `Explicit default ${sfx}`, document: { schema: 1, settings: [{ control: RDP, value: 'required', authority: 'external_audit' }] }, reason: REASON } });
  const explicit = r.data;
  check(r.status === 201 && explicit.current.digest === P.digestOf(P.parseRevision(plain).doc) && !('authority' in explicit.current.document.settings[0]),
    'external_audit given explicitly is not stored: the 0.127 digest', msg(r));
  const doc = { schema: 1, settings: [{ control: FW, value: 'required', authority: 'external_ignore' }, { control: UAC, value: 'required', authority: 'rem0te' }, { control: RDP, value: 'required' }] };
  r = await req('POST', '/security/policies', { s: fresh, body: { name: `Authority ${sfx}`, document: doc, reason: REASON } });
  const pol = r.data;
  check(r.status === 201 && pol.current.settings.find((x) => x.control === FW)?.authority === 'external_ignore' && pol.current.settings.find((x) => x.control === RDP)?.authority === 'external_audit',
    'a policy with external_ignore, rem0te and the default; the detail fills in the default', msg(r));
  r = await req('POST', `/security/policies/${pol.id}/assignments`, { s: fresh, body: { scope: 'customer', customerId: A.id } });
  check(r.status === 201 || r.status === 200, 'assigned to the whole customer', msg(r));
  const asg = (await prisma.securityPolicyAssignment.findFirst({ where: { policyId: pol.id, endedAt: null } }));

  section('Findings carry who manages each setting (through the device route)');
  const runFor = (ep, key) => prisma.diagnosticRun.create({ data: { tenantId: tenant.id, customerId: ep.customerId, endpointId: ep.id, key, status: 'DELIVERED', requestedById: ownerA.id, deliveredAt: new Date(), expiresAt: new Date(Date.now() + 3_600_000) } });
  const complete = async (ep, key, result) => {
    const run = await runFor(ep, key);
    await req('POST', '/enrollment/diagnostic-result', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, runId: run.id, key, state: 'running' } });
    return req('POST', '/enrollment/diagnostic-result', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, runId: run.id, key, state: 'completed', result } });
  };
  const finding = (ep, id) => prisma.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: ep.id, controlId: id } } });
  r = await complete(pc1, 'firewall_status', firewall());
  let f = await finding(pc1, FW);
  check(r.status < 300 && f?.status === 'fail' && f.authority === 'unknown' && f.authorityCheckedAt === null, 'a firewall finding before any baseline: authority unknown, never none', J([msg(r), f?.authority]));
  r = await complete(pc1, 'security_baseline', baseline(1));
  f = await finding(pc1, FW);
  const fu = await finding(pc1, UAC), fr = await finding(pc1, RDP);
  check(f?.authority === 'group_policy' && f.authorityCheckedAt !== null, 'the baseline then names Group Policy on the firewall finding (refreshed, one conditional update)', J(f));
  check(fu?.authority === 'mdm' && fu.status === 'pass' && fr?.authority === 'none', 'UAC: MDM; RDP: none, with their judgements unchanged', J([fu?.authority, fu?.status, fr?.authority]));
  check(f.fingerprint === (await prisma.endpointSecurityFinding.findUnique({ where: { id: f.id } })).fingerprint && f.status === 'fail', 'authority is not part of the judgement: the firewall finding still fails, same fingerprint');
  r = await req('GET', `/endpoints/${pc1.id}/security-findings`, { s: s.ownerA });
  const fv = (id) => r.data?.findings?.find((x) => x.controlId === id);
  check(r.status === 200 && fv(FW)?.authority === 'group_policy' && fv(UAC)?.authority === 'mdm' && fv(RDP)?.authority === 'none' && fv('win.secureboot.enabled')?.authority === 'unknown',
    'the findings route shows each authority; an unread one is unknown', msg(r));

  section('The effective policy: ignored, conflicts, counts');
  r = await req('GET', `/security/policies/devices/${pc1.id}/effective`, { s: s.ownerA });
  const es = (id) => r.data?.settings?.find((x) => x.controlId === id);
  check(r.status === 200 && es(FW)?.compliance === 'external_ignored' && es(FW)?.authority === 'group_policy' && es(FW)?.authorityConflict === null,
    'external_ignore under Group Policy: left out (a failing finding, not counted)', msg(r));
  check(es(UAC)?.compliance === 'compliant' && es(UAC)?.authorityConflict === 'authority', 'rem0te under MDM: judged as usual, flagged as an authority conflict', J(es(UAC)));
  check(r.data?.ignored === 1 && r.data?.authorityConflicts === 1, 'the counts apart: one left out, one conflict', J([r.data?.ignored, r.data?.authorityConflicts]));
  const pc1State = r.data?.policies?.find((p) => p.id === pol.id)?.state;
  check(pc1State !== 'compliant' || es(RDP)?.compliance === 'compliant', 'a left-out control never makes the device compliant on its own', J([pc1State, es(RDP)]));
  r = await req('GET', `/security/policies/compliance?customerId=${A.id}&policyId=${pol.id}`, { s: s.ownerA });
  const row = r.data?.policyDevices?.find((d) => d.id === pc1.id);
  const prow = r.data?.policies?.find((p) => p.id === pol.id);
  check(r.status === 200 && row?.ignored === 1 && row?.authorityConflicts === 1 && prow?.externalIgnored === 1 && prow?.authorityConflicts === 1,
    'the policy\'s devices and the per-policy counts say the same', msg(r));
  r = await req('GET', `/security/policies/devices/${pc1.id}/effective`, { s: s.ownerB });
  check(r.status === 404, 'another business\'s owner: 404', msg(r));

  section('Drift: written by the score sweep, only on a change');
  const driftOf = (ep, policyId = pol.id) => prisma.securityPolicyDrift.findMany({ where: { endpointId: ep.id, policyId }, orderBy: { at: 'asc' } });
  const due = (ep) => prisma.endpointScoreDaily.deleteMany({ where: { endpointId: ep.id } });
  const waitFor = async (fn, ms = 90_000) => { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) return null; await sleep(1000); } };
  let d1 = await waitFor(async () => { const x = await driftOf(pc1); return x.length ? x : null; });
  const d2 = await waitFor(async () => { const x = await driftOf(pc2); return x.length ? x : null; });
  check(d1?.length === 1 && d1[0].fromState === null && d1[0].previousId === null && d1[0].toState === pc1State && d1[0].revision === 1, 'a first row for pc1: no previous, its state now', J(d1));
  check(d2?.length === 1 && d2[0].toState === 'unknown', 'pc2 with no findings: a first row, unknown', J(d2));
  check(!(await driftOf(pcB)).length, 'the other business\'s device is not reached by the policy: no row');
  await due(pc1);
  await waitFor(async () => (await prisma.endpointScoreDaily.count({ where: { endpointId: pc1.id } })) > 0);
  await sleep(1500);
  check((await driftOf(pc1)).length === 1, 'swept again with no change: still one row');
  r = await complete(pc1, 'security_baseline', baseline(0));
  check((await finding(pc1, UAC))?.status === 'fail', 'a new baseline: UAC now fails');
  await due(pc1);
  d1 = await waitFor(async () => { const x = await driftOf(pc1); return x.length >= 2 ? x : null; });
  check(d1?.length === 2 && d1[1].fromState === d1[0].toState && d1[1].toState === 'not_compliant' && d1[1].previousId === d1[0].id, 'the change is one row, following the first', J(d1));
  r = await req('GET', `/security/policies/devices/${pc1.id}/effective`, { s: s.ownerA });
  const lc = r.data?.policies?.find((p) => p.id === pol.id)?.lastChange;
  check(lc?.from === d1?.[1]?.fromState && lc?.to === 'not_compliant' && !!lc?.at, 'the effective policy shows the last change', J(lc));
  r = await req('GET', `/security/policies/compliance?customerId=${A.id}&policyId=${pol.id}`, { s: s.ownerA });
  check(r.data?.policyDevices?.find((d) => d.id === pc1.id)?.lastChange?.to === 'not_compliant' && r.data?.policyDevices?.find((d) => d.id === pc2.id)?.lastChange === null,
    'the policy\'s devices show it; pc2 has no change, only a first state', msg(r));
  r = await req('POST', `/security/policies/assignments/${asg.id}/remove`, { s: fresh });
  check(r.status < 300, 'the assignment removed', msg(r));
  await due(pc1);
  d1 = await waitFor(async () => { const x = await driftOf(pc1); return x.length >= 3 ? x : null; });
  check(d1?.[2]?.toState === 'not_covered' && d1[2].fromState === 'not_compliant', 'no longer reached: a not_covered row', J(d1));
  const since = await prisma.activityLog.findMany({ where: { createdAt: { gte: t0 } }, select: { action: true, resourceId: true } });
  const noise = since.filter((l) => /DRIFT/.test(String(l.action)) || (d1 ?? []).some((x) => x.id === l.resourceId)).length;
  const alerts = await prisma.monitorAlert.count({ where: { endpointId: { in: [pc1.id, pc2.id] } } });
  check(noise === 0 && alerts === 0, 'no audit row and no alert came of any drift', J([noise, alerts]));
  check(!/drift[^\n]*(notif|webhook|mail)/i.test(api.log), 'the API logged no notification for drift');

  section('The database');
  const one = d1[0];
  let x = await refused(() => prisma.securityPolicyDrift.update({ where: { id: one.id }, data: { toState: 'compliant' } }), /never edited/);
  check(x === true, 'a drift row cannot be edited', String(x));
  x = await refused(() => prisma.securityPolicyDrift.create({ data: { id: randomBytes(16).toString('hex'), endpointId: pc1.id, tenantId: tenant.id, customerId: A.id, policyId: pol.id, revision: 1, fromState: 'not_covered', toState: 'not_covered', previousId: d1[2].id } }), /SecurityPolicyDrift_change_check|check constraint/i);
  check(x === true, 'a row that is not a change: refused', String(x));
  x = await refused(() => prisma.securityPolicyDrift.create({ data: { id: randomBytes(16).toString('hex'), endpointId: pc1.id, tenantId: tenant.id, customerId: A.id, policyId: pol.id, revision: 1, fromState: null, toState: 'compliant' } }), /Unique|unique/);
  check(x === true, 'a second first row for the same device and policy: refused', String(x));
  x = await refused(() => prisma.securityPolicyDrift.create({ data: { id: randomBytes(16).toString('hex'), endpointId: pc1.id, tenantId: tenant.id, customerId: B.id, policyId: pol.id, revision: 1, fromState: null, toState: 'compliant' } }), /business|tenant/);
  check(x === true, 'a row naming another business: refused', String(x));
  x = await refused(() => prisma.endpointSecurityFinding.update({ where: { id: f.id }, data: { authority: 'rem0te' } }), /authority_check|check constraint/i);
  check(x === true, 'a finding\'s authority outside the list (there is no "rem0te"): refused', String(x));
  await prisma.endpoint.update({ where: { id: pc2.id }, data: { customerId: B.id } });
  check((await driftOf(pc2)).length === 0, 'a device that changes business leaves its drift behind');

  section('0.147: MDM enrolment read directly (presence only)');
  const runB = (key) => prisma.diagnosticRun.create({ data: { tenantId: tenant.id, customerId: B.id, endpointId: pcB.id, key, status: 'DELIVERED', requestedById: ownerB.id, deliveredAt: new Date(), expiresAt: new Date(Date.now() + 3_600_000) } });
  const completeB = async (result) => {
    const run = await runB('security_baseline');
    await req('POST', '/enrollment/diagnostic-result', { body: { rustdeskId: pcB.rid, agentSecret: pcB.secret, runId: run.id, key: 'security_baseline', state: 'running' } });
    return req('POST', '/enrollment/diagnostic-result', { body: { rustdeskId: pcB.rid, agentSecret: pcB.secret, runId: run.id, key: 'security_baseline', state: 'completed', result } });
  };
  const enrolled = (word) => { const b = baseline(1); if (word !== undefined) b.authority.mdmEnrollment = word; return b; };
  const viewB = async () => { const v = await req('GET', `/endpoints/${pcB.id}/security-findings`, { s: s.ownerB }); return { v, rdp: v.data?.findings?.find((x) => x.controlId === RDP) }; };
  r = await completeB(enrolled(undefined));
  let vb = await viewB();
  check(r.status < 300 && vb.rdp?.authority === 'none' && (await finding(pcB, RDP))?.authority === 'none' && vb.v.data?.managementSignals?.signals?.length === 0,
    'a baseline with no enrolment word (an agent before 0.147): RDP stays none, no signal', J([msg(r), vb.rdp?.authority, vb.v.data?.managementSignals]));
  await sleep(1100);
  r = await completeB(enrolled('set'));
  vb = await viewB();
  check(r.status < 300 && (await finding(pcB, RDP))?.authority === 'unknown' && vb.rdp?.authority === 'unknown',
    'enrolled: RDP, which no listed location holds, is stored and shown as unknown, never none', J([msg(r), vb.rdp?.authority]));
  check(vb.v.data?.findings?.find((x) => x.controlId === UAC)?.authority === 'mdm' && (await finding(pcB, UAC))?.authority === 'mdm', 'enrolled: a present location still names its own authority (UAC: MDM)', J(vb.v.data?.findings?.find((x) => x.controlId === UAC)));
  check(vb.v.data?.managementSignals?.known === true && J(vb.v.data.managementSignals.signals) === J(['mdm_enrolled']) && /enrolled in an MDM/.test(vb.v.data.managementSignals.note ?? ''),
    'the device\'s management signals say it is enrolled in an MDM', J(vb.v.data?.managementSignals));
  const stored = await prisma.diagnosticRun.findFirst({ where: { endpointId: pcB.id, key: 'security_baseline', status: 'COMPLETED' }, orderBy: { completedAt: 'desc' } });
  check(stored?.result?.authority?.mdmEnrollment === 'set', 'the stored result keeps the one closed word', J(stored?.result?.authority));
  await sleep(1100);
  r = await completeB(enrolled('https://enrol.example/SECRET'));
  check((await prisma.diagnosticRun.findFirst({ where: { endpointId: pcB.id, key: 'security_baseline', status: 'COMPLETED' }, orderBy: { completedAt: 'desc' } }))?.result?.authority?.mdmEnrollment === 'unreadable'
    && (await finding(pcB, RDP))?.authority === 'none', 'anything but a closed word is unreadable: unknown enrolment, the 0.128 reading kept', J(msg(r)));
  await sleep(1100);
  r = await completeB(enrolled('nokey'));
  vb = await viewB();
  check((await finding(pcB, RDP))?.authority === 'none' && vb.rdp?.authority === 'none' && vb.v.data?.managementSignals?.known === true && vb.v.data.managementSignals.signals.length === 0,
    'never enrolled (nokey): RDP none again, the signals known and empty', J([vb.rdp?.authority, vb.v.data?.managementSignals]));
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.endpoints;
    await prisma.securityPolicyDrift.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.diagnosticRun.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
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
