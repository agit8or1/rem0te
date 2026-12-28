#!/usr/bin/env node
/**
 * End-to-end proof of the Linux update inventory, approval rules and package
 * approvals (0.258, §260, pm.linux-scan-ingest, pm.linux-update-inventory,
 * pm.linux-approval-rules, pm.linux-package-approvals), over the real routes
 * and the real database:
 *
 *   - the worker's signed scan statement (`rem0te-linux-scan/1`, signed here
 *     with a test key exactly as devsig.Sign does, under the Linux scan
 *     prefix): the device secret authenticates, the statement must name the
 *     device and its enrolment identity, the first verified key is pinned and
 *     audited, a statement under another key or another prefix is refused, a
 *     replay of an older scan is refused, the same scan again is acknowledged;
 *   - the inventory and each update's decision on the device page's route;
 *     compliance never compliant on unknown security or an unknown restart;
 *   - the read-only agent's UPDATE_SCAN (through the real command-result
 *     route) mapped with security unknown, never replacing a signed inventory;
 *   - the rules: templates, only an approver may set them, audited before and
 *     after, a stale revision refused;
 *   - requests and decisions: a requester cannot approve, nobody approves
 *     their own request (the API and the database CHECK), a kernel update is
 *     approved on its own, bulk, deny and defer with reasons, revoke;
 *   - an approval bound to its version: a new candidate is not covered and an
 *     approval naming the old version is refused;
 *   - cross-customer refusal on every route; forgetting the pinned key.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-linux-updates.mjs
 *
 * Self-starting: its own API from dist/ on LINUX_UPDATES_API_PORT (5021,
 * 5022 reserved). INTEGRATION, not Linux: no Linux machine and no package
 * manager ran here; the statements are synthetic, signed with a test key.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import { deviceKey, signStatement } from './lib/device-sign.mjs';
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
const PORT = Number(process.env.LINUX_UPDATES_API_PORT ?? 5021);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'linux-updates-e2e-password-123456';
const LINUX_PREFIX = 'rem0te-device-linux-scan-v1\n';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const hex = (n) => randomBytes(n).toString('hex');
const secret = () => randomBytes(24).toString('base64url');

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: hex(32), LAUNCHER_TOKEN_SECRET: hex(32),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? hex(32), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off',
  CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', STALE_SWEEP: 'off',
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
const pace = () => new Promise((res) => setTimeout(res, 60));
async function req(method, p, { s, body } = {}) {
  await pace();
  const h = { 'x-forwarded-for': s?.ip ?? ip() };
  if (body !== undefined) h['content-type'] = 'application/json';
  if (s?.cookie) h.cookie = s.cookie;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const code = (r) => r.body?.code ?? r.body?.message?.code;
// Only the status and code of a response are logged: its text came from an HTTP request.
const msg = (r) => `HTTP ${r.status} ${String(code(r) ?? '').replace(/[^A-Za-z_]/g, '')}`;

const T = () => new Date();
const upd = (over = {}) => ({
  name: 'openssl', arch: 'amd64', installed: '3.0.2-0ubuntu1.15', candidate: '3.0.2-0ubuntu1.18', repo: 'jammy-security', origin: 'Ubuntu', sizeBytes: 1_234_567,
  security: true, severity: 'important', cves: ['CVE-2024-0727'], advisories: [{ id: 'USN-6622-1', url: 'https://ubuntu.com/security/notices/USN-6622-1' }],
  kernel: false, essential: false, held: false, protected: false, ...over,
});
const UPDATES = () => [
  upd(),
  upd({ name: 'curl', installed: '7.81.0-1ubuntu1.15', candidate: '7.81.0-1ubuntu1.16', severity: 'moderate', cves: ['CVE-2024-2398'], advisories: [{ id: 'USN-6718-1', url: null }] }),
  upd({ name: 'linux-image-generic', installed: '5.15.0.105.105', candidate: '5.15.0.107.107', severity: 'critical', kernel: true, cves: [], advisories: [] }),
  upd({ name: 'tzdata', installed: '2024a-0ubuntu0.22.04', candidate: '2024b-0ubuntu0.22.04', repo: 'jammy-updates', security: false, severity: 'none', cves: [], advisories: [] }),
  upd({ name: 'vim', installed: '2:8.2.3995-1ubuntu2.15', candidate: '2:8.2.3995-1ubuntu2.16', repo: 'jammy-updates', security: false, severity: 'none', cves: [], advisories: [] }),
  upd({ name: 'nginx', installed: '1.18.0-6ubuntu14.4', candidate: '1.18.0-6ubuntu14.5', repo: 'jammy-updates', security: false, severity: 'none', cves: [], advisories: [], held: true }),
];
const statement = (ep, over = {}) => ({
  schema: 'rem0te-linux-scan/1', endpointId: ep.id, identity: ep.identity, scannedAt: T().toISOString(), bootId: '0f6c1b8e-4c1e-4c51-9d0e-3a5c2b7d9e11', uptimeSec: 3600,
  os: { id: 'ubuntu', idLike: ['debian'], versionId: '22.04', codename: 'jammy', family: 'debian', pretty: 'Ubuntu 22.04.4 LTS' },
  arch: 'amd64', kernel: { running: '5.15.0-105-generic', newestInstalled: '5.15.0-105-generic' },
  virt: { kind: 'kvm', container: false, privileged: null }, proxmox: null,
  pm: { kind: 'apt', version: '2.4.12', caps: { security: 'full', severity: true, cves: true, downloadOnly: true, versionSelect: true, simulate: true, holds: true } },
  refresh: { at: T().toISOString(), ok: true, errors: [] },
  updates: UPDATES(), holds: [{ name: 'nginx', kind: 'apt-mark' }], reboot: { required: false, reason: null, mechanism: '/run/reboot-required' },
  restartServices: ['ssh.service'], autoUpdaters: [{ name: 'unattended-upgrades', enabled: true, active: null }],
  health: { rootFreeBytes: 10_000_000_000, rootInodesFree: 500_000, varFreeBytes: 5_000_000_000, pmLock: 'free', pmDbOk: true }, errors: [], ...over,
});
const scan = (ep, signed, secretOverride) => req('POST', '/linux-updates/scan', { body: { endpointId: ep.id, agentSecret: secretOverride ?? ep.secret, signed } });
const signed = (key, st, prefix = LINUX_PREFIX) => signStatement(key, 'scan', st, { prefix });

const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const startedAt = new Date();

  section('Fixtures (synthetic): Acme and Birch, two Acme owners, a requester, a viewer, Linux devices');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Acme Linux ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Birch Linux ${sfx}` } });
  created.businesses.push(acme.id, birch.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `linux-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: tag, lastName: 'Linux', status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen'), olga = await mkUser('olga'), tara = await mkUser('tara'), vic = await mkUser('vic'), bea = await mkUser('bea'), pam = await mkUser('pam');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: olga.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: tara.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view', 'actions:request'] } });
  await prisma.membership.create({ data: { userId: vic.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  await prisma.membership.create({ data: { userId: bea.id, tenantId: tenant.id, customerId: birch.id, roleId: roleOwner.id } });
  // 0.258.1: a Business User granted only Approve Linux updates (patching:approve).
  await prisma.membership.create({ data: { userId: pam.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view', 'patching:approve'] } });
  const mkEp = async (biz, hostname) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name: hostname, hostname, platform: 'Linux', status: 'ACTIVE', isOnline: true, isManaged: true,
      accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'SERVER',
    } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const s = secret();
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(s) } });
    return { id: e.id, rid, secret: s, identity: sha(s), hostname };
  };
  const lin1 = await mkEp(acme, 'ACME-WEB1'), lin2 = await mkEp(acme, 'ACME-DB1'), lin3 = await mkEp(acme, 'ACME-OLD'), blin = await mkEp(birch, 'BIRCH-SRV');
  for (const ep of [lin1, lin2, lin3]) await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: ep.id, userId: tara.id } });
  // 0.258.1: pam is a Business User too, so (accessMode ASSIGNED_USERS) sees only the computers assigned to them.
  for (const ep of [lin1, lin2, lin3]) await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: ep.id, userId: pam.id } });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: lin1.id, userId: vic.id } });

  startApi();
  await waitUp();
  const S = { owen: await login(owen.email), olga: await login(olga.email), tara: await login(tara.email), vic: await login(vic.email), bea: await login(bea.email), pam: await login(pam.email) };
  const k1 = deviceKey(), kOther = deviceKey(), kBirch = deviceKey();
  let r;

  section('The signed scan statement: authenticated, bound to the device, its key pinned');
  r = await scan(lin1, signed(k1, statement(lin1)), secret());
  check(r.status === 401, 'a wrong device secret: refused', msg(r));
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'LINUX_SCAN_REFUSED', resourceId: lin1.id, createdAt: { gte: startedAt } } })), 'the refusal is audited (LINUX_SCAN_REFUSED)');
  r = await scan(lin1, signed(k1, statement(lin1, { endpointId: lin2.id })));
  check(r.status === 400 && code(r) === 'scan_wrong_device', 'a statement naming another device: refused', msg(r));
  r = await scan(lin1, signed(k1, statement(lin1, { identity: 'c'.repeat(64) })));
  check(r.status === 400 && code(r) === 'scan_wrong_device', 'a statement naming another enrolment identity: refused', msg(r));
  r = await scan(lin1, signStatement(k1, 'scan', statement(lin1)));
  check(r.status === 400 && code(r) === 'scan_signature_invalid', 'a statement signed under the Windows scan prefix: refused (domain separation)', msg(r));
  const t0 = new Date(Date.now() - 60_000).toISOString();
  const st1 = statement(lin1, { scannedAt: t0 });
  const env1 = signed(k1, st1);
  r = await scan(lin1, env1);
  check(r.status === 200 && r.data.stored === true && r.data.updates === 6, 'a genuine statement: stored, six updates', msg(r));
  let inv = await prisma.linuxUpdateInventory.findUnique({ where: { endpointId: lin1.id } });
  check(inv?.source === 'worker_signed' && inv.resultKey === k1.key && inv.keyIdentity === lin1.identity && inv.statementSha256?.length === 64, 'the inventory names the pinned key and the identity it was verified under');
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'LINUX_SCAN_KEY_PINNED', resourceId: lin1.id } })), 'pinning the key is audited (LINUX_SCAN_KEY_PINNED)');
  r = await scan(lin1, env1);
  check(r.status === 200 && r.data.stored === false, 'the same statement again: acknowledged, not stored again', msg(r));
  r = await scan(lin1, signed(k1, statement(lin1, { scannedAt: new Date(Date.now() - 3_600_000).toISOString() })));
  check(r.status === 409 && code(r) === 'scan_not_newer', 'an older statement (a replay): refused', msg(r));
  r = await scan(lin1, signed(kOther, statement(lin1)));
  check(r.status === 409 && code(r) === 'scan_key_changed', 'a statement under another key: refused until the pin is forgotten', msg(r));
  r = await scan(lin1, signStatement(kOther, 'scan', statement(lin1), { prefix: LINUX_PREFIX, claimKey: k1.key }));
  check(r.status === 400 && code(r) === 'scan_signature_invalid', 'a forger naming the pinned key: the signature does not verify', msg(r));
  r = await scan(blin, signed(kBirch, statement(lin1)));
  check(r.status === 400 && code(r) === 'scan_wrong_device', 'Birch\'s device posting a statement about an Acme device: refused', msg(r));
  r = await scan(lin1, signed(k1, statement(lin1, { updates: [upd({ name: 'bad;name' })] })));
  check(r.status === 400 && code(r) === 'scan_malformed', 'a package name outside the contract: the whole statement is refused', msg(r));
  const rows = await prisma.linuxPackageUpdate.findMany({ where: { endpointId: lin1.id } });
  check(rows.length === 6 && rows.every((x) => x.source === 'worker_signed'), 'nothing a refused statement carried was stored');

  section('Reading: the inventory, each update\'s decision, compliance (unknown is never compliant)');
  r = await req('GET', `/endpoints/${lin1.id}/linux-updates`, { s: S.owen });
  const byName = (d, n) => d.updates.find((u) => u.name === n);
  check(r.status === 200 && r.data.linux === true && r.data.inventory.source === 'worker_signed' && r.data.updates.length === 6, 'the owner reads the inventory', msg(r));
  check(byName(r.data, 'openssl').decision.state === 'needs_approval' && /No approval rules/.test(byName(r.data, 'openssl').decision.words), 'no rules: a person approves every update (templates are not defaults)');
  check(byName(r.data, 'nginx').decision.state === 'held_on_device', 'a held package is shown held and is not decidable');
  check(byName(r.data, 'linux-image-generic').kernel === true && byName(r.data, 'openssl').cves[0].match === 'possible', 'kernel flag shown; a CVE is a possible match, never confirmed');
  check(r.data.compliance.state === 'not_compliant' && r.data.compliance.reasons.some((x) => x.code === 'security_pending'), 'pending security updates: not compliant', JSON.stringify(r.data.compliance));
  check(r.data.may.request === true && r.data.may.approve === true, 'the owner may request and approve');
  r = await req('GET', `/endpoints/${lin1.id}/linux-updates`, { s: S.vic });
  check(r.status === 200 && r.data.may.request === false && r.data.may.approve === false, 'a viewer reads it and may neither request nor approve', msg(r));
  r = await req('GET', `/endpoints/${lin1.id}/linux-updates`, { s: S.bea });
  check(r.status === 404, 'another customer\'s owner: 404', msg(r));
  // lin2: unknown restart state and unknown security.
  const k2 = deviceKey();
  r = await scan(lin2, signed(k2, statement(lin2, { reboot: { required: null, reason: null, mechanism: 'none' }, updates: [upd({ security: null, severity: null })] })));
  check(r.status === 200, 'lin2 scan stored', msg(r));
  r = await req('GET', `/endpoints/${lin2.id}/linux-updates`, { s: S.owen });
  const reasons2 = r.data.compliance.reasons.map((x) => x.code);
  check(r.data.compliance.compliant === false && r.data.compliance.state === 'unknown' && reasons2.includes('reboot_unknown') && reasons2.includes('security_unknown'), 'an unknown restart state and unknown security: never compliant', JSON.stringify(reasons2));
  // With no rules set, "no rules" is the reason; unknown security is checked again once rules exist (below).
  check(r.data.updates[0].decision.state === 'needs_approval', 'security unknown: a person approves it (no rules yet)');
  // A failed scan.
  r = await scan(lin2, signed(k2, statement(lin2, { errors: [{ code: 'apt_lock', message: 'Could not get the dpkg lock' }] })));
  check(r.status === 200 && r.data.stored, 'a scan with errors is stored (and read as failed)', msg(r));
  r = await req('GET', `/endpoints/${lin2.id}/linux-updates`, { s: S.owen });
  check(r.data.compliance.reasons.some((x) => x.code === 'scan_failed') && r.data.compliance.compliant === false, 'a scan with errors: never compliant');

  section('The read-only agent\'s UPDATE_SCAN: mapped with security unknown, never replacing a signed inventory');
  const cmd = await prisma.endpointCommand.create({ data: { endpointId: lin3.id, tenantId: tenant.id, customerId: acme.id, type: 'UPDATE_SCAN', expiresAt: new Date(Date.now() + 3_600_000) } });
  r = await req('POST', '/enrollment/command-result', { body: { rustdeskId: lin3.rid, agentSecret: lin3.secret, commandId: cmd.id, ok: true, updates: { pending: [{ title: 'openssl 3.0.2-0ubuntu1.18 (installed 3.0.2-0ubuntu1.15)', severity: 'Security' }, { title: 'curl 7.81.0-1ubuntu1.16 (installed 7.81.0-1ubuntu1.15)' }], rebootRequired: true } } });
  check(r.status === 200, 'the read-only agent reports its scan', msg(r));
  r = await req('GET', `/endpoints/${lin3.id}/linux-updates`, { s: S.owen });
  check(r.data.inventory?.source === 'readonly_agent' && r.data.updates.length === 2 && r.data.updates.every((u) => u.security === null && u.severity === null && u.source === 'readonly_agent'), 'two rows, security and severity unknown, the source labelled', msg(r));
  check(r.data.updates.every((u) => u.decision.state === 'not_managed' && !u.decision.decidable), 'read-only rows are not approvable (nothing could install them)');
  check(r.data.compliance.compliant === false && r.data.compliance.reasons.some((x) => x.code === 'security_unknown'), 'a read-only device is never compliant: security unknown');
  const cmd1 = await prisma.endpointCommand.create({ data: { endpointId: lin1.id, tenantId: tenant.id, customerId: acme.id, type: 'UPDATE_SCAN', expiresAt: new Date(Date.now() + 3_600_000) } });
  r = await req('POST', '/enrollment/command-result', { body: { rustdeskId: lin1.rid, agentSecret: lin1.secret, commandId: cmd1.id, ok: true, updates: { pending: [{ title: 'zsh 5.8.1-1 (installed 5.8-6)' }] } } });
  inv = await prisma.linuxUpdateInventory.findUnique({ where: { endpointId: lin1.id } });
  check(r.status === 200 && inv.source === 'worker_signed' && (await prisma.linuxPackageUpdate.count({ where: { endpointId: lin1.id } })) === 6, 'the read-only scan never replaces the signed inventory');
  const cmd3 = await prisma.endpointCommand.create({ data: { endpointId: lin3.id, tenantId: tenant.id, customerId: acme.id, type: 'UPDATE_SCAN', expiresAt: new Date(Date.now() + 3_600_000) } });
  r = await req('POST', '/enrollment/command-result', { body: { rustdeskId: lin3.rid, agentSecret: lin3.secret, commandId: cmd3.id, ok: false, error: 'apt list --upgradable failed' } });
  check(r.status === 200, 'the read-only agent reports a failed scan', msg(r));
  inv = await prisma.linuxUpdateInventory.findUnique({ where: { endpointId: lin3.id } });
  check(inv.scanOk === false && inv.errors[0]?.code === 'readonly_scan_failed', 'a failed read-only scan is recorded as failed');

  section('Rules: editable templates, set only by an approver, audited');
  r = await req('GET', '/linux-updates/rule-templates', { s: S.vic });
  const balanced = r.data?.find((t) => t.id === 'balanced')?.rules;
  check(r.status === 200 && balanced?.criticalSecurityAfterHours === 24 && balanced.securityAfterHours === 72 && balanced.ordinaryAfterDays === 7, 'templates: 24 h / 72 h / 7 days', msg(r));
  r = await req('PUT', '/linux-updates/rules', { s: S.tara, body: { businessId: acme.id, rules: balanced, revision: null } });
  check(r.status === 403, 'a requester cannot set the rules', msg(r));
  r = await req('PUT', '/linux-updates/rules', { s: S.bea, body: { businessId: acme.id, rules: balanced, revision: null } });
  check(r.status === 403 || r.status === 404, 'another customer\'s owner cannot set them', msg(r));
  r = await req('PUT', '/linux-updates/rules', { s: S.owen, body: { businessId: acme.id, rules: { ...balanced, silent: true }, revision: null } });
  check(r.status === 400, 'rules with an unknown key: refused', msg(r));
  r = await req('PUT', '/linux-updates/rules', { s: S.owen, body: { businessId: acme.id, rules: balanced, revision: null } });
  check(r.status === 200 && r.data.revision === 1 && r.data.rules.securityAfterHours === 72, 'the owner saves the balanced template', msg(r));
  const a1 = await prisma.activityLog.findFirst({ where: { action: 'LINUX_APPROVAL_RULES_CHANGED', resourceId: acme.id }, orderBy: { seq: 'desc' } });
  check(a1?.actorId === owen.id && a1.metadata.before === null && a1.metadata.after?.securityAfterHours === 72, 'audited with who, before and after');
  r = await req('PUT', '/linux-updates/rules', { s: S.olga, body: { businessId: acme.id, rules: { ...balanced, ordinaryAfterDays: 3 }, revision: null } });
  check(r.status === 409 && code(r) === 'RULES_CHANGED', 'a save over rules someone changed since: refused', msg(r));
  r = await req('GET', `/endpoints/${lin1.id}/linux-updates`, { s: S.owen });
  check(byName(r.data, 'openssl').decision.state === 'waiting' && byName(r.data, 'linux-image-generic').decision.state === 'needs_approval', 'with rules: security waits for its rule; the kernel still needs a person');
  // Time travel: the openssl candidate was first seen 73 hours ago.
  await prisma.linuxPackageUpdate.updateMany({ where: { endpointId: lin1.id, name: 'openssl' }, data: { firstSeenAt: new Date(Date.now() - 73 * 3_600_000) } });
  r = await req('GET', `/endpoints/${lin1.id}/linux-updates`, { s: S.owen });
  check(byName(r.data, 'openssl').decision.state === 'auto_approved', 'after 72 hours the security rule approves it');
  // lin2's update has unknown security (scanned again: the failed scan above carried the default, known one);
  // even 30 days after it was first seen no rule approves it.
  r = await scan(lin2, signed(k2, statement(lin2, { updates: [upd({ security: null, severity: null })] })));
  check(r.status === 200, 'lin2 rescanned with security unknown', msg(r));
  await prisma.linuxPackageUpdate.updateMany({ where: { endpointId: lin2.id }, data: { firstSeenAt: new Date(Date.now() - 30 * 86_400_000) } });
  r = await req('GET', `/endpoints/${lin2.id}/linux-updates`, { s: S.owen });
  check(r.data.updates[0].decision.state === 'needs_approval' && /not known/.test(r.data.updates[0].decision.words), 'security unknown is never approved by a rule, however old', JSON.stringify(r.data.updates[0]?.decision));
  r = await req('GET', `/linux-updates/rules?businessId=${acme.id}`, { s: S.bea });
  check(r.status === 403 || r.status === 404, 'another customer cannot read the rules', msg(r));

  section('Requests and decisions: separate permissions, no self-approval, kernel on its own');
  const item = (ep, n, v) => ({ endpointId: ep.id, name: n, arch: 'amd64', version: v });
  r = await req('POST', '/linux-updates/decisions', { s: S.vic, body: { action: 'request', items: [item(lin1, 'curl', '7.81.0-1ubuntu1.16')], reason: 'please patch' } });
  check(r.status === 403, 'a viewer cannot request', msg(r));
  r = await req('POST', '/linux-updates/decisions', { s: S.bea, body: { action: 'request', items: [item(lin1, 'curl', '7.81.0-1ubuntu1.16')], reason: 'please patch' } });
  check(r.status === 404, 'another customer\'s owner naming an Acme device: 404', msg(r));
  r = await req('POST', '/linux-updates/decisions', { s: S.tara, body: { action: 'request', items: [item(lin1, 'curl', '7.81.0-1ubuntu1.16'), item(lin1, 'tzdata', '2024b-0ubuntu0.22.04'), item(lin1, 'vim', '2:8.2.3995-1ubuntu2.16')], reason: 'monthly maintenance' } });
  check(r.status === 200 && r.data.results.every((x) => x.ok) && !!r.data.bulkId, 'the requester requests three in bulk', msg(r));
  check((await prisma.activityLog.count({ where: { action: 'LINUX_UPDATE_APPROVAL_REQUESTED', actorId: tara.id } })) === 3, 'each request audited');
  r = await req('POST', '/linux-updates/decisions', { s: S.tara, body: { action: 'approve', items: [item(lin1, 'curl', '7.81.0-1ubuntu1.16')], reason: 'approving my own' } });
  check(r.status === 403, 'the requester has no approver permission', msg(r));
  r = await req('POST', '/linux-updates/decisions', { s: S.owen, body: { action: 'request', items: [item(lin1, 'linux-image-generic', '5.15.0.107.107')], reason: 'kernel for the CVE' } });
  check(r.status === 200 && r.data.results[0].ok, 'the owner requests the kernel update', msg(r));
  r = await req('POST', '/linux-updates/decisions', { s: S.owen, body: { action: 'approve', kernel: true, items: [item(lin1, 'linux-image-generic', '5.15.0.107.107')], reason: 'approving my own' } });
  check(r.status === 200 && r.data.results[0].ok === false && r.data.results[0].code === 'self_approval', 'the owner cannot approve their own request', msg(r));
  r = await req('POST', '/linux-updates/decisions', { s: S.olga, body: { action: 'approve', items: [item(lin1, 'linux-image-generic', '5.15.0.107.107')], reason: 'kernel without the flag' } });
  check(r.data?.results?.[0]?.code === 'kernel_separate', 'a kernel update without the kernel approval: refused', msg(r));
  r = await req('POST', '/linux-updates/decisions', { s: S.olga, body: { action: 'approve', kernel: true, items: [item(lin1, 'linux-image-generic', '5.15.0.107.107'), item(lin1, 'curl', '7.81.0-1ubuntu1.16')], reason: 'ok both' } });
  check(r.data?.results?.find((x) => x.name === 'curl')?.code === 'kernel_separate' && r.data.results.find((x) => x.name === 'linux-image-generic').ok, 'a kernel approval carries kernel packages only', msg(r));
  const kRec = await prisma.linuxPackageApproval.findFirst({ where: { endpointId: lin1.id, name: 'linux-image-generic', status: 'approved' } });
  check(kRec?.kind === 'kernel' && kRec.decidedById === olga.id && kRec.requestedById === owen.id && kRec.version === '5.15.0.107.107', 'the kernel approval: kind kernel, the other owner, the exact version');
  r = await req('POST', '/linux-updates/decisions', { s: S.olga, body: { action: 'approve', items: [item(lin1, 'curl', '7.81.0-1ubuntu1.16')], reason: 'tested in staging' } });
  check(r.data?.results?.[0]?.ok === true, 'another approver approves the requester\'s curl', msg(r));
  r = await req('POST', '/linux-updates/decisions', { s: S.pam, body: { action: 'request', items: [item(lin1, 'curl', '7.81.0-1ubuntu1.16')], reason: 'approver asking' } });
  check(r.status === 403, 'patching:approve alone cannot request (that is actions:request)', msg(r));

  const curlRec = await prisma.linuxPackageApproval.findFirst({ where: { endpointId: lin1.id, name: 'curl', status: 'approved' } });
  check(!!curlRec?.expiresAt && Math.abs(curlRec.expiresAt.getTime() - Date.now() - 14 * 86_400_000) < 120_000, 'the approval expires after the rules\' 14 days');
  const aud = await prisma.activityLog.findFirst({ where: { action: 'LINUX_UPDATE_APPROVED', resourceId: curlRec.id } });
  check(aud?.actorId === olga.id && aud.metadata.version === '7.81.0-1ubuntu1.16' && aud.metadata.requestedById === tara.id, 'the approval is audited with the version and who asked');
  let dbRefused = false;
  try { await prisma.linuxPackageApproval.update({ where: { id: curlRec.id }, data: { decidedById: tara.id } }); } catch { dbRefused = true; }
  check(dbRefused, 'the database refuses an approval whose decider is its requester (CHECK)');
  // 0.258.1: the denial is decided by a Business User granted only patching:approve.
  r = await req('POST', '/linux-updates/decisions', { s: S.pam, body: { action: 'deny', items: [item(lin1, 'tzdata', '2024b-0ubuntu0.22.04')], reason: 'breaks the reporting app' } });
  check(r.data?.results?.[0]?.ok === true, 'a request denied with a reason, by a Business User granted patching:approve', msg(r));
  check((await prisma.linuxPackageApproval.findFirst({ where: { endpointId: lin1.id, name: 'tzdata', status: 'denied' } }))?.decidedById === pam.id, 'the denial names that approver');
  r = await req('POST', '/linux-updates/decisions', { s: S.olga, body: { action: 'defer', until: new Date(Date.now() + 3 * 86_400_000).toISOString(), items: [item(lin1, 'vim', '2:8.2.3995-1ubuntu2.16')], reason: 'after the release' } });
  check(r.data?.results?.[0]?.ok === true, 'a request deferred three days with a reason', msg(r));
  r = await req('POST', '/linux-updates/decisions', { s: S.olga, body: { action: 'defer', until: new Date(Date.now() + 200 * 86_400_000).toISOString(), items: [item(lin2, 'openssl', '3.0.2-0ubuntu1.18')], reason: 'too long' } });
  check(r.status === 400, 'a deferral past 90 days: refused', msg(r));
  r = await req('GET', `/endpoints/${lin1.id}/linux-updates`, { s: S.vic });
  check(byName(r.data, 'curl').decision.state === 'approved' && byName(r.data, 'tzdata').decision.state === 'denied' && byName(r.data, 'vim').decision.state === 'deferred' && byName(r.data, 'linux-image-generic').decision.state === 'approved', 'the device page shows approved, denied, deferred and the kernel approval', JSON.stringify(r.data.updates.map((u) => [u.name, u.decision.state])));
  check((await prisma.activityLog.count({ where: { action: { in: ['LINUX_UPDATE_DENIED', 'LINUX_UPDATE_DEFERRED'] }, actorId: { in: [olga.id, pam.id] } } })) === 2, 'denial and deferral audited');

  section('An approval is bound to its version: a new candidate needs a new approval');
  const st2 = statement(lin1, { updates: UPDATES().map((u) => (u.name === 'curl' ? { ...u, candidate: '7.81.0-1ubuntu1.17' } : u)) });
  r = await scan(lin1, signed(k1, st2));
  check(r.status === 200 && r.data.stored, 'a newer scan offers curl 1.17', msg(r));
  r = await req('GET', `/endpoints/${lin1.id}/linux-updates`, { s: S.owen });
  const curl = byName(r.data, 'curl');
  check(curl.candidate === '7.81.0-1ubuntu1.17' && curl.decision.state !== 'approved' && curl.decision.supersededVersion === '7.81.0-1ubuntu1.16', 'the approval of 1.16 does not cover 1.17', JSON.stringify(curl.decision));
  check(['waiting', 'needs_approval'].includes(curl.decision.state) && new Date(curl.firstSeenAt).getTime() > Date.now() - 120_000, 'the new candidate starts its own package age');
  r = await req('POST', '/linux-updates/decisions', { s: S.tara, body: { action: 'request', items: [item(lin1, 'curl', '7.81.0-1ubuntu1.16')], reason: 'old version' } });
  check(r.data?.results?.[0]?.code === 'version_changed', 'a request naming the old version: refused (version_changed)', msg(r));
  r = await req('POST', '/linux-updates/decisions', { s: S.tara, body: { action: 'request', items: [item(lin1, 'curl', '7.81.0-1ubuntu1.17')], reason: 'new version' } });
  check(r.data?.results?.[0]?.ok === true, 'a request for the new version goes through', msg(r));
  check(byName((await req('GET', `/endpoints/${lin1.id}/linux-updates`, { s: S.owen })).data, 'openssl').decision.state === 'auto_approved', 'an unchanged candidate keeps its package age across scans');

  section('Pending approvals, revoking, cross-customer refusal');
  r = await req('GET', `/linux-updates/pending?businessId=${acme.id}`, { s: S.olga });
  const pend = r.data?.items ?? [];
  check(r.status === 200 && pend.some((x) => x.name === 'curl' && x.state === 'requested' && x.request?.by && x.request.mine === false) && r.data.may.approve === true, 'the pending view shows the request and who made it', msg(r));
  check(!pend.some((x) => x.endpointId === lin3.id), 'read-only rows are never pending (not managed)');
  // 0.301 (pm.linux-pending-indicator): the header's indicator and the dashboard's work queue count the request.
  const linuxGroup = async (s) => (await req('GET', '/approvals/pending', { s })).data?.groups?.find((g) => g.kind === 'linux_packages') ?? null;
  const gOlga = await linuxGroup(S.olga);
  check(gOlga?.count === 1 && gOlga.items[0]?.title === 'curl 7.81.0-1ubuntu1.17' && gOlga.items[0].href === `/patching/linux?businessId=${acme.id}` && gOlga.items[0].business?.id === acme.id && /ACME-WEB1/.test(gOlga.items[0].detail) && !('by' in gOlga.items[0]),
    'the pending-approvals indicator counts the requested Linux update for an approver, linking to Linux patching for its customer', JSON.stringify(gOlga));
  check((await linuxGroup(S.pam))?.count === 1, 'and for someone granted Approve Linux updates (patching:approve) who sees the device');
  check(!(await linuxGroup(S.tara)), 'not for the requester, who may not approve');
  check(!(await linuxGroup(S.vic)), 'not for a viewer without approval rights');
  check(!(await linuxGroup(S.bea)), 'not for another customer\'s owner');
  r = await req('GET', '/dashboard/overview', { s: S.olga });
  const qLinux = (r.data?.queue?.items ?? []).filter((i) => i.kind === 'approval_waiting' && String(i.key).startsWith('approval:linux_packages:'));
  check(r.status === 200 && qLinux.length === 1 && qLinux[0].next?.label === 'Approve or deny' && qLinux[0].next.href === `/patching/linux?businessId=${acme.id}` && qLinux[0].owner?.name === 'Linux update approvers',
    'the dashboard work queue has the requested Linux update, "Approve or deny" on Linux patching', msg(r));
  r = await req('GET', '/dashboard/overview', { s: S.tara });
  check(r.status === 200 && !(r.data?.queue?.items ?? []).some((i) => String(i.key).startsWith('approval:linux_packages:')), 'the requester\'s work queue does not offer it', msg(r));
  r = await req('GET', `/linux-updates/pending?businessId=${acme.id}`, { s: S.bea });
  check(r.status === 403 || r.status === 404, 'another customer\'s owner cannot read Acme\'s pending approvals', msg(r));
  r = await req('POST', '/linux-updates/revoke', { s: S.bea, body: { ids: [kRec.id], reason: 'not mine' } });
  check(r.status === 404, 'another customer\'s owner cannot revoke Acme\'s approval', msg(r));
  r = await req('POST', '/linux-updates/revoke', { s: S.tara, body: { ids: [kRec.id], reason: 'mine' } });
  check(r.status === 403, 'a requester cannot revoke', msg(r));
  r = await req('POST', '/linux-updates/revoke', { s: S.owen, body: { ids: [kRec.id], reason: 'wait for the maintenance window' } });
  check(r.status === 200 && (await prisma.linuxPackageApproval.findUnique({ where: { id: kRec.id } })).status === 'revoked', 'the owner revokes the kernel approval', msg(r));
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'LINUX_UPDATE_APPROVAL_REVOKED', resourceId: kRec.id } })), 'the revocation is audited');
  r = await req('POST', '/linux-updates/decisions', { s: S.olga, body: { action: 'approve', items: [item(lin1, 'curl', '7.81.0-1ubuntu1.17'), item(blin, 'openssl', '3.0.2-0ubuntu1.18')], reason: 'mixed' } });
  check(r.status === 404, 'a bulk call naming another customer\'s device: refused whole', msg(r));

  section('Forgetting the pinned key');
  r = await req('POST', `/endpoints/${lin1.id}/linux-updates/forget-key`, { s: S.tara });
  check(r.status === 403, 'without computers:edit: refused', msg(r));
  r = await req('POST', `/endpoints/${lin1.id}/linux-updates/forget-key`, { s: S.bea });
  check(r.status === 404, 'another customer: 404', msg(r));
  r = await req('POST', `/endpoints/${lin1.id}/linux-updates/forget-key`, { s: S.owen });
  check(r.status === 200 && !(await prisma.linuxUpdateInventory.findUnique({ where: { endpointId: lin1.id } })), 'the owner forgets it; the inventory reads as never scanned', msg(r));
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'LINUX_SCAN_KEY_FORGOTTEN', resourceId: lin1.id } })), 'audited (LINUX_SCAN_KEY_FORGOTTEN)');
  r = await scan(lin1, signed(kOther, statement(lin1)));
  check(r.status === 200 && (await prisma.linuxUpdateInventory.findUnique({ where: { endpointId: lin1.id } })).resultKey === kOther.key, 'the next statement pins its key', msg(r));
  check((await prisma.linuxPackageApproval.count({ where: { endpointId: lin1.id } })) > 0, 'approval records survive (each binds its exact version)');
}

try {
  await all();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e).slice(0, 2000));
  console.error(e);
} finally {
  await stopApi();
  try {
    for (const id of created.businesses) {
      const eps = await prisma.endpoint.findMany({ where: { customerId: id }, select: { id: true } });
      await prisma.endpoint.deleteMany({ where: { id: { in: eps.map((e) => e.id) } } });
      await prisma.membership.deleteMany({ where: { customerId: id } });
      await prisma.customer.delete({ where: { id } }).catch(() => {});
    }
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => {});
  } catch (e) { console.error('cleanup:', String(e)); }
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
