#!/usr/bin/env node
/**
 * End-to-end proof of 0.208 (§202): the 2026-12-15 audit's findings 4 and 6.
 *
 * Finding 6, customer and endpoint isolation (sec.isolation-review-1215). For
 * a representative route of each family — remote access, script execution,
 * file transfer, terminal, monitoring and alerts, endpoint management and
 * policies — three principals are refused customer B's objects and, where
 * they have no grant on it, computer Y in their own customer A:
 *
 *   - a Business User of A, given computer X only (ComputerAccess);
 *   - a technician with no membership, one assignment on A naming X only,
 *     carrying every business capability;
 *   - an API key of A with every scope: refused on every console route (it
 *     is not a session), and on the public API refused B's objects. An API key
 *     has no per-computer scope by design: it reads Y through /pub/v1, as
 *     docs/public-api.md says, and that is checked as such.
 *
 * A Business Owner of A is refused B's objects and reaches X and Y. Each
 * refusal is the code's own convention (404 for an object the caller may not
 * see; 400 for a site of another customer named in a move). Positive
 * controls on X (and the owner's reveal of Y's password) prove the fixtures
 * are reachable, so a 404 is a refusal and not a broken fixture.
 *
 * Credentials: X, Y and B's computer each hold a RustDesk password. No
 * response to a principal that may not see a computer carries its password,
 * its hostname or its RustDesk ID; nothing written to the activity log or
 * printed by the API during the run carries any password.
 *
 * Finding 4, new legacy enrolment closed (sec.legacy-enrollment-closed). On a
 * server with no signed repository and no test switch, windows.ps1 serves
 * the refusal, with a token and without, and never the standard installer;
 * install/posix/info says there is no signed Windows agent.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-isolation-review.mjs
 *
 * Port 4900 (4901 reserved). INTEGRATION: the real API and database. It
 * removes everything it created.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createCipheriv, createHash, randomBytes, randomInt } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.ISOLATION_API_PORT ?? 4900);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const PW = 'isolation-review-e2e-pw-208';
const ENC = randomBytes(32).toString('hex');

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ipN = 0;
const blk = randomInt(200);
const freshIp = () => `198.51.100.${((blk + ipN++) % 250) + 1}`;

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: ENC, TRUSTED_PROXIES: 'loopback', AGENT_AUTO_UPDATE: 'off',
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: join(here, '.no-geoip.mmdb'),
  VERSION_FILE: resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'http://scratch.example.com:3100',
  PUBLIC_API_URL: `http://scratch.example.com:${PORT}`,
};
for (const k of Object.keys(env)) if (/(_SWEEP|_SEALER)$/.test(k)) delete env[k];
for (const k of ['MONITOR_SWEEP', 'RETENTION_SWEEP', 'SCORE_SWEEP', 'SECURITY_SWEEP', 'SNAPSHOT_SWEEP', 'STALE_SWEEP', 'TRAY_SWEEP', 'CHAT_RETENTION_SWEEP', 'WARRANTY_SWEEP', 'MDM_SWEEP', 'BACKUP_SYNC_SWEEP', 'VULN_FEED_SWEEP', 'SECURITY_WEBHOOK_SWEEP', 'SECURITY_POLICY_SWEEP', 'REPORT_SCHEDULE_SWEEP', 'AUTOMATION_SWEEP', 'RESTART_WINDOW_SWEEP', 'ACTION_RETRY_SWEEP', 'TERMINAL_SWEEP', 'PATCH_POLICY_SWEEP', 'AUTO_MIGRATION_SWEEP', 'WINGET_INDEX_SWEEP', 'SSO_SESSION_SWEEP', 'SCRIPT_OUTPUT_SWEEP', 'METRIC_SWEEP', 'CLIENT_UPDATE_SWEEP', 'AUDIT_SEALER']) env[k] = 'off';
// Finding 4 is about a production server: no test switch, no signed repository, no signer.
delete env.LEGACY_AGENT_CODE_TEST; delete env.UPDATE_REPO_DIR; delete env.APPROVAL_SIGNER_INTERNAL_URL; delete env.INTEGRATION_PEERS_FILE;

let api = null;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
/** Every response body any principal received, by who received it, for the credential scan. */
const seen = { userA: [], tech: [], key: [], ownerA: [], anon: [] };
async function call(who, method, p, { s, key, body, pub = false } = {}) {
  await sleep(25);
  const h = { 'x-forwarded-for': s?.ip ?? freshIp() };
  if (key) h.authorization = `Bearer ${key}`;
  if (s) h.cookie = s.cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${pub ? '/pub/v1' : ''}${p}`, { method, headers: h, body: body !== undefined ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  seen[who]?.push(`${method} ${p} → ${r.status} ${text}`);
  return { status: r.status, body: j, data: j?.data, text };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 300)}`;
async function login(email) {
  const s = { ip: freshIp() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
/** The RustDesk password format EndpointsService decrypts (AES-256-GCM, iv:tag:data). */
function encPw(text) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', Buffer.from(ENC, 'hex'), iv);
  const enc = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return `${iv.toString('hex')}:${c.getAuthTag().toString('hex')}:${enc.toString('hex')}`;
}

const created = { businesses: [], users: [], endpoints: [] };
let savedTrust = null;
const t0 = new Date(Date.now() - 1000);

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_USER' } });
  const CAPS = ['computers:view', 'computers:connect', 'computers:edit', 'computers:event_logs', 'computers:terminal', 'computers:files_upload', 'computers:files_download',
    'monitoring:alerts', 'monitoring:configure', 'actions:request', 'scripts:author', 'security:view', 'security:configure', 'support:sessions_view', 'support:history_view', 'audit:view'];

  section('Fixtures (synthetic): customers A and B; X and Y in A, Z in B; a password on each');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `ISO Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `ISO Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, capabilities = []) => {
    const u = await prisma.user.create({ data: { email: `iso-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'ISO', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const userA = await mkUser('user-a', A, roleUser, CAPS);
  const tech = await mkUser('tech', null, null);
  const marks = {};
  const mkEp = async (tag, customer) => {
    const hostname = `ISO-${tag}-${sfx}`;
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'windows', osVersion: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', updateChannel: 'signed', agentVersion: '0.208.0' } });
    created.endpoints.push(e.id);
    const password = `IsoPw-${tag}-${randomBytes(6).toString('hex')}`;
    const rustdeskId = String(700000000 + Math.floor(Math.random() * 99999999));
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId, permanentPassword: encPw(password), agentSecretHash: sha(randomBytes(16).toString('hex')) } });
    marks[tag] = { id: e.id, hostname, password, rustdeskId };
    return e;
  };
  const X = await mkEp('X', A), Y = await mkEp('Y', A), Z = await mkEp('Z', B);
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: X.id, userId: userA.id, grantedBy: ownerA.id } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tech.id, capabilities: CAPS, endpointIds: [X.id] } });
  const siteB = await prisma.site.create({ data: { customerId: B.id, tenantId: tenant.id, name: `ISO site B ${sfx}` } });
  const mkAlert = (ep, customer) => prisma.monitorAlert.create({ data: { tenantId: tenant.id, customerId: customer.id, endpointId: ep.id, ruleKey: 'iso', kind: 'CPU', dedupKey: `iso-${ep.id}`, severity: 'WARNING', title: `ISO alert ${ep.name}`, detail: {} } });
  const alertX = await mkAlert(X, A), alertY = await mkAlert(Y, A), alertZ = await mkAlert(Z, B);
  const mkTransfer = (ep, customer) => prisma.fileTransfer.create({ data: { id: randomBytes(16).toString('hex'), endpointId: ep.id, businessId: customer.id, technicianId: ownerA.id, direction: 'from_computer', path: 'C:\\Temp\\iso.txt', reason: 'isolation e2e', maxBytes: 1024n, notAfter: new Date(Date.now() + 3_600_000) } });
  const ftY = await mkTransfer(Y, A), ftZ = await mkTransfer(Z, B);
  const polB = await prisma.securityPolicy.create({ data: { id: `isopol_b_${sfx}`, tenantId: tenant.id, customerId: B.id, name: `ISO policy B ${sfx}`, createdById: ownerB.id } });
  const mkScript = async (customer, by, approver, tag) => {
    const content = `Write-Output 'ISO-SCRIPT-${tag}-${sfx}'`;
    const s = await prisma.script.create({ data: { scope: 'BUSINESS', tenantId: tenant.id, customerId: customer.id, name: `ISO script ${tag} ${sfx}`, createdById: by.id } });
    const v = await prisma.scriptVersion.create({ data: {
      scriptId: s.id, version: 1, description: 'isolation e2e', language: 'powershell', targetOs: 'windows', risk: 'low', parameters: [],
      content, contentBytes: Buffer.byteLength(content), contentSha256: sha(content), definitionSha256: sha(`def-${content}`), authorId: by.id, contributorIds: [by.id],
    } });
    // Written as a draft, submitted, approved by someone else (the 0.110 triggers' order).
    await prisma.scriptVersion.update({ where: { id: v.id }, data: { status: 'IN_REVIEW', submittedAt: new Date() } });
    await prisma.scriptVersion.update({ where: { id: v.id }, data: { status: 'APPROVED', decidedById: approver.id, decidedAt: new Date(), decisionNote: 'isolation e2e', approvedSha256: sha(content) } });
    await prisma.scriptAllowlistEntry.create({ data: { id: randomBytes(16).toString('hex'), scriptVersionId: v.id, contentSha256: sha(content), status: 'ACTIVE', approvalUrl: 'https://signer.example.com/x', proposedById: by.id } });
    return { s, v };
  };
  const scriptA = await mkScript(A, ownerA, ownerB, 'A'), scriptB = await mkScript(B, ownerB, ownerA, 'B');
  const ALL_SCOPES = ['companies:read', 'companies:write', 'users:read', 'users:write', 'computers:read', 'enrollment:write', 'security:read', 'security:reassess', 'security:remediation:request'];
  const rawKey = `rk_${randomBytes(24).toString('hex')}`;
  await prisma.apiKey.create({ data: { tenantId: tenant.id, customerId: A.id, createdById: ownerA.id, name: `iso key ${sfx}`, keyHash: sha(rawKey), keyPrefix: rawKey.slice(0, 12), scopes: ALL_SCOPES } });
  // Finding 4 is about the "unsigned" server: nobody chose a mode and there is no repository. run-e2e.sh stores
  // legacy_allowed for the suites that drive standard agents; this API runs without the test switch and would
  // retire it, so the stored mode is cleared now and put back exactly as it was afterwards.
  savedTrust = await prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { updateTrustMode: true, legacyPortalMigration: true, legacyRetiredAt: true } });
  if (savedTrust) await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { updateTrustMode: null, legacyPortalMigration: false, legacyRetiredAt: null } });
  check(true, 'fixtures written');

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();

  const S = { ownerA: await login(ownerA.email), userA: await login(userA.email), tech: await login(tech.email) };

  section('Positive controls: each principal reaches what it was given');
  {
    for (const who of ['ownerA', 'userA', 'tech']) {
      const r = await call(who, 'GET', `/endpoints/${X.id}`, { s: S[who] });
      check(r.status === 200 && r.data?.id === X.id, `${who}: GET /endpoints/X is 200`, msg(r));
      const m = await call(who, 'GET', `/monitoring/endpoints/${X.id}`, { s: S[who] });
      check(m.status === 200, `${who}: GET /monitoring/endpoints/X is 200`, msg(m));
    }
    const r = await call('ownerA', 'GET', `/endpoints/${Y.id}`, { s: S.ownerA });
    check(r.status === 200, 'ownerA: GET /endpoints/Y is 200 (an owner sees every computer of A)', msg(r));
    // Revealing a password needs MFA on the account (credentialGate): the owner here has none, so even Y's own owner is refused.
    const pw = await call('ownerA', 'GET', `/endpoints/${Y.id}/password`, { s: S.ownerA });
    check(pw.status === 403 && !pw.text.includes(marks.Y.password), 'ownerA: revealing Y\'s password without MFA is refused, by the credential gate and not by scope', `HTTP ${pw.status} ${pw.body?.code ?? ''}`);
    const k = await call('key', 'GET', '/computers', { key: rawKey, pub: true });
    check(k.status === 200 && k.text.includes(X.id) && k.text.includes(Y.id), 'API key: /pub/v1/computers lists A\'s computers (customer-scoped by design)', msg(k));
  }

  // [family, method, path(ep) or fixed path, body]
  const perEndpoint = [
    ['remote access', 'POST', (e) => `/endpoints/${e}/connect`],
    ['remote access', 'GET', (e) => `/endpoints/${e}/connect.cmd`],
    ['remote access (credential)', 'GET', (e) => `/endpoints/${e}/password`],
    ['remote access (credential)', 'POST', (e) => `/endpoints/${e}/rotate-credential`, {}],
    ['script execution', 'POST', (e) => `/endpoints/${e}/actions`, { actionId: 'windows.service.control', version: 1, params: {}, reason: 'isolation e2e' }],
    ['script execution', 'POST', (e) => `/endpoints/${e}/diagnostics/runs`, { key: 'disk_space' }],
    ['script execution', 'GET', (e) => `/endpoints/${e}/actions`],
    ['script execution', 'GET', (e) => `/endpoints/${e}/diagnostics/runs`],
    ['file transfer', 'GET', (e) => `/endpoints/${e}/files`],
    // Starting a transfer or a terminal is a Platform Admin capability (PLATFORM_CAP, 0.77/0.78): every other caller is a 403 for any id.
    ['file transfer', 'POST', (e) => `/endpoints/${e}/files/downloads`, { path: 'C:\\Temp\\iso.txt', reason: 'isolation e2e' }, 403],
    ['terminal', 'GET', (e) => `/endpoints/${e}/terminal`],
    ['terminal', 'POST', (e) => `/endpoints/${e}/terminal`, { reason: 'isolation e2e' }, 403],
    ['monitoring', 'GET', (e) => `/monitoring/endpoints/${e}`],
    ['endpoint management', 'GET', (e) => `/endpoints/${e}`],
    ['endpoint management', 'PATCH', (e) => `/endpoints/${e}`, { name: `ISO-RENAMED-${sfx}` }],
    ['endpoint management', 'GET', (e) => `/endpoints/${e}/inventory`],
    ['endpoint management', 'GET', (e) => `/endpoints/${e}/agent`],
    ['endpoint management', 'POST', (e) => `/endpoints/${e}/agent/update`, {}],
    ['endpoint management', 'GET', (e) => `/endpoints/${e}/event-log/latest`],
    ['policies', 'GET', (e) => `/endpoints/${e}/patch-policy`],
    ['policies', 'GET', (e) => `/endpoints/${e}/effective-patch-policy`],
    ['policies', 'GET', (e) => `/security/policies/devices/${e}/effective`],
    ['policies', 'GET', (e) => `/client-updates/computers/${e}/policy`],
  ];
  const refused = (r) => r.status === 404 || r.status === 403;

  for (const [who, targets] of [['ownerA', ['Z']], ['userA', ['Y', 'Z']], ['tech', ['Y', 'Z']]]) {
    section(`${who}: refused ${targets.join(' and ')} on every family`);
    for (const t of targets) {
      const ep = marks[t].id;
      for (const [fam, method, path, body, expect = 404] of perEndpoint) {
        const r = await call(who, method, path(ep), { s: S[who], body });
        // A computer the caller cannot see is a 404, the same as one that does not exist (assertEndpointInScope);
        // a capability nobody but a Platform Admin holds is a 403 whatever the id.
        check(r.status === expect && (expect !== 403 || /computers:(files_download|terminal)/.test(r.text)), `${fam}: ${method} ${path(':' + t)} → ${expect}`, msg(r));
      }
    }
  }

  section('Objects of another computer or customer, by their own ids');
  {
    for (const who of ['ownerA', 'userA', 'tech']) {
      let r = await call(who, 'GET', `/monitoring/alerts/${alertZ.id}`, { s: S[who] });
      check(r.status === 404, `${who}: monitoring: B's alert by id → 404`, msg(r));
      r = await call(who, 'POST', `/monitoring/alerts/${alertZ.id}/acknowledge`, { s: S[who], body: {} });
      check(r.status === 404, `${who}: monitoring: acknowledging B's alert → 404`, msg(r));
      r = await call(who, 'GET', '/monitoring/alerts', { s: S[who] });
      check(r.status === 200 && !r.text.includes(alertZ.id) && (who === 'ownerA' ? r.text.includes(alertY.id) : !r.text.includes(alertY.id)) && r.text.includes(alertX.id),
        `${who}: monitoring: the alert list has X's alert${who === 'ownerA' ? ' and Y\'s' : ', not Y\'s'}, never B's`, msg(r));
      // A transfer of Y (or of B) addressed through X, a computer the caller may use: the pair must match.
      r = await call(who, 'GET', `/endpoints/${X.id}/files/${ftY.id}`, { s: S[who] });
      check(r.status === 404, `${who}: file transfer: Y's transfer through /endpoints/X → 404`, msg(r));
      r = await call(who, 'GET', `/endpoints/${X.id}/files/${ftZ.id}`, { s: S[who] });
      check(r.status === 404, `${who}: file transfer: B's transfer through /endpoints/X → 404`, msg(r));
      r = await call(who, 'GET', `/security/policies/${polB.id}`, { s: S[who] });
      check(r.status === 404 || r.status === 403, `${who}: policies: B's security policy by id is refused`, msg(r));
      r = await call(who, 'GET', '/security/policies', { s: S[who] });
      check(!r.text.includes(polB.id), `${who}: policies: B's policy is in no list`, msg(r));
      r = await call(who, 'GET', `/scripts/${scriptB.s.id}`, { s: S[who] });
      check(r.status === 404 || r.status === 403, `${who}: scripts: B's script by id is refused`, msg(r));
      r = await call(who, 'GET', '/scripts', { s: S[who] });
      check(!r.text.includes(scriptB.s.id) && !r.text.includes(`ISO-SCRIPT-B-${sfx}`), `${who}: scripts: B's script is in no list`, msg(r));
      r = await call(who, 'POST', '/script-runs', { s: S[who], body: { scriptVersionId: scriptB.v.id, endpointIds: [X.id], timeoutMinutes: 15, reason: 'isolation e2e' } });
      check(r.status === 404, `${who}: script execution: running B's script (on X) → 404`, msg(r));
      r = await call(who, 'POST', '/script-runs', { s: S[who], body: { scriptVersionId: scriptA.v.id, endpointIds: [Z.id], timeoutMinutes: 15, reason: 'isolation e2e' } });
      check(r.status === 404, `${who}: script execution: A's script on B's computer → 404`, msg(r));
      r = await call(who, 'GET', '/endpoints', { s: S[who] });
      check(r.status === 200 && r.text.includes(X.id) && !r.text.includes(Z.id) && !r.text.includes(marks.Z.hostname) && (who === 'ownerA' || !r.text.includes(Y.id)),
        `${who}: endpoint management: the device list has X${who === 'ownerA' ? ' and Y' : ''}, never ${who === 'ownerA' ? 'B\'s' : 'Y or B\'s'}`, msg(r));
    }
    for (const who of ['userA', 'tech']) {
      const r = await call(who, 'POST', '/script-runs', { s: S[who], body: { scriptVersionId: scriptA.v.id, endpointIds: [Y.id], timeoutMinutes: 15, reason: 'isolation e2e' } });
      check(r.status === 404, `${who}: script execution: A's script on Y → 404`, msg(r));
    }
    // Moving a computer into B, or onto B's site, from A: refused, and nothing moved.
    let r = await call('ownerA', 'PATCH', `/endpoints/${X.id}`, { s: S.ownerA, body: { customerId: B.id } });
    check(r.status === 403 || r.status === 404, 'ownerA: endpoint management: moving X into customer B is refused (Platform Admin only)', msg(r));
    r = await call('ownerA', 'PATCH', `/endpoints/${X.id}`, { s: S.ownerA, body: { siteId: siteB.id } });
    check(r.status === 400 || r.status === 404, 'ownerA: endpoint management: putting X on B\'s site is refused', msg(r));
    const x = await prisma.endpoint.findUnique({ where: { id: X.id }, select: { customerId: true, siteId: true } });
    check(x.customerId === A.id && x.siteId === null, 'X is still A\'s, on no site', J(x));
    const renamed = await prisma.endpoint.count({ where: { id: { in: [Y.id, Z.id] }, name: `ISO-RENAMED-${sfx}` } });
    check(renamed === 0, 'no refused PATCH renamed Y or Z', String(renamed));
  }

  section('API key of A: no console route accepts it; on the public API, B is refused');
  {
    for (const [fam, method, path, body] of perEndpoint) {
      for (const t of ['X', 'Z']) {
        const r = await call('key', method, path(marks[t].id), { key: rawKey, body });
        check(r.status === 401 || r.status === 403, `${fam}: ${method} ${path(':' + t)} with the key → ${r.status} (not a session)`, msg(r));
      }
    }
    for (const [m, p, body] of [['GET', '/monitoring/alerts'], ['GET', '/scripts'], ['POST', '/script-runs', { scriptVersionId: scriptA.v.id, endpointIds: [X.id], timeoutMinutes: 15, reason: 'isolation e2e' }], ['GET', '/security/policies'], ['GET', '/endpoints']]) {
      const r = await call('key', m, p, { key: rawKey, body });
      check(r.status === 401 || r.status === 403, `${m} ${p} with the key → ${r.status}`, msg(r));
    }
    let r = await call('key', 'GET', `/computers/${Z.id}`, { key: rawKey, pub: true });
    check(r.status === 404, 'public API: B\'s computer by id → 404', msg(r));
    r = await call('key', 'GET', '/computers', { key: rawKey, pub: true });
    check(r.status === 200 && !r.text.includes(Z.id) && !r.text.includes(marks.Z.hostname), 'public API: B\'s computer is in no list', msg(r));
    r = await call('key', 'POST', `/security/devices/${Z.id}/reassess`, { key: rawKey, pub: true, body: {} });
    check(r.status === 404, 'public API: reassessing B\'s computer → 404', msg(r));
    r = await call('key', 'GET', `/computers/${Y.id}`, { key: rawKey, pub: true });
    check(r.status === 200 && !r.text.includes(marks.Y.password), 'public API: Y (A\'s) is readable by A\'s key, without its password', msg(r));
  }

  section('No response carries a credential of a computer its reader may not use');
  {
    // A password never appears in any response here (no one has MFA, so nothing was revealed); the RustDesk ID of
    // a computer the reader may not see never appears either. A's key may see A's computers' RustDesk IDs.
    for (const [who, hidden] of [['ownerA', ['Z']], ['userA', ['Y', 'Z']], ['tech', ['Y', 'Z']], ['key', ['Z']]]) {
      for (const t of ['X', 'Y', 'Z']) {
        const leaks = seen[who].filter((x) => x.includes(marks[t].password) || (hidden.includes(t) && x.includes(marks[t].rustdeskId)));
        check(leaks.length === 0, `${who}: no response (of ${seen[who].length}) carries ${t}'s password${hidden.includes(t) ? ' or RustDesk ID' : ''}`, leaks.map((l) => l.slice(0, 120)).join(' | '));
      }
    }
  }

  section('Nothing written to the activity log or printed by the API carries a password');
  {
    const rows = await prisma.activityLog.findMany({ where: { createdAt: { gte: t0 } }, select: { action: true, metadata: true } });
    const pws = ['X', 'Y', 'Z'].map((t) => marks[t].password);
    const bad = rows.filter((r) => pws.some((p) => J(r.metadata ?? {}).includes(p)));
    check(rows.length > 0 && bad.length === 0, `${rows.length} audit rows written during the run, none with a password in meta`, bad.map((b) => b.action).join(', '));
    check(!pws.some((p) => api.log.includes(p)) && !api.log.includes(rawKey) && !api.log.includes(PW), 'the API\'s output carries no password, no API key and no sign-in password', 'found in api.log');
  }

  section('Finding 4: no new standard (legacy) agent — a server with no signed agent and no test switch');
  {
    const tok = randomBytes(16).toString('hex');
    await prisma.deviceClaimToken.create({ data: { tenantId: tenant.id, token: sha(tok), expiresAt: new Date(Date.now() + 3_600_000), customerName: A.name, customerId: A.id, accessMode: 'COMPANY_WIDE', assignedUserIds: [], createdById: ownerA.id } });
    const mode = await prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { updateTrustMode: true } });
    check(!mode?.updateTrustMode, 'no trust mode stored and no repository: the "unsigned" server', J(mode));
    for (const [label, p] of [['with a valid token', `/public/install/windows.ps1?token=${tok}`], ['by the path token', `/public/install/win/${tok}`], ['without a token', '/public/install/windows.ps1']]) {
      const r = await call('anon', 'GET', p);
      check(r.status === 200 && /STANDARD_INSTALL_CLOSED/.test(r.text) && /exit 1/.test(r.text) && !/Invoke-WebRequest|Start-Process|rustdesk-.*\.exe|\$CLAIM_TOKEN|heartbeat\.ps1/i.test(r.text),
        `windows.ps1 ${label}: the refusal, which runs nothing; never the standard installer`, msg(r));
    }
    const exe = await call('anon', 'GET', `/public/install/windows.exe?token=${tok}`);
    check(exe.status === 503, 'windows.exe: 503, the signed agent only (unchanged)', msg(exe));
    const msi = await call('anon', 'GET', `/public/install/windows.msi?token=${tok}`);
    check(msi.status === 503, 'windows.msi: 503, the signed agent only (unchanged)', msg(msi));
    const info = await call('anon', 'GET', '/public/install/posix/info');
    check(info.status === 200 && info.data?.windowsSignedAgent === false, 'install/posix/info says there is no signed Windows agent, so Add device shows no command', msg(info));
    const tokRow = await prisma.deviceClaimToken.findUnique({ where: { token: sha(tok) } });
    check(tokRow && !tokRow.claimedAt, 'the token was not used', J(tokRow));
  }
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    await prisma.scriptAllowlistEntry.deleteMany({ where: { scriptVersion: { script: { customerId: { in: ids } } } } }).catch(() => undefined);
    await prisma.script.deleteMany({ where: { customerId: { in: ids } } }).catch((e) => console.error('scripts:', e.message.slice(0, 200)));
    // Security policies are never deleted (0.142 trigger); deleting the customer takes them.
    await prisma.fileTransfer.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.monitorAlert.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.apiKey.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
    await prisma.site.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } }).catch((e) => console.error('customers:', e.message.slice(0, 200)));
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('users:', e.message.slice(0, 200)));
    if (savedTrust) await prisma.platformSettings.update({ where: { id: 'singleton' }, data: savedTrust });
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
    process.exit(0);
  });
