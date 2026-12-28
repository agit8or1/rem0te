#!/usr/bin/env node
/**
 * End-to-end proof of 0.277 (§283, §284): the Linux patching overview, its
 * calendar, the report (CSV, JSON and the print view's read, each audited
 * before it leaves) and the Linux patching notices (one per subject, emailed
 * once to the customer's confirmed recipients, closed when the condition
 * clears).
 *
 * Self-contained: the compiled API on its own port (4936) against a scratch
 * database, a loopback SMTP sink (4937) as the only mail destination, and the
 * notice sweep every two seconds (LINUX_NOTICE_SWEEP_MS, read only under
 * NODE_ENV=test). Fixtures are written straight to the database: Linux
 * computers with inventories and updates, a failed install, an overdue
 * reboot, a Proxmox VE cluster (the worker's own discovery of the transcribed
 * three-node fixture, golden.json) with a backup policy and a halted rolling
 * maintenance, and a Linux deployment paused by its failure threshold.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/reboot_remote_lo_scratch node scripts/e2e-linux-overview.mjs
 *
 * SIMULATED: no real Linux computer, Proxmox VE node or mail server.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSmtpSink } from './lib/smtp-sink.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.LINUX_OVERVIEW_API_PORT ?? 4936);
const SINK_PORT = Number(process.env.LINUX_OVERVIEW_SMTP_PORT ?? 4937);
for (const p of [PORT, SINK_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'linux-overview-e2e-password-123';
const HOUR = 3_600_000;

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
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), AUDIT_SEALER: 'off', SMTP_ALLOW_LOCAL_RELAY: 'loopback',
  LINUX_NOTICE_SWEEP_MS: '2000',
  MONITOR_SWEEP: 'off', ROTATE_AFTER_USE_SWEEP: 'off', SCORE_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off',
  VULN_FEED_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', AUTOMATION_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off',
  TERMINAL_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', TRAY_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', SSO_SESSION_SWEEP: 'off', RETENTION_SWEEP: 'off',
  REPORT_SCHEDULE_SWEEP: 'off', WARRANTY_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', MDM_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off',
};
delete env.INTEGRATION_PEERS_FILE; delete env.UPDATE_REPO_DIR; delete env.MSA_GRANTS;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
const { server, mailTo } = createSmtpSink();
let api = null;
const created = { businesses: [], users: [] };

async function req(method, p, { s, body } = {}) {
  await sleep(30);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let b; try { b = JSON.parse(text); } catch { b = text; }
  return { status: r.status, body: b, text, headers: r.headers };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
// Only the status and code are logged: the bodies came from an HTTP request.
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${String(code(r) ?? '').replace(/[^A-Za-z_]/g, '')}`;
const data = (r) => r.body?.data;

async function all() {
  await new Promise((r, j) => { server.once('error', j); server.listen(SINK_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } })) await prisma.smtpSettings.delete({ where: { id: 'singleton' } });
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const now = Date.now();

  section('Fixtures (synthetic): Acme with four Linux computers, a cluster and a halted maintenance; Globex with one computer and no mail recipient');
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `lo-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'LO', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const mkBiz = async (tag) => { const c = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LO ${tag} ${sfx}` } }); created.businesses.push(c.id); return c; };
  const acme = await mkBiz('Acme'), globex = await mkBiz('Globex'), initech = await mkBiz('Initech');
  const admin = await mkUser('admin', { isPlatformAdmin: true }), owen = await mkUser('owen'), gwen = await mkUser('gwen'), uma = await mkUser('uma');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: gwen.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: uma.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const mkEp = async (biz, name, mode = 'COMPANY_WIDE') => prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: biz.id, name, hostname: name, platform: 'linux', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: mode, lastSeenAt: new Date(), deviceClass: 'SERVER' } });
  // db is granted to Uma alone; bare is assigned to nobody: Uma (a Business User) sees web, pve1 and db.
  const web = await mkEp(acme, `web-${sfx}`), db = await mkEp(acme, `=db-${sfx}`, 'ASSIGNED_USERS'), pve1 = await mkEp(acme, `pve1-${sfx}`), bare = await mkEp(acme, `bare-${sfx}`, 'ASSIGNED_USERS');
  const gx = await mkEp(globex, `gx-${sfx}`);
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: db.id, userId: uma.id } });
  const inv = (ep, biz, o = {}) => prisma.linuxUpdateInventory.create({ data: {
    endpointId: ep.id, tenantId: tenant.id, customerId: biz.id, source: 'worker_signed', scannedAt: new Date(now - HOUR), receivedAt: new Date(now - HOUR),
    // A signed inventory carries its key and statement digest (the 0203 CHECK); these are fixtures, never verified here.
    resultKey: randomBytes(32).toString('base64'), keyIdentity: randomBytes(32).toString('hex'), statementSha256: randomBytes(32).toString('hex'), keyPinnedAt: new Date(now - 2 * HOUR),
    os: { id: 'debian', idLike: [], versionId: '12', codename: 'bookworm', family: 'debian', pretty: 'Debian GNU/Linux 12 (bookworm)' }, arch: 'amd64', kernelRunning: '6.1.0-27-amd64', kernelNewest: '6.1.0-28-amd64',
    pmKind: 'apt', pmVersion: '2.6.1', pmCaps: { security: 'full' }, securityCoverage: 'full', refreshAt: new Date(now - HOUR), refreshOk: true, refreshErrors: [], holds: [],
    rebootRequired: false, rebootReason: null, rebootMechanism: 'reboot-required', autoUpdaters: [], health: {}, errors: [], scanOk: true, updateCount: 0, ...o,
  } });
  await inv(web, acme);
  await inv(db, acme, { rebootRequired: true, rebootRequiredSince: new Date(now - 100 * HOUR), updateCount: 2 });
  await inv(pve1, acme, { rebootRequired: null });
  await inv(gx, globex, { rebootRequired: true, rebootRequiredSince: new Date(now - 2 * HOUR) });
  // 0.301 (pm.linux-overdue-threshold-setting): Initech's reboot policy says 24 h; its computer has needed a reboot for 30.
  const ix = await mkEp(initech, `ix-${sfx}`);
  await inv(ix, initech, { rebootRequired: true, rebootRequiredSince: new Date(now - 30 * HOUR) });
  const ivan = await mkUser('ivan');
  await prisma.membership.create({ data: { userId: ivan.id, tenantId: tenant.id, customerId: initech.id, roleId: roleOwner.id, capabilities: [] } });
  const pkg = (ep, biz, name, security) => prisma.linuxPackageUpdate.create({ data: { endpointId: ep.id, customerId: biz.id, name, arch: 'amd64', installed: '1', candidate: '2', repo: 'bookworm-security', source: 'worker_signed', security, severity: null, cves: [], advisories: [], kernel: false, essential: false, held: false, protected: false, firstSeenAt: new Date(now - 2 * HOUR), lastSeenAt: new Date(now - HOUR) } });
  await pkg(db, acme, 'openssl', true); await pkg(db, acme, 'curl', false);
  // An install names its preview and manifest (the 0204 CHECK); a fixture's, never installed.
  const pv = await prisma.linuxPackageTxn.create({ data: { tenantId: tenant.id, customerId: acme.id, endpointId: web.id, jobId: `lo-pv-${sfx}`, kind: 'preview', status: 'succeeded', requestReason: 'x', packages: [], completedAt: new Date(now - 2 * HOUR) } });
  await prisma.linuxPackageTxn.create({ data: { tenantId: tenant.id, customerId: acme.id, endpointId: web.id, jobId: `lo-tx-${sfx}`, kind: 'install', status: 'failed', reason: 'transaction_changed', requestReason: 'x', packages: [],
    previewOfId: pv.id, manifest: { schema: 'rem0te-linux-txn/1' }, manifestSha256: 'a'.repeat(64), completedAt: new Date(now - HOUR) } });
  // The Proxmox VE cluster: the worker's own discovery of the transcribed three-node fixture (golden.json), pve1 linked.
  const golden = JSON.parse(readFileSync(path.resolve(here, '..', '..', '..', 'tools/windows-installer/internal/pve/testdata/golden.json'), 'utf8'));
  const disc = { ...golden.find((g) => g.scenario === 'cluster3').discovery, endpointId: pve1.id };
  const cl = await prisma.pveCluster.create({ data: { tenantId: tenant.id, customerId: acme.id, key: 'cluster:lab', name: `lab-${sfx}`, standalone: false, discovery: disc, discoveredAt: new Date(),
    sourceEndpointId: pve1.id, backupPolicy: { schema: 'rem0te-pve-backup-policy/1', maxAgeHours: 24, requireVerified: false, rollouts: true, guestInstalls: true, snapshotHours: null } } });
  await prisma.pveNode.create({ data: { tenantId: tenant.id, customerId: acme.id, clusterId: cl.id, name: 'pve1', endpointId: pve1.id, discoveredAt: new Date() } });
  const ro = await prisma.pveRollout.create({ data: { tenantId: tenant.id, customerId: acme.id, clusterId: cl.id, state: 'halted', current: 0, step: 'install', haltCode: 'BACKUP_MISSING', haltReason: 'The cluster\'s backup policy requires a recent backup', haltedAt: new Date(),
    policy: { schema: 'rem0te-pve-rollout/1', order: ['pve1', 'pve2', 'pve3'], vmPolicy: 'migrate', ctPolicy: 'operator', downtime: false, reboot: 'never', graceMinutes: 5, soakMinutes: 0, install: true }, requestedById: owen.id, reason: 'December' } });
  const dep = await prisma.patchDeployment.create({ data: { tenantId: tenant.id, customerId: acme.id, platform: 'linux', name: `ring-${sfx}`, status: 'PAUSED', pausedReason: 'Suspended automatically: 2 of 2 devices failed', updates: [], rings: [{ endpointIds: [web.id] }], soakHours: 0, failureThreshold: 1, createdById: owen.id,
    linux: { schema: 'rem0te-linux-rings/1', kinds: [{ kind: 'canary', name: null }], siteConcurrency: 1, redundancyGroups: [], requireHealthCheck: true, ringsOpenedAt: [new Date(now - 2 * HOUR).toISOString()] } } }).catch((e) => ({ error: e.message }));
  check(!dep.error, 'fixtures written: five Linux computers, a failed install, an overdue reboot, a cluster with a backup policy, a halted maintenance and a suspended deployment', dep.error ?? '');

  // Mail goes only to this test's loopback sink, to Acme's one confirmed recipient; set before the API starts its sweep.
  const noc = `noc-${sfx}@acme.example`;
  await prisma.smtpSettings.create({ data: { id: 'singleton', enabled: true, host: '127.0.0.1', port: SINK_PORT, tlsMode: 'none', fromAddress: `linux-${sfx}@example.test`, fromName: 'rem0te', updatedById: admin.id } });
  await prisma.emailRecipient.create({ data: { scopeKey: `b:${acme.id}`, customerId: acme.id, address: noc, verifiedAt: new Date(), addedById: owen.id } });
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  for (let i = 0; i < 120; i++) { try { if ((await fetch(`${BASE}/health`)).status < 500) break; } catch { /* not yet */ } await sleep(300); }
  const S = { admin: await login(admin.email), owen: await login(owen.email), gwen: await login(gwen.email), uma: await login(uma.email), ivan: await login(ivan.email) };

  section('A customer\'s own overdue bound (0.301, pm.linux-overdue-threshold-setting)');
  {
    const base = { schema: 'rem0te-linux-reboot-policy/1', mode: 'manual_approval', graceMinutes: 15, maxDeferrals: 3, forceAfterMaxDeferrals: false, cooldownHours: 6, maxPerDay: 2, returnTimeoutMinutes: 30, requiredUnits: [], rebootWindow: null };
    let r = await req('PUT', '/linux-updates/reboot-policy', { s: S.ivan, body: { businessId: initech.id, revision: null, policy: { ...base, overdueHours: 6 } } });
    check(r.status === 400 && /overdueHours/.test(J(r.body)), 'a bound under 12 h is refused', msg(r));
    r = await req('PUT', '/linux-updates/reboot-policy', { s: S.ivan, body: { businessId: initech.id, revision: null, policy: { ...base, overdueHours: 1000 } } });
    check(r.status === 400, 'a bound over 720 h is refused', msg(r));
    r = await req('PUT', '/linux-updates/reboot-policy', { s: S.ivan, body: { businessId: initech.id, revision: null, policy: { ...base, overdueHours: 24 } } });
    check(r.status === 200 && data(r)?.policy?.overdueHours === 24, 'Initech\'s owner sets 24 h', msg(r));
    const a = await prisma.activityLog.findFirst({ where: { action: 'LINUX_REBOOT_POLICY_CHANGED', customerId: initech.id }, orderBy: { createdAt: 'desc' } });
    check(a?.metadata?.after?.overdueHours === 24 && a.metadata.before === null, 'the change is audited with the bound, before and after', J(a?.metadata ?? null));
    r = await req('PUT', '/linux-updates/reboot-policy', { s: S.gwen, body: { businessId: initech.id, revision: 1, policy: { ...base, overdueHours: 12 } } });
    check(r.status === 404 || r.status === 403, 'another customer\'s owner cannot set it', msg(r));
    r = await req('GET', `/linux-overview/summary?businessId=${initech.id}`, { s: S.admin });
    const i = data(r)?.customers?.[0];
    check(r.status === 200 && i?.reboots.overdue === 1 && i.reboots.overdueHours === 24 && data(r).overdueRebootHours === 72, 'Initech\'s computer, required for 30 h, is overdue past its 24 h bound (the default stays 72 h)', J(i?.reboots ?? r.body));
  }

  section('The overview, scoped like the device list');
  {
    let r = await req('GET', `/linux-overview/summary?businessId=${acme.id}`, { s: S.admin });
    const a = data(r)?.customers?.[0];
    check(r.status === 200 && data(r).customers.length === 1 && a?.devices === 4, 'a Platform Admin names Acme: one row, its four Linux computers', msg(r) + J(a ?? {}).slice(0, 300));
    check(a?.compliance.compliant === 1 && a.compliance.notCompliant === 1 && a.compliance.unknown === 2 && a.securityPending === 1,
      'web compliant; db not compliant (a security update, a reboot); pve1 (reboot not known) and a computer never scanned not known, never compliant', J(a?.compliance));
    check(a?.reboots.required === 1 && a.reboots.overdue === 1 && a.reboots.unknown === 1 && data(r).overdueRebootHours === 72, 'one reboot required for 100 h: overdue past 72 h; one not known', J(a?.reboots));
    check(a?.rollouts.halted === 1 && a.rollouts.halts[0]?.code === 'BACKUP_MISSING' && a.rings.paused === 1 && a.rings.pausedAutomatically === 1 && a.failed7d.installs === 1,
      'the halted Proxmox maintenance with its code, the deployment paused automatically, the failed install', J({ ro: a?.rollouts, rings: a?.rings, f: a?.failed7d }));
    check(a?.backups.clustersWithPolicy === 1 && a.backups.guestsNotFresh === 5, 'the cluster\'s five guests are not recently backed up (transcribed backups of 2026-12-21; one with none)', J(a?.backups));
    r = await req('GET', '/linux-overview/summary', { s: S.admin });
    check(r.status === 200 && data(r).customers.some((c) => c.id === acme.id) && data(r).customers.some((c) => c.id === globex.id), 'with no customer named, a Platform Admin sees every customer', msg(r));
    r = await req('GET', '/linux-overview/summary', { s: S.gwen });
    check(r.status === 200 && data(r).customers.length === 1 && data(r).customers[0].id === globex.id, 'Globex\'s owner sees only Globex', msg(r));
    r = await req('GET', `/linux-overview/summary?businessId=${acme.id}`, { s: S.gwen });
    check(r.status === 404, 'and naming Acme is a 404', msg(r));
    r = await req('GET', '/linux-overview/summary', { s: S.uma });
    const u = data(r)?.customers?.[0];
    check(r.status === 200 && u?.devices === 3 && u.compliance.notCompliant === 1 && u.rollouts.halted === 1,
      'a Business User sees the company-wide computers and the one granted to her, never the one assigned to nobody, and the cluster through its visible node', J(u ?? r.body).slice(0, 300));
  }

  section('The report: CSV, JSON and the print view, each in the audit log before it leaves');
  {
    const before = await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', resourceId: 'linux-patching' } });
    let r = await req('GET', `/linux-overview/report?businessId=${acme.id}&format=csv`, { s: S.owen });
    const lines = r.text.replace(/^\uFEFF/, '').trim().split('\r\n');
    check(r.status === 200 && /text\/csv/.test(r.headers.get('content-type') ?? '') && /attachment; filename="linux-patching-/.test(r.headers.get('content-disposition') ?? '') && lines.length === 5 && r.headers.get('x-rows') === '4',
      'Acme\'s owner downloads a CSV: a header and four rows', `${msg(r)} ${lines.length}`);
    check(lines[0].replace(/"/g, '').startsWith('Customer,Site,Device,Distribution') && lines.some((l) => l.includes(`"'=db-${sfx}"`) || l.includes(`'=db-${sfx}`)), 'formula cells are neutralised (a device named =db…)', lines.find((l) => l.includes('db-')) ?? '');
    check(lines.some((l) => l.includes(`bare-${sfx}`) && /Not known \(counted as not compliant\)/.test(l) && /Never/.test(l)), 'a computer never scanned: not known, counted as not compliant, last scan never', lines.find((l) => l.includes('bare-')) ?? '');
    r = await req('GET', `/linux-overview/report?businessId=${acme.id}&format=json&purpose=print`, { s: S.owen });
    check(r.status === 200 && data(r)?.rows?.length === 4 && /unknown as not compliant/.test(data(r).statement) && data(r).rows.some((x) => x.proxmox === 'node pve1 of lab-' + sfx), 'the print view reads the same rows, with the statement, and names the Proxmox node', msg(r));
    r = await req('GET', '/linux-overview/report?format=json', { s: S.gwen });
    check(r.status === 200 && Array.isArray(r.body?.rows) && r.body.rows.length === 1 && /attachment/.test(r.headers.get('content-disposition') ?? ''), 'Globex\'s owner downloads JSON with its one computer only', msg(r));
    const after = await prisma.activityLog.findMany({ where: { action: 'REPORT_EXPORTED', resourceId: 'linux-patching' }, orderBy: { createdAt: 'asc' } });
    const fmts = after.slice(before).map((a) => a.metadata?.format);
    check(after.length - before === 3 && J(fmts) === J(['csv', 'print', 'json']) && after.slice(before).every((a) => typeof a.metadata?.rows === 'number' && !J(a.metadata).includes('db-')), 'three exports, three audit rows (csv, print, json), with counts and no device name', J(fmts));
    r = await req('GET', `/linux-overview/report?businessId=${acme.id}&format=csv`, { s: S.gwen });
    check(r.status === 404, 'Globex cannot export Acme', msg(r));
    r = await req('GET', '/linux-overview/report?format=xlsx', { s: S.owen });
    const r2 = await req('GET', '/linux-overview/report?format=csv&purpose=print', { s: S.owen });
    check(r.status === 400 && r2.status === 400, 'an unknown format, or a print that is not JSON, is refused', `${msg(r)} ${msg(r2)}`);
    check((await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', resourceId: 'linux-patching' } })) === after.length, 'and a refused export writes no audit row');
  }

  section('The calendar: every customer\'s windows in one list, and the maintenance in progress');
  {
    const r = await req('GET', '/linux-overview/calendar?days=7', { s: S.owen });
    check(r.status === 200 && data(r).days === 7 && Array.isArray(data(r).entries) && data(r).rollouts.some((x) => x.id === ro.id && x.state === 'halted'), 'the calendar answers for seven days and lists the halted maintenance', msg(r) + J(data(r)?.rollouts ?? []).slice(0, 200));
    const g = await req('GET', '/linux-overview/calendar?days=7', { s: S.gwen });
    check(g.status === 200 && !data(g).rollouts.some((x) => x.id === ro.id), 'Globex does not see Acme\'s maintenance', msg(g));
  }

  section('Notices: one per subject, emailed once to confirmed recipients, closed when the condition clears');
  {
    let open = [];
    for (let i = 0; i < 40; i++) {
      open = await prisma.linuxPatchNotice.findMany({ where: { customerId: { in: [acme.id, globex.id] }, resolvedAt: null } });
      if (open.length >= 5 && open.every((n) => n.notifiedAt)) break;
      await sleep(500);
    }
    const kinds = open.filter((n) => n.customerId === acme.id).map((n) => n.kind).sort();
    check(J(kinds) === J(['backup_stale', 'reboot_overdue', 'ring_halted', 'rollout_halted', 'step_failed']), 'Acme: a halted maintenance, a paused deployment, a failed install, backups not recent and an overdue reboot', J(kinds));
    check(!open.some((n) => n.customerId === globex.id), 'Globex: its reboot is required for 2 h only, not overdue: nothing');
    let io = null;
    for (let i = 0; i < 20 && !io; i++) { io = await prisma.linuxPatchNotice.findFirst({ where: { customerId: initech.id, kind: 'reboot_overdue' } }); if (!io) await sleep(500); }
    check(io && /Longer than 24 h/.test(io.detail ?? '') && /reboot policy/.test(io.detail ?? ''), 'Initech: the overdue notice opens past its own 24 h bound and says so', J(io));
    const mails = mailTo(noc);
    check(mails.length === 5 && open.filter((n) => n.customerId === acme.id).every((n) => n.notifyResult?.status === 'sent' && n.notifyResult.sent === 1), 'five mails to Acme\'s confirmed recipient, one per notice, each recorded as sent', `${mails.length} ${J(open.map((n) => n.notifyResult))}`);
    check(mails.every((m) => !/agentSecret|manifest|password/i.test(`${m.subject} ${m.text}`)) && mails.some((m) => /halted/i.test(m.subject)), 'the mails carry rem0te\'s words, never a secret or a manifest', mails.map((m) => m.subject).join(' | '));
    check((await prisma.activityLog.count({ where: { action: 'LINUX_NOTICE_OPENED', customerId: acme.id } })) === 5, 'each opening is audited');
    await sleep(5000);
    check(mailTo(noc).length === 5 && (await prisma.linuxPatchNotice.count({ where: { customerId: acme.id } })) === 5, 'two more sweeps: no second mail and no second notice for the same subjects');
    let v = await req('GET', '/linux-overview/notices', { s: S.owen });
    check(v.status === 200 && data(v).notices.filter((n) => !n.resolvedAt).length === 5 && data(v).notices.every((n) => n.customer), 'Acme\'s owner reads its five open notices', msg(v));
    v = await req('GET', '/linux-overview/notices', { s: S.gwen });
    check(v.status === 200 && data(v).notices.length === 0, 'Globex reads none of Acme\'s', msg(v));
    v = await req('GET', '/linux-overview/notices', { s: S.uma });
    check(v.status === 200 && data(v).notices.some((n) => n.kind === 'reboot_overdue'), 'a Business User reads the overdue reboot of the computer granted to her', msg(v));
    // Clear two conditions: the maintenance is canceled, the reboot is no longer required.
    await prisma.pveRollout.update({ where: { id: ro.id }, data: { state: 'canceled', completedAt: new Date() } });
    await prisma.linuxUpdateInventory.update({ where: { endpointId: db.id }, data: { rebootRequired: false, rebootRequiredSince: null } });
    let closed = [];
    for (let i = 0; i < 30; i++) {
      closed = await prisma.linuxPatchNotice.findMany({ where: { customerId: acme.id, resolvedAt: { not: null } } });
      if (closed.length >= 2) break;
      await sleep(500);
    }
    check(J(closed.map((n) => n.kind).sort()) === J(['reboot_overdue', 'rollout_halted']) && (await prisma.activityLog.count({ where: { action: 'LINUX_NOTICE_RESOLVED', customerId: acme.id } })) === 2,
      'the canceled maintenance and the cleared reboot close their notices, audited; the others stay open', J(closed.map((n) => n.kind)));
    check(mailTo(noc).length === 5, 'closing sends nothing');
    // Globex has no recipient: its notice is recorded as told to nobody, never as sent.
    await prisma.linuxUpdateInventory.update({ where: { endpointId: gx.id }, data: { rebootRequiredSince: new Date(Date.now() - 80 * HOUR) } });
    let gn = null;
    for (let i = 0; i < 30 && !gn?.notifiedAt; i++) { gn = await prisma.linuxPatchNotice.findFirst({ where: { customerId: globex.id } }); await sleep(500); }
    check(gn?.kind === 'reboot_overdue' && gn.notifyResult?.status === 'no_recipients' && gn.notifyResult.sent === 0, 'Globex\'s overdue reboot: a notice recorded as told to nobody (no confirmed recipient)', J(gn?.notifyResult));
  }
}

async function cleanup() {
  if (api && api.exitCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); });
  server.close();
  try {
    if (created.businesses.length) {
      await prisma.linuxPatchNotice.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.pveCluster.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.patchDeployment.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.linuxPackageTxn.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = (await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } })).map((e) => e.id);
      await prisma.linuxPackageUpdate.deleteMany({ where: { endpointId: { in: eps } } });
      await prisma.linuxUpdateInventory.deleteMany({ where: { endpointId: { in: eps } } });
      await prisma.computerAccess.deleteMany({ where: { endpointId: { in: eps } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: eps } } });
      await prisma.emailRecipient.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    }
    await prisma.smtpSettings.deleteMany({});
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api) console.error(api.log.slice(-2500)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  });
