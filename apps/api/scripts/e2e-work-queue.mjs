#!/usr/bin/env node
/**
 * End-to-end proof of the 0.165 work queue (§156; roadmap ux.queue-*):
 * GET /dashboard/overview's queue, with every new cause, for three people.
 *
 *   - Alder (A) and Birch (B), each with computers, and in A: a known-exploited
 *     vulnerability from a current scan (KEV feed on and fresh), a security
 *     policy out of compliance past the grace period, two security exceptions
 *     expiring within 14 days (one computer's, one customer-wide), an overdue
 *     password rotation, stale critical security coverage, a paused patch
 *     deployment, an approval request, two overdue reboots at one site and a
 *     plain pending restart;
 *   - a technician restricted to ONE computer of A, with view, alerts and
 *     security:view only (no actions:request, no computers:edit, no
 *     security:configure);
 *   - A's Business Owner; a Platform Admin.
 *
 * Proved: each person sees exactly the causes they may see AND act on; a row
 * they may see but not act on carries no next step; nothing of B reaches A's
 * people (raw JSON); the overdue reboots are one row covering two devices; a
 * KEV hold (feed stale, then no agent version) is not a row; every row has its
 * facts; the admin narrowed to A gets scoped links; and reading the queue
 * writes nothing (audit rows, the deployment, the feed setting).
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/rem0te_queue_test node scripts/e2e-work-queue.mjs
 *
 * Port 4661 (4662–4663 reserved). FIXTURE-TESTED: rows are written directly;
 * the API under test is the real built one, started by this script. The KEV
 * feed setting is saved first and put back.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const require = createRequire(import.meta.url);
const CT = require(path.join(dist, 'security-center', 'controls.js'));
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.QUEUE_API_PORT ?? 4661);
if ([3000, 3001, 3201, 3202, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'work-queue-e2e-password-123';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const eq = (got, want, n) => check(JSON.stringify(got) === JSON.stringify(want), n, `got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const hex = () => randomBytes(16).toString('hex');
const ago = (ms) => new Date(Date.now() - ms);
const H = 3_600_000, DAY = 24 * H;
const day = (s) => new Date(`${s}T00:00:00Z`);

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
  // Nothing may move the fixtures while the queue is read.
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', ENDPOINT_STALE_SWEEP: 'off', STALE_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  SECURITY_WEBHOOK_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', RETENTION_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', AUTO_MIGRATION_SWEEP: 'off',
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
async function req(method, p, { s, business } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const msg = (r) => `HTTP ${r.status} ${typeof r.body === 'string' ? r.body.slice(0, 300) : JSON.stringify(r.body).slice(0, 300)}`;

const created = { businesses: [], users: [] };
let savedKev = null;

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): Alder (A) and Birch (B)');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `WQ Alder ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `WQ Birch ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hq = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `WQ-HQ-${sfx}` } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `wq-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'WQ', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), tech = await mkUser('tech');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id } });

  const mkEp = (biz, name, extra = {}) => prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: biz.id, name: `${name}-${sfx}`, hostname: `${name}-${sfx}`, platform: 'Windows 11 Pro', agentVersion: '0.150.0',
    status: 'ACTIVE', isOnline: true, isManaged: true, lastSeenAt: new Date(), ...extra,
  } });
  const a1 = await mkEp(A, 'WQ-A1'); // the technician's one computer
  const a2 = await mkEp(A, 'WQ-A2');
  const a3 = await mkEp(A, 'WQ-A3');
  const a4 = await mkEp(A, 'WQ-A4', { siteId: hq.id });
  const a5 = await mkEp(A, 'WQ-A5', { siteId: hq.id });
  const b1 = await mkEp(B, 'WQ-B1');
  // Restricted to a1: view, alerts and security:view. No actions:request, no computers:edit, no security:configure.
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tech.id, capabilities: ['computers:view', 'monitoring:alerts', 'security:view'], endpointIds: [a1.id] } });

  // Update scans: fresh, so a KEV exposure is decided and a restart is current.
  const scan = (e, o) => prisma.endpointInventory.create({ data: { endpointId: e.id, updatesCheckedAt: ago(H), pendingUpdates: [], pendingUpdateCount: 0, rebootRequired: false, ...o } });
  await scan(a1, { rebootRequired: true, lastBootAt: ago(DAY) }); // restart pending, not overdue
  await scan(a2, {});
  await scan(a4, { rebootRequired: true, lastBootAt: ago(10 * DAY) }); // overdue
  await scan(a5, { rebootRequired: true, lastBootAt: ago(12 * DAY) }); // overdue, same site
  await scan(b1, {});

  // KEV: the feed on and fresh (saved and put back), exposures opened on a1 and b1.
  savedKev = await prisma.vulnFeedSetting.findUnique({ where: { feed: 'kev' } });
  await prisma.vulnFeedSetting.update({ where: { feed: 'kev' }, data: { enabled: true, lastSuccessAt: ago(H), lastAttemptAt: ago(H), lastResult: 'OK' } });
  const kevOpen = (e, biz, cve) => prisma.securityKevExposureChange.create({ data: {
    id: hex(), endpointId: e.id, tenantId: tenant.id, customerId: biz.id, cveId: cve, exposed: true, cause: 'offered', previousId: null,
    scannedAt: ago(H), kevDateAdded: day('2098-01-10'), kevDueDate: day('2098-01-31'), ransomware: false, at: ago(5 * H),
  } });
  const CVE_A = `CVE-2098-${String(10000 + (parseInt(sfx, 16) % 80000))}`;
  const CVE_B = `CVE-2098-${String(90000 + (parseInt(sfx, 16) % 9000))}`;
  await kevOpen(a2, A, CVE_A);
  await kevOpen(b1, B, CVE_B);

  // Drift: a2 not compliant with an audit policy for 3 days, from a score sweep visit now.
  const pol = await prisma.securityPolicy.create({ data: { id: hex(), tenantId: tenant.id, customerId: A.id, name: `WQ baseline ${sfx}`, mode: 'audit', createdById: ownerA.id } });
  await prisma.securityPolicyDrift.create({ data: { id: hex(), endpointId: a2.id, tenantId: tenant.id, customerId: A.id, policyId: pol.id, revision: 1, fromState: null, toState: 'not_compliant', previousId: null, at: ago(3 * DAY) } });
  const today = new Date(); today.setUTCHours(0, 0, 0, 0);
  await prisma.endpointScoreDaily.create({ data: { endpointId: a2.id, tenantId: tenant.id, customerId: A.id, day: today, scoresVersion: 1, postureConfidence: 'low', healthConfidence: 'low', computedAt: new Date() } });

  // Exceptions: a3's expires in 5 days; a customer-wide one in 10; one in 40 days (not yet a row).
  const notCritical = CT.CONTROLS.find((c) => c.platform === 'windows' && !c.critical && c.desired !== undefined) ?? CT.CONTROLS.find((c) => c.platform === 'windows' && !c.critical);
  const mkEx = (o) => prisma.securityException.create({ data: { id: hex(), tenantId: tenant.id, customerId: A.id, controlId: notCritical.id, fingerprint: hex() + hex(), reason: `WQ fixture ${sfx}`, createdById: ownerA.id, ...o } });
  const ex1 = await mkEx({ scopeKind: 'endpoint', endpointId: a3.id, expiresAt: new Date(Date.now() + 5 * DAY) });
  const ex2 = await mkEx({ scopeKind: 'customer', expiresAt: new Date(Date.now() + 10 * DAY) });
  const ex3 = await mkEx({ scopeKind: 'endpoint', endpointId: a2.id, expiresAt: new Date(Date.now() + 40 * DAY) });

  // Coverage: a1's one critical finding is ten days old (stale), the others were never read.
  const crit = CT.CONTROLS.find((c) => c.platform === 'windows' && c.critical);
  await prisma.endpointSecurityFinding.create({ data: {
    endpointId: a1.id, tenantId: tenant.id, customerId: A.id, controlId: crit.id, category: crit.category, severity: crit.severity, status: 'pass',
    evidence: 'fixture', basis: { fixture: sfx }, fingerprint: hex() + hex(), method: crit.method, checkedAt: ago(10 * DAY), statusSince: ago(10 * DAY),
  } });

  // An overdue rotation on a3: staged three days ago, never acknowledged.
  await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: a3.id, rustdeskId: String(800000000 + (parseInt(sfx, 16) % 99999999)), pendingPasswordAt: ago(3 * DAY), rotationRequestedAt: ago(3 * DAY) } });

  // A paused patch deployment over a1 and a2 (the technician cannot see a2).
  const dep = await prisma.patchDeployment.create({ data: {
    tenantId: tenant.id, customerId: A.id, name: `WQ rollout ${sfx}`, updates: [], rings: [{ endpointIds: [a1.id] }, { endpointIds: [a2.id] }],
    status: 'PAUSED', pausedReason: 'Too many failures in the pilot ring.', createdById: ownerA.id,
  } });

  // Approval requests: one in A (asked by A's owner, on a1), one in B.
  const job = async (biz, e, by) => {
    const id = hex();
    await prisma.actionJob.create({ data: {
      id, tenantId: tenant.id, customerId: biz.id, endpointId: e.id, actionId: 'windows.service.start', actionVersion: 1, params: {}, reason: `fixture ${sfx}`,
      origin: 'technician', via: 'portal', requestedById: by.id, status: 'AWAITING_APPROVAL', risk: 'low', approvalsRequired: 1, customerSignoff: false,
      notBefore: ago(2 * H), notAfter: new Date(Date.now() + 6 * H), plan: {}, digest: hex(), approvalUrl: 'https://approve.example.com/x', createdAt: ago(2 * H),
      targets: { create: [{ endpointId: e.id, status: 'PENDING' }] },
    } });
    return id;
  };
  const jobA = await job(A, a1, ownerA);
  const jobB = await job(B, b1, ownerB);

  startApi();
  await waitUp();
  const S = { admin: await login(admin.email), ownerA: await login(ownerA.email), tech: await login(tech.email) };
  const get = (s, opts = {}) => req('GET', `/dashboard/overview${opts.q ?? ''}`, { s, business: opts.business });
  const bMarkers = [B.id, B.name, b1.id, b1.name, CVE_B, jobB];
  const leaks = (text, markers) => markers.filter((m) => text.includes(m));
  const kinds = (d) => d.queue.items.map((i) => i.kind).sort();
  const row = (d, k) => d.queue.items.find((i) => i.key === k);
  const auditBefore = await prisma.activityLog.count();

  section('Business Owner of A: every cause, each with its next step');
  let r = await get(S.ownerA);
  check(r.status === 200, 'overview loads', msg(r));
  let d = r.data;
  eq(leaks(r.text, bMarkers), [], 'nothing of Birch anywhere in the response');
  eq(kinds(d), ['approval_waiting', 'coverage_stale', 'exception_expiring', 'exception_expiring', 'kev_exposure', 'policy_drift', 'reboot_overdue', 'restart_pending', 'ring_blocked', 'rotation_overdue'].sort(),
    'the causes: KEV, drift, two expiring exceptions, rotation, coverage, the paused deployment, the approval, the overdue reboots (one row) and a pending restart');
  check(!d.queue.items.some((i) => i.key === `exception:${ex3.id}`), 'an exception 40 days from expiry is not a row');
  const kev = row(d, `kev:${a2.id}`);
  check(kev?.next?.label === 'Install the updates' && kev.priority === 'High' && kev.evidence.state === 'fresh' && kev.reason.includes(CVE_A), 'KEV: the CVE named, a current scan, High, "Install the updates"', JSON.stringify(kev));
  const drift = row(d, `drift:${a2.id}:${pol.id}`);
  check(drift?.next?.href === `/security/compliance/policies?customerId=${A.id}&policy=${pol.id}`, 'drift: links to the policy, filtered to the customer', JSON.stringify(drift?.next));
  const e1 = row(d, `exception:${ex1.id}`), e2 = row(d, `exception:${ex2.id}`);
  check(e1?.device?.id === a3.id && e1.owner.kind === 'person' && /owner-a/.test(e1.owner.name) && e1.severity === 'info', 'a computer\'s exception: its device, owned by who granted it', JSON.stringify(e1));
  check(e2 && e2.device === null && e2.affected === 0 && /whole customer/.test(e2.reason), 'a customer-wide exception: no single device', JSON.stringify(e2));
  check(!d.queue.items.some((i) => JSON.stringify(i).includes(`WQ fixture ${sfx}`)), 'an exception\'s reason never appears');
  const rot = row(d, `rotation:${a3.id}`);
  check(rot?.next?.label === 'Rotate again' && rot.owner.name === 'Unassigned', 'rotation: "Rotate again", Unassigned', JSON.stringify(rot));
  const cov = row(d, `coverage:${a1.id}`);
  check(cov?.evidence?.state === 'stale' && /Stale/.test(cov.evidence.text) && cov.next?.label === 'Run the security checks', 'coverage: Stale in words, "Run the security checks"', JSON.stringify(cov));
  const ring = row(d, `ring:${dep.id}`);
  check(ring?.next?.href === `/patching/${dep.id}` && ring.affected === 2 && /owner-a/.test(ring.owner.name), 'the paused deployment: its devices counted, its creator the owner', JSON.stringify(ring));
  const appr = d.queue.items.find((i) => i.kind === 'approval_waiting');
  check(appr?.key === `approval:actions:${jobA}` && appr.next?.label === 'Follow up or cancel' && appr.owner.kind === 'role', 'the approval: decided on the signer, so "Follow up or cancel"', JSON.stringify(appr));
  const reboot = d.queue.items.find((i) => i.kind === 'reboot_overdue');
  check(reboot?.key === `group:reboot:${A.id}:${hq.id}` && reboot.affected === 2 && reboot.device === null && reboot.site?.id === hq.id, 'the two overdue reboots at one site are one row covering two devices', JSON.stringify(reboot));
  check(reboot?.next?.href === `/endpoints?restartPending=true&businessId=${A.id}&siteId=${hq.id}`, 'the group row links to the filtered device list', JSON.stringify(reboot?.next));
  const rest = row(d, `restart:${a1.id}`);
  check(rest?.next?.label === 'Schedule a restart', 'a pending restart offers scheduling to someone who may request it', JSON.stringify(rest?.next));
  check(d.queue.items.every((i) => i.owner && i.evidence && ['Urgent', 'High', 'Normal', 'Low'].includes(i.priority) && typeof i.affected === 'number' && 'site' in i && i.business?.id === A.id),
    'every row: customer, site, affected, priority, owner, evidence');
  check(d.queue.items.findIndex((i) => i.kind === 'kev_exposure') < d.queue.items.findIndex((i) => i.kind === 'restart_pending'), 'ranked: KEV before a pending restart');

  section('Technician restricted to one computer, without action, edit or configure rights');
  r = await get(S.tech, { business: A.id });
  check(r.status === 200, 'overview loads in A', msg(r));
  d = r.data;
  eq(leaks(r.text, [...bMarkers, a2.id, a3.id, a4.id, a5.id, CVE_A, pol.id, ex1.id, ex2.id, dep.id, jobA]), [], 'nothing of B, nor of A\'s other computers, policy, exceptions, deployment or approval');
  eq(kinds(d), ['coverage_stale', 'restart_pending'], 'only what they can see: their computer\'s stale coverage and its pending restart');
  check(row(d, `coverage:${a1.id}`)?.next?.label === 'Run the security checks', 'coverage: security:view over the computer is enough to run the checks');
  eq(row(d, `restart:${a1.id}`)?.next, null, 'the restart row carries no next step: they may not request one');

  section('Platform Admin');
  r = await get(S.admin);
  check(r.status === 200, 'overview loads', msg(r));
  d = r.data;
  check(d.queue.items.some((i) => i.key === `kev:${b1.id}`) && d.queue.items.some((i) => i.key === `kev:${a2.id}`), 'KEV exposures in both customers');
  check(d.queue.items.some((i) => i.key === `approval:actions:${jobB}`) && d.queue.items.some((i) => i.key === `approval:actions:${jobA}`), 'approval requests in both customers');
  r = await get(S.admin, { q: `?businessId=${A.id}` });
  d = r.data;
  eq(leaks(r.text, bMarkers), [], 'narrowed to A: nothing of Birch');
  check(Object.values(d.links).filter(Boolean).length >= 8 && Object.values(d.links).filter(Boolean).every((h) => h.includes(`businessId=${A.id}`)), 'narrowed to A: every link keeps the customer', JSON.stringify(d.links));

  section('A hold is not a row');
  await prisma.vulnFeedSetting.update({ where: { feed: 'kev' }, data: { lastSuccessAt: ago(5 * DAY) } });
  r = await get(S.ownerA);
  check(!r.data.queue.items.some((i) => i.kind === 'kev_exposure'), 'a KEV feed older than three days: no KEV row (held, never "not exposed")');
  await prisma.vulnFeedSetting.update({ where: { feed: 'kev' }, data: { lastSuccessAt: ago(H) } });
  await prisma.endpoint.update({ where: { id: a2.id }, data: { agentVersion: null } });
  r = await get(S.ownerA);
  check(!r.data.queue.items.some((i) => i.kind === 'kev_exposure'), 'a device with no agent version: held, not a row');
  await prisma.endpoint.update({ where: { id: a2.id }, data: { agentVersion: '0.150.0' } });

  // ── 0.167 (§158, ux.home-views): a site and My devices only narrow ──────────
  section('0.167: the site filter and My devices narrow, and only narrow');
  r = await get(S.ownerA, { q: `?siteId=${hq.id}` });
  d = r.data;
  check(r.status === 200 && d.filters?.siteId === hq.id && d.filters.view === 'all', 'the owner narrowed to HQ: the answer says so', msg(r));
  check(d.queue.items.length >= 1 && d.queue.items.every((i) => i.kind === 'approval_waiting' || i.site?.id === hq.id || [a4.id, a5.id].includes(i.device?.id)),
    'every row is HQ\'s (the overdue reboots at HQ) or an approval, which waits in every view', JSON.stringify(d.queue.items.map((i) => [i.key, i.site?.id])));
  check(d.queue.items.some((i) => i.kind === 'reboot_overdue') && !d.queue.items.some((i) => i.key === `kev:${a2.id}` || i.key === `restart:${a1.id}`), 'HQ\'s overdue reboots stay; a2\'s KEV and a1\'s restart (no site) go');
  check(d.devices.total === 2, 'the devices figure counts HQ\'s two devices', JSON.stringify(d.devices));
  check((d.filters.sites ?? []).some((x) => x.id === hq.id && x.business?.id === A.id), 'the site list offers HQ, named with its customer', JSON.stringify(d.filters.sites));
  check(['devices', 'restartPending', 'queueAll', 'failedActions', 'approvals', 'inProgress'].every((k) => !d.links[k] || d.links[k].includes(`siteId=${hq.id}`))
    && /^\/alerts\?/.test(d.links.criticalAlerts ?? '') && d.links.criticalAlerts.includes(`siteId=${hq.id}`)
    && !String(d.links.sessions).includes('siteId') && !String(d.links.activity).includes('siteId'),
    'a narrowed view\'s links carry the site where the target reads it; sessions and activity are never narrowed', JSON.stringify(d.links));
  r = await get(S.ownerA, { q: '?view=mine' });
  d = r.data;
  check(r.status === 200 && d.filters?.view === 'mine' && d.devices.total === 0 && d.queue.items.every((i) => i.kind === 'approval_waiting'),
    'My devices with no favourites: no device, and only approvals remain', JSON.stringify(d.queue.items.map((i) => i.key)));
  await prisma.userNavItem.create({ data: { userId: ownerA.id, list: 'favorite', kind: 'device', ref: a2.id } });
  await prisma.userNavItem.create({ data: { userId: ownerA.id, list: 'favorite', kind: 'device', ref: b1.id } }); // another customer's: never shown
  r = await get(S.ownerA, { q: '?view=mine' });
  d = r.data;
  eq(leaks(r.text, bMarkers), [], 'a favourite of another customer\'s device is never read through');
  check(d.devices.total === 1 && d.queue.items.some((i) => i.key === `kev:${a2.id}`) && d.queue.items.every((i) => i.kind === 'approval_waiting' || i.device?.id === a2.id),
    'My devices: the favourite\'s rows (its KEV exposure and drift) and approvals, nothing else', JSON.stringify(d.queue.items.map((i) => i.key)));
  check(d.links.devices.includes('mine=favorite') && /^\/endpoints\?/.test(d.links.criticalAlerts ?? '') && d.links.criticalAlerts.includes('alerts=critical'),
    'My devices links to the device list filtered to the favourites (the alerts list cannot express it)', JSON.stringify(d.links));
  r = await get(S.tech, { business: A.id, q: `?siteId=${hq.id}` });
  check(r.status === 200 && r.data.devices.total === 0 && r.data.queue.items.length === 0, 'the restricted technician narrowed to a site holding none of their computers sees nothing, never more', msg(r));
  r = await get(S.ownerA, { q: '?siteId=../../x' });
  check(r.status === 400, 'a malformed siteId is refused', msg(r));
  r = await get(S.ownerA, { q: '?view=everything' });
  check(r.status === 400, 'an unknown view is refused', msg(r));
  r = await get(S.ownerA, { q: `?businessId=${B.id}&siteId=${hq.id}` });
  check(r.status === 403 || (r.status === 200 && leaks(r.text, bMarkers).length === 0 && r.data.devices.total === 0),
    'a site never widens the scope: another customer is refused or pinned away, and an A site under it shows nothing', msg(r));
  const tk = await req('GET', `/tasks?siteId=${hq.id}`, { s: S.ownerA });
  check(tk.status === 200 && (tk.data.tasks ?? []).every((t) => [a4.id, a5.id].includes(t.endpointId)), 'GET /tasks?siteId narrows to the site\'s devices', msg(tk));
  const tm = await req('GET', '/tasks?mine=favorite', { s: S.ownerA });
  check(tm.status === 200 && (tm.data.tasks ?? []).every((t) => t.endpointId === a2.id), 'GET /tasks?mine=favorite narrows to the favourites', msg(tm));
  check((await req('GET', '/tasks?mine=all', { s: S.ownerA })).status === 400, 'GET /tasks refuses an unknown mine');

  section('Reading the queue writes nothing');
  eq(await prisma.activityLog.count(), auditBefore, 'no audit row was written by any read');
  eq((await prisma.patchDeployment.findUnique({ where: { id: dep.id } })).status, 'PAUSED', 'the deployment is untouched');
  eq((await prisma.actionJob.findUnique({ where: { id: jobA } })).status, 'AWAITING_APPROVAL', 'the approval request is untouched');
}

async function cleanup() {
  await stopApi();
  try {
    if (savedKev) await prisma.vulnFeedSetting.update({ where: { feed: 'kev' }, data: { enabled: savedKev.enabled, lastSuccessAt: savedKev.lastSuccessAt, lastAttemptAt: savedKev.lastAttemptAt, lastResult: savedKev.lastResult } });
    const ids = created.businesses;
    const eps = (await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((e) => e.id);
    await prisma.actionJob.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.patchDeployment.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } });
    await prisma.site.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } }); // policies and exceptions go with their business
    await prisma.userNavItem.deleteMany({ where: { userId: { in: created.users } } }).catch(() => undefined);
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 4000 characters)\n${api.log.slice(-4000)}`); process.exit(1); }
    process.exit(0);
  });
