#!/usr/bin/env node
/**
 * End-to-end proof of 0.133 (Watchman, §125): security policy drift alerts
 * (sec.policy-drift-alerts) and security exception expiry reminders
 * (sec.exception-reminders).
 *
 * Drift alerts:
 *   - opt-in: with drift history on record and no monitor, nothing is raised;
 *   - configuring the monitor follows the monitor-configure rule (a Business
 *     User without monitoring:configure is refused) and is audited;
 *   - with the monitor on (hours 0), a not-compliant computer gets one alert,
 *     keyed by computer and policy, naming the policy by id only; a compliant
 *     computer, a computer whose compliance is unknown and another
 *     business's computer get none; a monitor with a 24-hour grace period
 *     raises nothing yet;
 *   - a notification policy mails the alert to a confirmed recipient, and a
 *     maintenance window on another computer holds its mail (still raised);
 *   - who sees it goes through alertWhere: another business's owner and a
 *     Business User who cannot see the computer get nothing;
 *   - evidence going stale makes the drift unknown: the alert stays open and
 *     says compliance is unknown (never cleared, never claimed);
 *   - a current pass makes it compliant: the alert clears;
 *   - removing the monitor closes the rest.
 *
 * Exception reminders:
 *   - a notifications pause on a business holds its reminders (nothing
 *     claimed, nothing sent) while another business's go out;
 *   - lifted, the due reminders go to confirmed recipients of the right scope
 *     only (the Platform Admin's global address, the business's owner's own
 *     address) — never a non-owner address, an unconfirmed one or another
 *     business's — once per exception per threshold, the smallest crossed;
 *   - no threshold the exception never lived past;
 *   - mail and audit carry ids, the control and the expiry, never the reason;
 *   - the database refuses an edited claim, a second claim of a threshold
 *     and a claim for an ended exception.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-alerts.mjs
 *
 * Port 4271 (the API) and 4272 (the SMTP sink); 4273 is reserved for this
 * suite. MONITOR_SWEEP is on (every 2 s, inventory cadence 1 s) because the
 * sweep raises drift alerts, and SCORE_SWEEP is on (every 5 s) because it
 * records drift and sends the reminders. The monitoring sweep acts on every
 * alert in the database, so the suite refuses a database with global
 * monitors or a global notification policy.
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
import { createSmtpSink } from './lib/smtp-sink.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_ALERTS_API_PORT ?? 4271);
const SINK_PORT = Number(process.env.SECURITY_ALERTS_SMTP_PORT ?? 4272);
for (const p of [PORT, SINK_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(path.join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'secalert-e2e-password-123';
const HOUR = 3_600_000, DAY = 24 * HOUR;
const REASON = `Kiosk ${sfx} runs a vendor app that needs UAC off until its upgrade`;
const POLICY_NAME = `Watchman baseline ${sfx}`;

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
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), AUDIT_SEALER: 'off', SMTP_ALLOW_LOCAL_RELAY: 'loopback',
  MONITOR_SWEEP: 'on', MONITOR_SWEEP_SECONDS: '2', MONITOR_INVENTORY_SECONDS: '1',
  SCORE_SWEEP: 'on', SCORE_SWEEP_SECONDS: '5',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  SECURITY_WEBHOOK_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', AUTOMATION_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  CHAT_RETENTION_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', TRAY_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', SSO_SESSION_SWEEP: 'off', RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', WARRANTY_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', MDM_SWEEP: 'off',
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
const { sink, server, mailTo, waitMail } = createSmtpSink();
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
const refused = async (fn, re) => { try { await fn(); return 'accepted'; } catch (e) { return re.test(String(e.message)) ? true : `other: ${String(e.message).slice(0, 300)}`; } };
const waitFor = async (fn, ms = 90_000) => { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) return null; await sleep(500); } };
const created = { businesses: [], users: [], endpoints: [], pauses: [] };

const UAC = 'win.uac.enabled';
const fpOf = (controlId, status, tag) => K.fingerprintOf(controlId, status, { fixture: tag });

async function all() {
  await new Promise((r, j) => { server.once('error', j); server.listen(SINK_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.monitorRule.count({ where: { scopeKey: 'global' } })) throw new Error('refusing: this database has global monitors, and the monitoring sweep would act on them');
  if (await prisma.monitorNotifyPolicy.count({ where: { scopeKey: 'global' } }).catch(() => 0)) throw new Error('refusing: this database has a global notification policy');
  if (await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } })) await prisma.smtpSettings.delete({ where: { id: 'singleton' } });
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, owners, a Platform Admin, Business Users, five Windows devices');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `WA Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `WA Bravo ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `wa-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'WA', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerA2 = await mkUser('owner-a2', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const userNoCfg = await mkUser('user-nocfg', A, roleUser, { capabilities: ['computers:view', 'monitoring:alerts'] });
  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;
  const mkEp = async (hostname, customer = A) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    return e;
  };
  const pc1 = await mkEp(`WA-PC1-${sfx}`);
  const pc2 = await mkEp(`WA-PC2-${sfx}`);
  const pc3 = await mkEp(`WA-PC3-${sfx}`);
  const pc4 = await mkEp(`WA-PC4-${sfx}`);
  const pcB = await mkEp(`WA-PCB-${sfx}`, B);
  // The Business User can see pc2 only.
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc2.id, userId: userNoCfg.id } });
  const setFindings = async (ep, fails) => {
    const at = new Date(Date.now() - HOUR);
    await prisma.endpointSecurityFinding.createMany({
      data: K.CONTROLS.filter((c) => c.platform === 'windows').map((c) => {
        const failing = fails.includes(c.id);
        return {
          endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity,
          status: failing ? 'fail' : 'pass', evidence: `fixture ${c.id}`, basis: { fixture: failing ? 'fail' : 'pass' },
          fingerprint: fpOf(c.id, failing ? 'fail' : 'pass', 'x'), method: c.method, checkedAt: at, statusSince: at,
        };
      }),
    });
  };
  await setFindings(pc1, [UAC]);
  await setFindings(pc2, []);
  // pc3 has no findings at all: unknown.
  await setFindings(pc4, [UAC]);
  await setFindings(pcB, [UAC]);

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), userNoCfg: await login(userNoCfg.email) };
  const up = { admin: await stepUp(s.admin), ownerA: await stepUp(s.ownerA) };
  const t0 = new Date(Date.now() - 1000);

  section('A security policy for business A, assigned to the whole customer');
  let r = await req('POST', '/security/policies', { s: up.ownerA, body: { name: POLICY_NAME, document: { schema: 1, settings: [{ control: UAC, value: 'required' }] }, reason: 'Every workstation keeps UAC on' } });
  const pol = r.data;
  check(r.status === 201 && pol?.id, 'owner A creates a policy requiring UAC', msg(r));
  r = await req('POST', `/security/policies/${pol.id}/assignments`, { s: up.ownerA, body: { scope: 'customer', customerId: A.id } });
  check(r.status === 201 || r.status === 200, 'assigned to customer A', msg(r));
  const lastDrift = async (ep) => (await prisma.securityPolicyDrift.findFirst({ where: { endpointId: ep.id, policyId: pol.id }, orderBy: { at: 'desc' } }))?.toState ?? null;
  const drifted = await waitFor(async () => {
    const st = await Promise.all([pc1, pc2, pc3, pc4].map(lastDrift));
    return st.every(Boolean) ? st : null;
  });
  check(J(drifted) === J(['not_compliant', 'compliant', 'unknown', 'not_compliant']), 'the score sweep records drift: pc1 and pc4 not compliant, pc2 compliant, pc3 unknown', J(drifted));
  check(!(await prisma.securityPolicyDrift.count({ where: { endpointId: pcB.id } })), 'business B\'s device is not reached by A\'s policy');

  section('Opt-in: drift on record, no monitor, no alert');
  await sleep(6000); // three monitoring sweeps, inventory cadence 1 s
  const driftAlerts = () => prisma.monitorAlert.findMany({ where: { kind: 'SECURITY_POLICY_DRIFT', customerId: { in: [A.id, B.id] } }, orderBy: { firstSeenAt: 'asc' } });
  check((await driftAlerts()).length === 0, 'no SECURITY_POLICY_DRIFT alert exists until someone adds the monitor');

  section('Configuring the monitor: monitoring:configure, audited');
  const ruleBody = { scope: 'business', businessId: A.id, key: 'policy-drift', kind: 'SECURITY_POLICY_DRIFT', name: 'Security policy drift', severity: 'WARNING', params: { hours: 0 } };
  r = await req('POST', '/monitoring/rules', { s: s.userNoCfg, body: ruleBody });
  check(r.status === 403, 'a Business User without monitoring:configure cannot add it (403)', msg(r));
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: { ...ruleBody, params: { hours: 500 } } });
  check(r.status === 400, 'a grace period over a week is refused (400)', msg(r));
  r = await req('GET', '/monitoring/rules?businessId=' + A.id, { s: s.ownerA });
  check(r.status === 200 && !r.data.recommended.some((x) => x.kind === 'SECURITY_POLICY_DRIFT'), 'it is not among the recommended monitors', msg(r));

  // A maintenance window on pc4 and a notification policy for business A, before the monitor goes on.
  r = await req('POST', '/monitoring/suppressions', { s: s.ownerA, body: { scope: 'endpoint', endpointId: pc4.id, reason: `Rebuild ${sfx}`, endsAt: new Date(Date.now() + 2 * HOUR).toISOString() } });
  check(r.status === 201 || r.status === 200, 'a maintenance window on pc4', msg(r));
  r = await req('PUT', '/email/settings', { s: up.admin, body: { enabled: true, host: '127.0.0.1', port: SINK_PORT, tlsMode: 'none', fromAddress: `alerts-${sfx}@example.test`, fromName: 'rem0te' } });
  check(r.status === 200, 'outbound mail goes to this test\'s loopback sink', msg(r));
  const noc = `noc-${sfx}@acme.example`;
  const recNoc = await prisma.emailRecipient.create({ data: { scopeKey: `b:${A.id}`, customerId: A.id, address: noc, verifiedAt: new Date(), addedById: ownerA.id } });
  r = await req('PUT', '/monitoring/notify-policy', { s: up.ownerA, body: { scope: 'business', businessId: A.id, levels: [{ afterMinutes: 0, minSeverity: 'INFO', destinations: [{ label: 'NOC', recipientId: recNoc.id }] }] } });
  check(r.status === 200, 'business A notifies its NOC address (a confirmed recipient)', msg(r));

  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: ruleBody });
  const rule = r.data;
  check(r.status === 201 && rule?.kind === 'SECURITY_POLICY_DRIFT' && J(rule.params) === J({ hours: 0, conflicts: true }), 'owner A adds the monitor (hours 0, conflicts on)', msg(r));
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: { ...ruleBody, key: 'policy-drift-slow', name: 'Policy drift (a day)', params: { hours: 24 } } });
  check(r.status === 201, 'and a second one with a 24-hour grace period', msg(r));
  const ruleAudit = await prisma.activityLog.findMany({ where: { action: 'MONITOR_RULE_CHANGED', createdAt: { gte: t0 }, customerId: A.id } });
  check(ruleAudit.length === 2 && ruleAudit.every((x) => x.metadata?.kind === 'SECURITY_POLICY_DRIFT'), 'both are audited (MONITOR_RULE_CHANGED)', J(ruleAudit.map((x) => x.metadata)));

  section('The sweep raises one alert per computer and policy');
  const raised = await waitFor(async () => { const a = await driftAlerts(); return a.length >= 2 ? a : null; }, 30_000);
  await sleep(4000);
  const alerts = await driftAlerts();
  const a1 = alerts.find((a) => a.endpointId === pc1.id);
  const a4 = alerts.find((a) => a.endpointId === pc4.id);
  check(raised && alerts.length === 2 && a1 && a4, 'two alerts: pc1 and pc4 (not compliant); none for pc2 (compliant), pc3 (unknown) or business B', J(alerts.map((a) => [a.endpointId, a.ruleKey, a.title])));
  check(a1?.dedupKey === `policy-drift:${pc1.id}:${pol.id}` && a1.ruleKey === 'policy-drift' && a1.state === 'OPEN', 'keyed by monitor, computer and policy', a1?.dedupKey);
  check(!alerts.some((a) => a.ruleKey === 'policy-drift-slow'), 'the 24-hour monitor raises nothing yet');
  check(a1?.title === `${pc1.name}: not compliant with a security policy` && a1.detail?.policyId === pol.id && a1.detail?.state === 'not_compliant'
    && !J(a1.detail).includes(POLICY_NAME) && !a1.title.includes(POLICY_NAME), 'the alert names the computer and the policy by id, never its name', J([a1?.title, a1?.detail]));
  check(a4?.suppressed === true, 'pc4\'s alert is raised but held by its maintenance window', J(a4));
  const m1 = await waitMail((m) => m.to.includes(noc) && m.subject.includes(pc1.name), 20_000);
  check(!!m1 && !m1.text.includes(POLICY_NAME), 'the NOC is mailed pc1\'s alert (notification policy)', m1?.subject);
  await sleep(4000);
  check(!mailTo(noc).some((m) => m.subject.includes(pc4.name)), 'nothing about pc4: the maintenance window held it');

  section('Who sees it: alertWhere');
  r = await req('GET', '/monitoring/alerts?kind=SECURITY_POLICY_DRIFT', { s: s.ownerA });
  check(r.status === 200 && r.data.alerts.length === 2, 'owner A sees both', msg(r));
  r = await req('GET', '/monitoring/alerts?kind=SECURITY_POLICY_DRIFT', { s: s.ownerB });
  check(r.status === 200 && r.data.alerts.length === 0, 'owner B sees none of business A\'s', msg(r));
  r = await req('GET', '/monitoring/alerts?kind=SECURITY_POLICY_DRIFT', { s: s.userNoCfg });
  check(r.status === 200 && r.data.alerts.length === 0, 'a Business User who can see only pc2 sees neither', msg(r));
  r = await req('GET', `/monitoring/alerts/${a1.id}`, { s: s.ownerB });
  check(r.status === 404, 'and another business\'s owner cannot open it (404)', msg(r));
  r = await req('GET', `/monitoring/alerts/${a1.id}`, { s: s.ownerA });
  const fresh = r.data?.questions?.find?.((q) => q.key === 'fresh') ?? null;
  check(r.status === 200 && fresh?.status === 'stored' && r.data?.freshness === 'stored', 'its evidence is stored history, never "fresh"', J([fresh, r.data?.freshness]));

  section('Stale evidence: unknown, the alert stays open and says so');
  const refresh = (ep) => prisma.endpointScoreDaily.deleteMany({ where: { endpointId: ep.id } });
  await prisma.endpointSecurityFinding.update({ where: { endpointId_controlId: { endpointId: pc1.id, controlId: UAC } }, data: { checkedAt: new Date(Date.now() - 20 * DAY) } });
  await refresh(pc1);
  check(await waitFor(async () => (await lastDrift(pc1)) === 'unknown'), 'pc1\'s drift is now unknown');
  const stillOpen = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: a1.id } }); return a?.title.includes('compliance unknown') ? a : null; }, 20_000);
  check(stillOpen?.state === 'OPEN' && stillOpen.title === `${pc1.name}: security policy compliance unknown` && stillOpen.detail?.state === 'unknown', 'the alert stays open (unknown is never compliant) and no longer claims non-compliance', J(stillOpen));
  check((await driftAlerts()).filter((a) => a.endpointId === pc1.id).length === 1, 'still one alert for pc1: unknown raised nothing new');

  section('A current pass: compliant, the alert clears');
  await prisma.endpointSecurityFinding.update({ where: { endpointId_controlId: { endpointId: pc1.id, controlId: UAC } }, data: { status: 'pass', fingerprint: fpOf(UAC, 'pass', 'x'), checkedAt: new Date(), statusSince: new Date() } });
  await refresh(pc1);
  check(await waitFor(async () => (await lastDrift(pc1)) === 'compliant'), 'pc1\'s drift is now compliant');
  const cleared = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: a1.id } }); return a?.state === 'RESOLVED' ? a : null; }, 20_000);
  check(cleared?.resolveNote === 'Cleared: the computer is compliant with the security policy again.' && cleared.resolvedById === null, 'resolved by the monitor, with its note', J(cleared));
  const resolvedMail = await waitMail((m) => m.to.includes(noc) && /Resolved/.test(m.subject) && m.subject.includes(pc1.name), 20_000);
  check(!!resolvedMail, 'the NOC is told it resolved', resolvedMail?.subject);

  section('Removing the monitor closes the rest');
  r = await req('DELETE', `/monitoring/rules/${rule.id}`, { s: s.ownerA });
  check(r.status === 200 || r.status === 204, 'owner A removes the monitor', msg(r));
  const closed4 = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: a4.id } }); return a?.state === 'RESOLVED' ? a : null; }, 20_000);
  check(/^Closed: the monitor no longer applies/.test(closed4?.resolveNote ?? ''), 'pc4\'s alert is closed: the monitor no longer applies', J(closed4));

  section('Exception reminders: held under a notifications pause, then sent once, to the right people');
  const ownerAddr = ownerA.email.toLowerCase(), adminAddr = admin.email.toLowerCase(), ownerBAddr = ownerB.email.toLowerCase(), ownerA2Addr = ownerA2.email.toLowerCase();
  await prisma.emailRecipient.createMany({
    data: [
      { scopeKey: `b:${A.id}`, customerId: A.id, address: ownerAddr, verifiedAt: new Date(), addedById: ownerA.id },
      { scopeKey: `b:${A.id}`, customerId: A.id, address: ownerA2Addr, verifiedAt: null, addedById: ownerA.id, tokenHash: randomBytes(32).toString('hex'), tokenExpiresAt: new Date(Date.now() + DAY) },
      { scopeKey: 'global', customerId: null, address: adminAddr, verifiedAt: new Date(), addedById: admin.id },
      { scopeKey: `b:${B.id}`, customerId: B.id, address: ownerBAddr, verifiedAt: new Date(), addedById: ownerB.id },
    ],
  });
  const before = sink.messages.length;
  const pauseA = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['notifications'], reason: `WA ${sfx}: incident`, setById: admin.id, setBy: 'msp' } });
  created.pauses.push(pauseA.id);
  const now = Date.now();
  const mkEx = (o) => prisma.securityException.create({ data: { id: randomBytes(16).toString('hex'), tenantId: tenant.id, reason: REASON, fingerprint: fpOf(UAC, 'fail', 'x'), createdById: ownerA.id, controlId: UAC, ...o } });
  const ex14 = await mkEx({ customerId: A.id, scopeKind: 'endpoint', endpointId: pc4.id, createdAt: new Date(now - 80 * DAY), expiresAt: new Date(now + 10 * DAY) });
  const exNew = await mkEx({ customerId: A.id, scopeKind: 'endpoint', endpointId: pc1.id, createdAt: new Date(now - HOUR), expiresAt: new Date(now + 2 * DAY) });
  const ex1 = await mkEx({ customerId: A.id, scopeKind: 'customer', createdAt: new Date(now - 5 * DAY), expiresAt: new Date(now + 20 * HOUR), controlId: 'win.smb1.client_disabled', fingerprint: fpOf('win.smb1.client_disabled', 'fail', 'x') });
  const exB = await mkEx({ customerId: B.id, scopeKind: 'endpoint', endpointId: pcB.id, createdAt: new Date(now - 30 * DAY), expiresAt: new Date(now + 2 * DAY), createdById: ownerB.id });
  const claims = (ex) => prisma.securityExceptionReminder.findMany({ where: { exceptionId: ex.id } });
  const bClaim = await waitFor(async () => { const c = await claims(exB); return c.length ? c : null; }, 30_000);
  check(bClaim?.length === 1 && bClaim[0].days === 3 && bClaim[0].recipients === 2, 'business B (not paused): its exception gets the 3-day reminder, the smallest threshold crossed, for two recipients', J(bClaim));
  const bMail = await waitMail((m) => m.to.includes(ownerBAddr), 20_000);
  check(!!bMail && bMail.text.includes(exB.id) && bMail.text.includes(UAC) && /expires in 3 days or less/.test(bMail.subject), 'B\'s owner is mailed: the exception id, the control, the threshold', bMail?.text);
  await sleep(11_000); // two more score sweeps under the pause
  check((await claims(ex14)).length === 0 && (await claims(ex1)).length === 0, 'business A is paused: nothing claimed', J([await claims(ex14), await claims(ex1)]));
  check(!sink.messages.slice(before).some((m) => m.to.includes(ownerAddr) || (m.to.includes(adminAddr) && (m.text.includes(ex14.id) || m.text.includes(ex1.id)))), 'and nothing sent about A\'s exceptions');

  await prisma.containmentPause.update({ where: { id: pauseA.id }, data: { clearedAt: new Date(), clearedById: admin.id, clearReason: 'over' } });
  const c14 = await waitFor(async () => { const c = await claims(ex14); return c.length ? c : null; }, 30_000);
  const c1 = await waitFor(async () => { const c = await claims(ex1); return c.length ? c : null; }, 30_000);
  check(c14?.length === 1 && c14[0].days === 14 && c1?.length === 1 && c1[0].days === 1, 'lifted: the 14-day reminder for one, the 1-day reminder for the other', J([c14, c1]));
  check((await claims(exNew)).length === 0, 'an exception granted for two days gets no 3-day reminder (a threshold it never lived past)');
  await waitFor(async () => mailTo(ownerAddr).length >= 2 && sink.messages.filter((m) => m.to.includes(adminAddr) && (m.text.includes(ex14.id) || m.text.includes(ex1.id))).length >= 2, 20_000);
  const toOwner = mailTo(ownerAddr), toAdmin = mailTo(adminAddr);
  check(toOwner.length === 2 && toOwner.some((m) => m.text.includes(ex14.id)) && toOwner.some((m) => m.text.includes(ex1.id)), 'owner A (confirmed, own business list) gets both', J(toOwner.map((m) => m.subject)));
  check(toAdmin.length === 3, 'the Platform Admin (confirmed, global list) gets all three, B\'s included', J(toAdmin.map((m) => m.subject)));
  check(mailTo(ownerA2Addr).length === 0, 'the second owner, whose address is not confirmed, gets nothing');
  check(!mailTo(noc).some((m) => /security exception/.test(m.subject)), 'the NOC address (confirmed, but not an owner) gets no reminder');
  check(!mailTo(ownerBAddr).some((m) => m.text.includes(ex14.id) || m.text.includes(ex1.id)), 'B\'s owner gets nothing of A\'s');
  check(!sink.messages.some((m) => m.text.includes(REASON) || m.subject.includes(REASON)), 'no mail carries the reason');
  const rem = await prisma.activityLog.findMany({ where: { action: 'SECURITY_EXCEPTION_REMINDED', createdAt: { gte: t0 }, customerId: { in: [A.id, B.id] } } });
  check(rem.length === 3 && rem.every((x) => x.metadata?.exceptionId && x.metadata?.controlId && x.metadata?.expiresAt && [14, 3, 1].includes(x.metadata?.days) && !J(x.metadata).includes(REASON) && !('reason' in x.metadata)),
    'each claim is audited (SECURITY_EXCEPTION_REMINDED): ids, the control, the expiry, the threshold; never the reason', J(rem.map((x) => x.metadata)));
  const count = sink.messages.length;
  await sleep(11_000);
  check((await prisma.securityExceptionReminder.count({ where: { exceptionId: { in: [ex14.id, ex1.id, exB.id, exNew.id] } } })) === 3 && sink.messages.length === count, 'two more sweeps: no second claim and no second mail');

  section('The database keeps the claims honest');
  let x = await refused(() => prisma.securityExceptionReminder.update({ where: { id: c14[0].id }, data: { days: 3 } }), /never edited/);
  check(x === true, 'a claim cannot be edited', String(x));
  x = await refused(() => prisma.securityExceptionReminder.create({ data: { id: randomBytes(16).toString('hex'), exceptionId: ex14.id, tenantId: tenant.id, customerId: A.id, days: 14, recipients: 0 } }), /Unique|unique/);
  check(x === true, 'a threshold cannot be claimed twice', String(x));
  x = await refused(() => prisma.securityExceptionReminder.create({ data: { id: randomBytes(16).toString('hex'), exceptionId: ex14.id, tenantId: tenant.id, customerId: A.id, days: 7, recipients: 0 } }), /SecurityExceptionReminder_days|check constraint/i);
  check(x === true, 'a threshold outside 14, 3 and 1 is refused', String(x));
  x = await refused(() => prisma.securityExceptionReminder.create({ data: { id: randomBytes(16).toString('hex'), exceptionId: ex14.id, tenantId: tenant.id, customerId: B.id, days: 3, recipients: 0 } }), /not an open exception/);
  check(x === true, 'a claim in another business is refused', String(x));
  // exNew was on pc1, whose UAC now passes: the score sweep has already ended it (evidence_changed). End it here if it has not.
  await prisma.securityException.updateMany({ where: { id: exNew.id, endedAt: null }, data: { endedAt: new Date(), endReason: 'expired' } });
  x = await refused(() => prisma.securityExceptionReminder.create({ data: { id: randomBytes(16).toString('hex'), exceptionId: exNew.id, tenantId: tenant.id, customerId: A.id, days: 1, recipients: 0 } }), /not an open exception/);
  check(x === true, 'a claim for an ended exception is refused', String(x));
  x = await refused(() => prisma.securityException.update({ where: { id: ex14.id }, data: { reason: 'edited' } }), /only ended, never edited/);
  check(x === true, 'and the exception itself is still never edited (0115 unchanged)', String(x));
}

async function cleanup() {
  await stopApi();
  server.close();
  try {
    const ids = created.businesses;
    const eps = created.endpoints;
    const alerts = (await prisma.monitorAlert.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((a) => a.id);
    await prisma.monitorAlertEvent.deleteMany({ where: { alertId: { in: alerts } } });
    await prisma.monitorAlert.deleteMany({ where: { id: { in: alerts } } });
    await prisma.endpointMonitorState.deleteMany({ where: { endpointId: { in: eps } } }).catch(() => undefined);
    await prisma.monitorRule.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.monitorSuppression.deleteMany({ where: { customerId: { in: ids } } }).catch(() => undefined);
    await prisma.securityPolicyDrift.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.containmentPause.deleteMany({ where: { id: { in: created.pauses } } }).catch(() => undefined);
    await prisma.emailRecipient.deleteMany({ where: { OR: [{ customerId: { in: ids } }, { address: { endsWith: `-${sfx}@test.invalid` } }] } });
    await prisma.smtpSettings.deleteMany({});
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } }).catch((e) => console.error('endpoints:', e.message.slice(0, 300)));
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } }).catch((e) => console.error('businesses:', e.message.slice(0, 300)));
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('users:', e.message.slice(0, 300)));
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    const logs = api?.log ?? '';
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); console.log(`\n── API output (last 6000 characters)\n${logs.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
