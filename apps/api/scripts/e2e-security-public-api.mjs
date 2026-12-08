#!/usr/bin/env node
/**
 * End-to-end proof of 0.130 (in.security-api, §122): the security read API
 * for PSA tools under /api/v1/pub/v1/security.
 *
 *   - a key without security:read is refused on all ten routes, with the
 *     public API's documented 401 ("Missing required scopes"), and keys are
 *     never widened: an existing key keeps exactly its scopes;
 *   - another business's device is a 404, and its findings, scores,
 *     exceptions and policies never appear in a list;
 *   - paging by cursor reaches every finding, device score, history day and
 *     exception exactly once, in order, at several page sizes; a cursor is
 *     refused on another route or with other filters; a limit over the cap
 *     is the cap;
 *   - updatedSince selects what changed since, strictly parsed;
 *   - stale and unknown never read as pass: a stale stored pass is unknown,
 *     stale and not passing, a device without a snapshot is no_snapshot and
 *     stale with no number, Not enough evidence has no number, a stale scan's
 *     CVEs are unconfirmed, never exposure; an excepted failure is excepted
 *     and never passing; compliance is unknown, never compliant, on a stale
 *     pass;
 *   - no response carries a fingerprint, a basis, an exception's or a policy
 *     revision's reason, or who created anything;
 *   - every route is throttled per key: two keys from one address count
 *     apart, and one key over the burst is refused while another is not;
 *   - there is no write route: a POST, PUT or DELETE is a 404;
 *   - nothing is audited for a read, as for every public read.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-security-public-api.mjs
 *
 * Port 4231 (4232–4233 reserved for this suite). INTEGRATION, not Windows:
 * findings, daily scores, scans, exceptions and policies are written to the
 * database the way their services write them. Past days' score rows are
 * seeded with 0114's today-only trigger disabled for the insert (a scratch
 * database only). It removes everything it created when it finishes.
 */
import { PrismaClient } from '@prisma/client';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_PUBLIC_API_PORT ?? 4231);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(join(dist, 'security-center', 'controls.js'));
const P = require(join(dist, 'security-center', 'policies.js'));
const S = require(join(dist, 'security-center', 'scores.js'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const HOUR = 3_600_000, DAY = 24 * HOUR;
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x);

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// RFC 5737 documentation addresses; each request a fresh one unless the test needs one address.
let ipN = 0;
const blk = randomBytes(1)[0] % 200;
const freshIp = () => `203.0.113.${((blk + ipN++) % 250) + 1}`;

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off',
  RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AUDIT_SEALER: 'off',
  ACTION_RETRY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', AUTOMATION_SWEEP: 'off', WARRANTY_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  SSO_SESSION_SWEEP: 'off', STALE_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: join(here, '.no-geoip.mmdb'),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: resolve(here, '..', '..', '..', 'version.json'),
};
delete env.APPROVAL_SIGNER_INTERNAL_URL;
let api = null;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function call(method, p, key, ip = freshIp()) {
  // Paced under the per-key burst (20 a second on a route): this suite walks pages quickly.
  await sleep(60);
  const h = { 'x-forwarded-for': ip };
  if (key) h.authorization = `Bearer ${key}`;
  const r = await fetch(`${API}/pub/v1${p}`, { method, headers: h });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, h: r.headers };
}
const get = (p, key, ip) => call('GET', p, key, ip);
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const code = (r) => r.body?.code;
/** Every item of a route, page by page; the pages' sizes; and anything refused on the way. */
async function walk(path, key, limit) {
  const sep = path.includes('?') ? '&' : '?';
  const items = []; const sizes = []; let cursor = null;
  for (let i = 0; i < 200; i++) {
    const r = await get(`${path}${sep}limit=${limit}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`, key);
    if (r.status !== 200) return { items, sizes, error: msg(r) };
    items.push(...r.data.items); sizes.push(r.data.items.length);
    cursor = r.data.nextCursor;
    if (!cursor) break;
  }
  return { items, sizes, error: null };
}

const created = { businesses: [], users: [], endpoints: [], policies: [] };

async function seedPast(rows) {
  await prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe('ALTER TABLE "EndpointScoreDaily" DISABLE TRIGGER endpoint_score_daily_today_only');
    for (const r of rows) await tx.endpointScoreDaily.create({ data: r });
    await tx.$executeRawUnsafe('ALTER TABLE "EndpointScoreDaily" ENABLE TRIGGER endpoint_score_daily_today_only');
  });
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const feeds = await prisma.vulnFeedSetting.findMany();
  if (feeds.some((f) => f.enabled)) throw new Error('a vulnerability feed is on in this database; this suite expects both off');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;

  section('Fixtures (synthetic): two businesses, their owners, devices, findings, scores, scans, an exception, policies and API keys');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SPA Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SPA Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const mkOwner = async (tag, b) => {
    const u = await prisma.user.create({ data: { email: `spa-${tag}-${sfx}@test.invalid`, passwordHash: 'x', firstName: 'SPA', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: roleOwner.id, capabilities: [] } });
    return u;
  };
  const ownerA = await mkOwner('owner-a', A), ownerB = await mkOwner('owner-b', B);
  const mkKey = async (b, owner, name, scopes) => {
    const raw = `rk_${randomBytes(24).toString('hex')}`;
    const row = await prisma.apiKey.create({ data: {
      tenantId: tenant.id, customerId: b.id, createdById: owner.id, name: `spa ${name} ${sfx}`,
      keyHash: createHash('sha256').update(raw).digest('hex'), keyPrefix: raw.slice(0, 12), scopes,
    } });
    return { raw, id: row.id };
  };
  const SEC = await mkKey(A, ownerA, 'sec', ['security:read']);
  const SEC2 = await mkKey(A, ownerA, 'sec-2', ['security:read']);
  const SEC3 = await mkKey(A, ownerA, 'sec-3', ['security:read']);
  const NOSEC = await mkKey(A, ownerA, 'no-sec', ['companies:read', 'users:read', 'computers:read', 'enrollment:write', 'audit:read']);
  const SECB = await mkKey(B, ownerB, 'sec-b', ['security:read']);

  const upd = (cves, kb) => ({ title: `Cumulative update ${kb}`, kb, severity: 'Critical', sizeBytes: 1000, cves });
  const mkEp = async (hostname, { customer = A, platform = 'Windows 11 Pro', scan } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    if (scan) await prisma.endpointInventory.create({ data: { endpointId: e.id, pendingUpdates: scan.updates, pendingUpdateCount: scan.updates.length, updatesCheckedAt: scan.at } });
    return e;
  };
  const CVE1 = 'CVE-2031-10001', CVE2 = 'CVE-2031-10002', CVE3 = 'CVE-2031-10003';
  const pc1 = await mkEp(`SPA-PC1-${sfx}`, { scan: { at: new Date(Date.now() - HOUR), updates: [upd([CVE1, CVE2], 'KB5090001')] } });
  const pc2 = await mkEp(`SPA-PC2-${sfx}`, { scan: { at: new Date(Date.now() - 40 * HOUR), updates: [upd([CVE3], 'KB5090003')] } });
  const pc3 = await mkEp(`SPA-PC3-${sfx}`);
  const pc4 = await mkEp(`SPA-PC4-${sfx}`, { scan: { at: new Date(Date.now() - HOUR), updates: [upd([CVE1], 'KB5090001')] } });
  const pc5 = await mkEp(`SPA-PC5-${sfx}`, { scan: { at: new Date(Date.now() - HOUR), updates: [] } });
  const pcB = await mkEp(`SPA-PCB-${sfx}`, { customer: B, scan: { at: new Date(Date.now() - HOUR), updates: [upd([CVE1], 'KB5090001')] } });
  const mineA = [pc1, pc2, pc3, pc4, pc5];

  const WIN = K.CONTROLS.filter((c) => c.platform === 'windows');
  const CTL = P.settableControls().find((c) => c.platform === 'windows' && !c.critical).id;
  const EXC = WIN.find((c) => !c.critical && c.id !== CTL).id;
  const UNK = WIN.find((c) => c.id !== CTL && c.id !== EXC).id;
  const fp = {};
  /** One device's findings for every Windows control, as SecurityFindingsService writes them. */
  const findings = async (ep, statusOf, assessedAgo) => {
    await prisma.endpointSecurityFinding.createMany({
      data: WIN.map((c) => {
        const [st, age] = statusOf(c);
        const at = new Date(Date.now() - age);
        const f = randomBytes(32).toString('hex');
        fp[`${ep.id}|${c.id}`] = f;
        return {
          endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity, status: st,
          evidence: `fixture ${c.id}`, basis: { secret: `basis-${sfx}` }, fingerprint: f, method: c.method, checkedAt: at, statusSince: at,
          assessedAt: new Date(Date.now() - assessedAgo),
        };
      }),
    });
  };
  const fresh = HOUR;
  await findings(pc1, (c) => [c.id === EXC ? 'fail' : 'pass', fresh], 3 * DAY);
  // pc2: a stored pass on CTL from ten days ago (stale), and an unknown.
  await findings(pc2, (c) => (c.id === CTL ? ['pass', 10 * DAY] : c.id === UNK ? ['unknown', fresh] : ['pass', fresh]), 3 * DAY);
  await findings(pc3, (c) => [c.id === CTL ? 'fail' : 'pass', fresh], 3 * DAY);
  await findings(pc4, () => ['pass', fresh], 3 * DAY);
  await findings(pc5, () => ['pass', fresh], 0);
  await findings(pcB, () => ['fail', fresh], 0);
  const N = WIN.length;

  const exc = await prisma.securityException.create({ data: {
    id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: A.id, controlId: EXC, scopeKind: 'endpoint', endpointId: pc1.id,
    fingerprint: fp[`${pc1.id}|${EXC}`], reason: `secret reason ${sfx}`, createdById: ownerA.id, expiresAt: new Date(Date.now() + 30 * DAY),
  } });
  const excB = await prisma.securityException.create({ data: {
    id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: B.id, controlId: EXC, scopeKind: 'endpoint', endpointId: pcB.id,
    fingerprint: fp[`${pcB.id}|${EXC}`], reason: `b reason ${sfx}`, createdById: ownerB.id, expiresAt: new Date(Date.now() + 30 * DAY),
  } });

  const today = S.utcDay(Date.now());
  const bandOf = (s) => (s === null ? null : S.bandOf(s));
  const daily = (ep, day, p, h) => ({
    endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, day: new Date(day), scoresVersion: S.SCORES_VERSION,
    postureScore: p.score, postureBand: bandOf(p.score), postureCoverage: p.coverage, postureConfidence: p.score === null ? 'low' : 'high',
    healthScore: h.score, healthBand: bandOf(h.score), healthCoverage: h.coverage, healthConfidence: h.score === null ? 'low' : 'high',
    computedAt: new Date(Math.min(day + HOUR, Date.now())),
  });
  await prisma.endpointScoreDaily.createMany({ data: [
    daily(pc1, today, { score: 90, coverage: 0.9 }, { score: 100, coverage: 0.85 }),
    daily(pc2, today, { score: null, coverage: 0.3 }, { score: null, coverage: 0.4 }),
    daily(pc4, today, { score: 70, coverage: 0.8 }, { score: 60, coverage: 0.7 }),
    daily(pc5, today, { score: 80, coverage: 0.9 }, { score: 80, coverage: 0.9 }),
    daily(pcB, today, { score: 40, coverage: 0.9 }, { score: 90, coverage: 0.9 }),
  ] });
  // pc1's history: today, yesterday, five and twelve days ago. pc3: only a row from four days ago (no recent snapshot).
  await seedPast([
    daily(pc1, today - DAY, { score: 80, coverage: 0.9 }, { score: 90, coverage: 0.9 }),
    daily(pc1, today - 5 * DAY, { score: null, coverage: 0.2 }, { score: 50, coverage: 0.6 }),
    daily(pc1, today - 12 * DAY, { score: 55, coverage: 0.51 }, { score: 77, coverage: 0.6 }),
    daily(pc3, today - 4 * DAY, { score: 20, coverage: 0.9 }, { score: 20, coverage: 0.9 }),
  ]);

  const mkPolicy = async (b, owner, name, settings, assign) => {
    const doc = P.parseRevision({ schema: 1, settings }).doc;
    const id = randomBytes(16).toString('hex');
    await prisma.securityPolicy.create({ data: { id, tenantId: tenant.id, customerId: b.id, name, mode: 'audit', createdById: owner.id } });
    await prisma.securityPolicyRevision.create({ data: { id: randomBytes(16).toString('hex'), policyId: id, number: 1, document: doc, digest: P.digestOf(doc), reason: `secret policy reason ${sfx}`, createdById: owner.id } });
    if (assign) await prisma.securityPolicyAssignment.create({ data: { id: randomBytes(16).toString('hex'), policyId: id, tenantId: tenant.id, customerId: b.id, scopeKind: 'customer', createdById: owner.id, startedAt: new Date() } }); // 0.142 (0131): an unscheduled assignment started when it was added
    created.policies.push(id);
    return id;
  };
  const polA = await mkPolicy(A, ownerA, `SPA Baseline ${sfx}`, [{ control: CTL, value: 'required' }], true);
  const polB = await mkPolicy(B, ownerB, `SPA Other ${sfx}`, [{ control: CTL, value: 'required' }], true);
  check(true, `customer A ${A.id} (five devices, ${N} findings each), customer B ${B.id}; keys sec, sec-2, sec-3, no-sec (A) and sec-b (B)`);

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const auditBefore = await prisma.activityLog.count({ where: { customerId: { in: [A.id, B.id] } } });

  const ROUTES = [
    '/security/findings', `/security/devices/${pc1.id}/findings`, '/security/scores', `/security/devices/${pc1.id}/scores`, '/security/customers',
    '/security/exceptions', '/security/vulnerabilities', '/security/vulnerabilities/devices', '/security/policies', '/security/compliance',
  ];

  section('security:read is required on every route; keys are never widened');
  {
    const rs = [];
    for (const p of ROUTES) rs.push(await get(p, NOSEC.raw));
    check(rs.every((r) => r.status === 401 && /Missing required scopes: security:read/.test(r.body?.message ?? '')),
      'a key with every other scope: the documented 401 "Missing required scopes: security:read" on all ten routes', rs.map(msg).join(' | '));
    const ok = [];
    for (const p of ROUTES) ok.push(await get(p, SEC.raw));
    check(ok.every((r) => r.status === 200 && Array.isArray(r.data?.items)), 'a key with security:read: 200 and a page on all ten', ok.filter((r) => r.status !== 200).map(msg).join(' | '));
    const keyRow = await prisma.apiKey.findUnique({ where: { id: NOSEC.id } });
    check(!keyRow.scopes.includes('security:read') && keyRow.scopes.length === 5, 'the key without it still has exactly its five scopes', J(keyRow.scopes));
    const r = await get('/security/findings', undefined);
    check(r.status === 401, 'no key: 401', msg(r));
  }

  section('Scope: the key\'s business only; another business\'s device is a 404');
  {
    for (const p of [`/security/devices/${pcB.id}/findings`, `/security/devices/${pcB.id}/scores`, `/security/findings?deviceId=${pcB.id}`,
      `/security/scores?deviceId=${pcB.id}`, `/security/exceptions?deviceId=${pcB.id}`, `/security/vulnerabilities/devices?deviceId=${pcB.id}`,
      `/security/compliance?deviceId=${pcB.id}`, '/security/devices/no-such-device/findings']) {
      const r = await get(p, SEC.raw);
      check(r.status === 404, `${p.replace(pcB.id, '<B device>')}: 404`, msg(r));
    }
    let r = await get(`/security/findings?customerId=${B.id}`, SEC.raw);
    check(r.status === 400 && code(r) === 'UNKNOWN_PARAMETER', 'naming a customer is not a parameter: 400 UNKNOWN_PARAMETER, never another business', msg(r));
    const all = await walk('/security/findings', SEC.raw, 200);
    check(!all.error && all.items.every((f) => f.customerId === A.id) && !all.items.some((f) => f.device.id === pcB.id), 'key A\'s findings are A\'s only', all.error ?? '');
    r = await get('/security/findings?limit=200', SECB.raw);
    check(r.status === 200 && r.data.items.length === N && r.data.items.every((f) => f.device.id === pcB.id), 'key B sees only B\'s device', msg(r));
    r = await get('/security/exceptions?state=all&limit=200', SEC.raw);
    check(r.status === 200 && r.data.items.some((e) => e.id === exc.id) && !r.data.items.some((e) => e.id === excB.id), 'exceptions: A\'s, never B\'s', msg(r));
    r = await get('/security/policies?limit=200', SEC.raw);
    check(r.status === 200 && r.data.items.some((p) => p.id === polA) && !r.data.items.some((p) => p.id === polB), 'policies: A\'s (and any global ones), never B\'s', msg(r));
    r = await get('/security/customers', SEC.raw);
    check(r.status === 200 && r.data.items.length === 1 && r.data.items[0].customer.id === A.id, 'customer roll-ups: exactly A', msg(r));
    r = await get('/security/scores?limit=200', SEC.raw);
    check(r.status === 200 && r.data.items.length === 5 && r.data.items.every((x) => mineA.some((e) => e.id === x.device.id)), 'scores: A\'s five devices', msg(r));
  }

  section('Paging: every record exactly once, in a stable order');
  {
    const want = (await prisma.endpointSecurityFinding.findMany({ where: { endpointId: { in: mineA.map((e) => e.id) } }, select: { id: true } })).map((x) => x.id).sort();
    for (const limit of [7, 50, 200]) {
      const w = await walk('/security/findings', SEC.raw, limit);
      const ids = w.items.map((f) => f.id);
      check(!w.error && ids.length === want.length && new Set(ids).size === ids.length && J([...ids].sort()) === J(want),
        `findings, limit ${limit}: ${w.sizes.length} page(s), all ${want.length} once`, w.error ?? `${ids.length} items, ${new Set(ids).size} distinct`);
      check(w.sizes.slice(0, -1).every((n) => n === limit), `  every page but the last is full (${limit})`, J(w.sizes));
    }
    const ordered = await walk('/security/findings', SEC.raw, 13);
    const ids = ordered.items.map((f) => f.id);
    const again = await walk('/security/findings', SEC.raw, 13);
    check(J(ids) === J(again.items.map((f) => f.id)), 'the order is stable: two walks give the same sequence');
    const dev = await walk(`/security/devices/${pc2.id}/findings`, SEC.raw, 4);
    check(!dev.error && dev.items.length === N && new Set(dev.items.map((f) => f.id)).size === N && dev.items.every((f) => f.device.id === pc2.id), `one device's findings, limit 4: all ${N} once`, dev.error ?? '');
    const sc = await walk('/security/scores', SEC.raw, 2);
    check(!sc.error && J(sc.items.map((x) => x.device.id).sort()) === J(mineA.map((e) => e.id).sort()) && J(sc.sizes) === J([2, 2, 1]), 'device scores, limit 2: five devices once, pages 2, 2, 1', sc.error ?? J(sc.sizes));
    const hist = await walk(`/security/devices/${pc1.id}/scores`, SEC.raw, 1);
    const days = hist.items.map((x) => x.day);
    const dayOf = (k) => new Date(today - k * DAY).toISOString().slice(0, 10);
    check(!hist.error && J(days) === J([dayOf(0), dayOf(1), dayOf(5), dayOf(12)]), 'score history, limit 1: four days, newest first, each once', hist.error ?? J(days));
    const vd = await walk('/security/vulnerabilities/devices', SEC.raw, 2);
    check(!vd.error && vd.items.length === 5 && new Set(vd.items.map((x) => x.device.id)).size === 5, 'vulnerable devices, limit 2: five devices once', vd.error ?? '');
    const cves = await walk('/security/vulnerabilities', SEC.raw, 1);
    check(!cves.error && J(cves.items.map((x) => x.cve)) === J([CVE1, CVE2, CVE3]), 'CVEs, limit 1: three, by CVE id, each once', cves.error ?? J(cves.items.map((x) => x.cve)));
    const comp = await walk('/security/compliance', SEC.raw, 2);
    check(!comp.error && comp.items.length === 5 && new Set(comp.items.map((x) => x.device.id)).size === 5, 'compliance, limit 2: five devices once', comp.error ?? '');
    let r = await get('/security/findings?limit=100000', SEC.raw);
    check(r.status === 200 && r.data.limit === 200, 'a limit over the cap is the cap (200)', `limit ${r.data?.limit}`);
    r = await get('/security/compliance?limit=999', SEC.raw);
    check(r.status === 200 && r.data.limit === 50, 'compliance is capped at 50', `limit ${r.data?.limit}`);
    for (const bad of ['0', '-1', 'ten', '2.5']) {
      r = await get(`/security/findings?limit=${bad}`, SEC.raw);
      check(r.status === 400 && code(r) === 'BAD_LIMIT', `limit=${bad}: 400 BAD_LIMIT`, msg(r));
    }
    const first = await get('/security/findings?status=pass&limit=3', SEC.raw);
    r = await get(`/security/findings?status=fail&limit=3&cursor=${encodeURIComponent(first.data.nextCursor)}`, SEC.raw);
    check(r.status === 400 && code(r) === 'BAD_CURSOR', 'a cursor reused with other filters: 400 BAD_CURSOR, never a page of the new question', msg(r));
    r = await get(`/security/scores?cursor=${encodeURIComponent(first.data.nextCursor)}`, SEC.raw);
    check(r.status === 400 && code(r) === 'BAD_CURSOR', 'a findings cursor on the scores route: 400 BAD_CURSOR', msg(r));
    r = await get('/security/findings?cursor=not-a-cursor', SEC.raw);
    check(r.status === 400 && code(r) === 'BAD_CURSOR', 'a made-up cursor: 400', msg(r));
    r = await get('/security/findings?page=2', SEC.raw);
    check(r.status === 400 && code(r) === 'UNKNOWN_PARAMETER', 'page numbers are not taken: 400 UNKNOWN_PARAMETER', msg(r));
    r = await get('/security/findings?status=fail&status=pass', SEC.raw);
    check(r.status === 400, 'a repeated parameter: 400, never its first value', msg(r));
  }

  section('updatedSince: what changed since, strictly parsed');
  {
    const since = new Date(Date.now() - DAY).toISOString();
    let w = await walk(`/security/findings?updatedSince=${encodeURIComponent(since)}`, SEC.raw, 50);
    check(!w.error && w.items.length === N && w.items.every((f) => f.device.id === pc5.id && Date.parse(f.updatedAt) >= Date.parse(since)),
      `findings assessed in the last day: pc5's ${N}, not the four devices assessed three days ago`, w.error ?? `${w.items.length}`);
    w = await walk(`/security/findings?updatedSince=${encodeURIComponent(new Date(Date.now() - 4 * DAY).toISOString())}`, SEC.raw, 200);
    check(!w.error && w.items.length === 5 * N, 'four days back: all five devices', `${w.items.length}`);
    const offset = new Date(Date.now() - DAY + 2 * HOUR).toISOString().replace('Z', '+02:00').replace(/\.\d+/, '');
    const r0 = await get(`/security/findings?limit=200&updatedSince=${encodeURIComponent(offset)}`, SEC.raw);
    check(r0.status === 200 && r0.data.items.length === N, 'an offset names the same instant (+02:00)', msg(r0));
    let r = await get(`/security/devices/${pc1.id}/scores?updatedSince=${encodeURIComponent(new Date(today - 2 * DAY).toISOString())}`, SEC.raw);
    check(r.status === 200 && r.data.items.length === 2, 'score history computed in the last two days: two rows', msg(r));
    r = await get(`/security/exceptions?updatedSince=${encodeURIComponent(new Date(Date.now() + HOUR).toISOString())}`, SEC.raw);
    check(r.status === 200 && r.data.items.length === 0, 'exceptions since an hour from now: none', msg(r));
    r = await get(`/security/exceptions?updatedSince=${encodeURIComponent(new Date(Date.now() - HOUR).toISOString())}`, SEC.raw);
    check(r.status === 200 && r.data.items.length === 1 && r.data.items[0].id === exc.id, 'exceptions granted in the last hour: the one', msg(r));
    r = await get(`/security/policies?updatedSince=${encodeURIComponent(new Date(Date.now() - HOUR).toISOString())}`, SEC.raw);
    check(r.status === 200 && r.data.items.some((p) => p.id === polA), 'policies changed in the last hour include A\'s', msg(r));
    r = await get(`/security/vulnerabilities/devices?updatedSince=${encodeURIComponent(new Date(Date.now() - 2 * HOUR).toISOString())}`, SEC.raw);
    check(r.status === 200 && J(r.data.items.map((x) => x.device.id).sort()) === J([pc1.id, pc4.id, pc5.id].sort()), 'devices scanned in the last two hours: pc1, pc4 and pc5', msg(r));
    check(typeof r.data.asOf === 'string' && Math.abs(Date.parse(r.data.asOf) - Date.now()) < 60_000, 'each page says when it was read (asOf)', r.data.asOf);
    for (const bad of ['2026-12-01', '2026-02-30T00:00:00Z', 'yesterday', '1733011200000', '2026-12-01T00:00:00']) {
      r = await get(`/security/findings?updatedSince=${encodeURIComponent(bad)}`, SEC.raw);
      check(r.status === 400 && code(r) === 'BAD_UPDATED_SINCE', `updatedSince=${bad}: 400`, msg(r));
    }
  }

  section('Stale, unknown and excepted never read as pass');
  {
    const w = await walk(`/security/devices/${pc2.id}/findings`, SEC.raw, 200);
    const stale = w.items.find((f) => f.controlId === CTL), unk = w.items.find((f) => f.controlId === UNK);
    check(stale && stale.stale === true && stale.status === 'unknown' && stale.storedStatus === 'pass' && stale.unknown === true && stale.passing === false && Date.parse(stale.staleAt) < Date.now(),
      'a stored pass from ten days ago: stale, status unknown, stored pass kept apart, not passing', J(stale));
    check(unk && unk.status === 'unknown' && unk.unknown && !unk.stale && unk.passing === false, 'an unknown finding: unknown, not passing', J(unk));
    check(w.items.filter((f) => f.passing).every((f) => f.status === 'pass' && !f.stale && !f.excepted), 'passing only where fresh and pass');
    let r = await get('/security/findings?status=pass&limit=200', SEC.raw);
    check(r.status === 200 && !r.data.items.some((f) => f.device.id === pc2.id && f.controlId === CTL) && r.data.items.every((f) => f.passing), 'status=pass leaves the stale pass out', `${r.data?.items?.length}`);
    r = await get('/security/findings?status=stale', SEC.raw);
    check(r.status === 200 && r.data.items.length === 1 && r.data.items[0].controlId === CTL && r.data.items[0].device.id === pc2.id, 'status=stale: exactly the stale one', msg(r));
    const p1 = await walk(`/security/devices/${pc1.id}/findings`, SEC.raw, 200);
    const ex = p1.items.find((f) => f.controlId === EXC);
    check(ex && ex.status === 'fail' && ex.excepted === true && ex.passing === false && ex.exception?.id === exc.id && ex.exception.scopeKind === 'endpoint',
      'an excepted failure: still fail, excepted, never passing, with its exception\'s id, scope and expiry', J(ex));
    r = await get('/security/findings?status=excepted', SEC.raw);
    check(r.status === 200 && r.data.items.length === 1 && r.data.items[0].id === ex.id, 'status=excepted: exactly it', msg(r));
    r = await get('/security/findings?status=fail&limit=200', SEC.raw);
    check(r.status === 200 && r.data.items.some((f) => f.id === ex.id) && r.data.items.every((f) => !f.passing), 'status=fail includes the excepted failure (it is still a failure)', msg(r));
    r = await get('/security/scores?limit=200', SEC.raw);
    const by = Object.fromEntries((r.data?.items ?? []).map((x) => [x.device.id, x]));
    check(by[pc3.id]?.posture.state === 'no_snapshot' && by[pc3.id].posture.stale === true && by[pc3.id].posture.score === null && by[pc3.id].posture.enoughEvidence === false,
      'a device whose only row is four days old: no_snapshot, stale, no number (its old 20 is not current)', J(by[pc3.id]));
    check(by[pc2.id]?.posture.state === 'not_enough_evidence' && by[pc2.id].posture.score === null && by[pc2.id].posture.stale === false,
      'under 50% coverage: not_enough_evidence, no number', J(by[pc2.id]));
    check(by[pc1.id]?.posture.state === 'scored' && by[pc1.id].posture.score === 90 && by[pc1.id].health.score === 100, 'a scored device: its number', J(by[pc1.id]));
    r = await get(`/security/devices/${pc1.id}/scores`, SEC.raw);
    const five = r.data?.items?.find((x) => x.day === new Date(today - 5 * DAY).toISOString().slice(0, 10));
    check(five && five.posture.state === 'not_enough_evidence' && five.posture.score === null && five.health.score === 50, 'a history day without a posture number says so', J(five));
    r = await get('/security/vulnerabilities/devices?limit=200', SEC.raw);
    const vb = Object.fromEntries((r.data?.items ?? []).map((x) => [x.device.id, x]));
    check(vb[pc2.id]?.state === 'unknown' && vb[pc2.id].unknown && vb[pc2.id].reason === 'stale_scan' && vb[pc2.id].cves.length === 0 && J(vb[pc2.id].unconfirmedCves) === J([CVE3]),
      'a stale scan: unknown, its CVE unconfirmed, never exposure', J(vb[pc2.id]));
    check(vb[pc3.id]?.state === 'unknown' && vb[pc3.id].reason === 'no_scan', 'no scan: unknown, never "none reported"', J(vb[pc3.id]));
    check(vb[pc5.id]?.state === 'none_reported' && vb[pc1.id]?.state === 'exposed' && vb[pc1.id].cves.length === 2 && vb[pc1.id].cves.every((c) => c.kev === false && c.epss === null),
      'an empty fresh scan is none_reported; pc1 is exposed to two CVEs, with no KEV or EPSS while the feeds are off', J([vb[pc5.id]?.state, vb[pc1.id]]));
    r = await get('/security/vulnerabilities', SEC.raw);
    const c3 = r.data?.items?.find((x) => x.cve === CVE3), c1 = r.data?.items?.find((x) => x.cve === CVE1);
    check(c3?.exposed === 0 && c3.unconfirmed === 1 && c1?.exposed === 2 && c1.kev === null && c1.epss === null, 'per CVE: the stale scan\'s CVE is unconfirmed, not exposed; feeds off is null, not "not listed"', J([c1, c3]));
    r = await get('/security/compliance?limit=50', SEC.raw);
    const cb = Object.fromEntries((r.data?.items ?? []).map((x) => [x.device.id, x]));
    const setting = (ep) => cb[ep.id]?.settings.find((x) => x.controlId === CTL)?.compliance;
    check(setting(pc2) === 'unknown' && cb[pc2.id].state !== 'compliant' && cb[pc2.id].policies.some((x) => x.id === polA),
      'compliance on a stale pass: unknown, and the device is never compliant', J(cb[pc2.id]));
    check(setting(pc1) === 'compliant' && setting(pc3) === 'not_compliant' && cb[pc3.id].state !== 'compliant' && cb[pc1.id].mode === 'audit',
      'a fresh pass is compliant, a fresh fail not compliant; audit mode', J([setting(pc1), setting(pc3), cb[pc1.id]?.mode]));
  }

  section('What never leaves: fingerprints, basis, reasons, who did it');
  {
    const bodies = [];
    for (const p of [...ROUTES, '/security/exceptions?state=all', '/security/policies?limit=200']) bodies.push((await get(p, SEC.raw)).text);
    const all = bodies.join('\n');
    const hits = ['fingerprint', '"basis"', `basis-${sfx}`, `secret reason ${sfx}`, `secret policy reason ${sfx}`, '"reason":"secret', 'createdById', 'endedById', '"createdBy"', 'spa-owner-a', ownerA.id,
      ...Object.values(fp).slice(0, 5)].filter((s) => all.includes(s));
    check(hits.length === 0, 'no fingerprint, basis, exception or policy reason, user id or email in any response', J(hits));
    const r = await get('/security/exceptions', SEC.raw);
    const e = r.data?.items?.[0];
    check(e && e.hasReason === true && e.passing === false && !('reason' in e) && e.deviceId === pc1.id && e.state === 'active', 'an exception says hasReason, never the reason', J(e));
  }

  section('Throttled per key; no write route');
  {
    const ip = freshIp();
    const a1 = await get('/security/vulnerabilities', SEC2.raw, ip);
    const a2 = await get('/security/vulnerabilities', SEC2.raw, freshIp());
    const b1 = await get('/security/vulnerabilities', SEC3.raw, ip);
    check(a1.h.get('x-ratelimit-limit-main') === '300' && a1.h.get('x-ratelimit-remaining-main') === '299' && a2.h.get('x-ratelimit-remaining-main') === '298' && b1.h.get('x-ratelimit-remaining-main') === '299',
      'counted per key: one key from two addresses shares a budget (299, 298); another key from the first address has its own (299)',
      `${a1.h.get('x-ratelimit-remaining-main')} / ${a2.h.get('x-ratelimit-remaining-main')} / ${b1.h.get('x-ratelimit-remaining-main')}`);
    await sleep(1100);
    const burst = await Promise.all(Array.from({ length: 30 }, () => fetch(`${API}/pub/v1/security/customers`, { headers: { authorization: `Bearer ${SEC2.raw}`, 'x-forwarded-for': ip } })
      .then(async (x) => ({ status: x.status, body: await x.json().catch(() => null) }))));
    const refused = burst.filter((r) => r.status === 429);
    const other = await get('/security/customers', SEC3.raw, ip);
    check(refused.length >= 10 && refused[0].body?.code === 'TOO_MANY_REQUESTS', `30 at once from one key: ${refused.length} refused with 429`, J(burst.map((r) => r.status)));
    check(other.status === 200, 'another key from the same address is served', msg(other));
    for (const m of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      const r = await call(m, '/security/exceptions', SEC3.raw);
      check(r.status === 404, `${m} /security/exceptions: 404 (no write route)`, msg(r));
    }
    const r = await call('POST', `/security/devices/${pc1.id}/findings`, SEC3.raw);
    check(r.status === 404, 'POST on a device\'s findings: 404', msg(r));
    const auditAfter = await prisma.activityLog.count({ where: { customerId: { in: [A.id, B.id] } } });
    check(auditAfter === auditBefore, 'reads write no audit row, as every public read', `${auditBefore} → ${auditAfter}`);
  }
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.endpoints;
    await prisma.securityException.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.apiKey.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    // The customers take their policies, revisions and assignments with them (0118's triggers allow only that).
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 4000 characters)\n${api.log.slice(-4000)}`); process.exit(1); }
    process.exit(0);
  });
