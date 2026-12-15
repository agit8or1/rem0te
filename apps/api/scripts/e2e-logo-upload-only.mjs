#!/usr/bin/env node
/**
 * End-to-end proof of 0.199's sec.csp-image-origins (§193): the portal logo
 * is an upload to this server, never a link to another site.
 *
 *   - PATCH /platform/:id/branding refuses a logo at another site's address
 *     (https, http, protocol-relative, javascript:, data:) and a path outside
 *     /uploads/logos/ or with a made-up name, with a 400 that says why;
 *   - it accepts the path the upload route returns (both file-name shapes the
 *     handler has ever given), and null or '' removes the logo;
 *   - a link stored before 0.199 (written here straight to the database) is
 *     kept, but the platform read, the branding save's answer, the public
 *     login branding and Quick Connect return null in its place, the
 *     platform read with logoNeedsUpload: true;
 *   - saving the rest of the branding without logoUrl leaves the stored link
 *     as it was; a Platform Admin is the only one who may change branding.
 *
 * Nothing is uploaded: the upload route writes under /opt/reboot-remote, so
 * the paths used are strings of the uploaded shape.
 *
 * Port 4881 (the API); 4882–4883 reserved. Scratch or test database only. It
 * changes the first tenant's branding and Quick Connect switch while it runs
 * and puts back what it found.
 *
 * Run:  DATABASE_URL=…/rem0te_…_test node scripts/e2e-logo-upload-only.mjs
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { URL, fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.LOGO_API_PORT ?? 4881);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'logo-e2e-password-123';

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
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), SECURITY_WEBHOOK_SWEEP: 'off',
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SCORE_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off',
};
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
const api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(40);
  const h = { 'x-forwarded-for': s?.ip ?? ip(), 'content-type': 'application/json' };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body === undefined ? undefined : J(body) });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const created = { users: [], businesses: [] };
let tenant = null, brandingBefore, quickBefore;

const NEW_SHAPE = `/uploads/logos/${Date.now()}-${randomBytes(16).toString('hex')}.png`;
const OLD_SHAPE = `/uploads/logos/${Date.now()}-ea3qhmeheas.webp`;
const EXTERNAL = 'https://cdn.example.com/brand/logo.png';
const EXTERNAL_HOST = new URL(EXTERNAL).hostname;
// Whether a response hands out the stored address anywhere: every string in
// the parsed body is read as a URL and its host compared exactly, so a
// value that names the host in any form is caught (CodeQL refuses a
// substring test for this, js/incomplete-url-substring-sanitization).
function carriesStored(body) {
  const seen = [];
  const walk = (v) => {
    if (typeof v === 'string') seen.push(v);
    else if (v && typeof v === 'object') for (const x of Object.values(v)) walk(x);
  };
  let parsed = body;
  if (typeof body === 'string') { try { parsed = JSON.parse(body); } catch { parsed = body; } }
  walk(parsed);
  return seen.some((v) => {
    if (v === EXTERNAL) return true;
    try { return new URL(v, 'https://placeholder.invalid/').hostname === EXTERNAL_HOST; } catch { return false; }
  });
}

async function all() {
  tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' }, include: { branding: true } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  brandingBefore = tenant.branding;
  const ps = await prisma.platformSettings.findFirst().catch(() => null);
  quickBefore = ps ? { id: ps.id, quickConnectEnabled: ps.quickConnectEnabled } : null;

  section('Fixtures (synthetic): a Platform Admin and a Business Owner');
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const admin = await prisma.user.create({ data: { email: `logo-admin-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Logo', lastName: 'Admin', status: 'ACTIVE', isPlatformAdmin: true } });
  created.users.push(admin.id);
  const biz = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Logo Biz ${sfx}` } });
  created.businesses.push(biz.id);
  const owner = await prisma.user.create({ data: { email: `logo-owner-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Logo', lastName: 'Owner', status: 'ACTIVE' } });
  created.users.push(owner.id);
  const role = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: biz.id, roleId: role.id } });
  await waitUp();
  const sA = await login(admin.email);
  const sO = await login(owner.email);
  const T = tenant.id;

  section('Another site\'s address is refused, with the reason');
  for (const bad of [EXTERNAL, 'http://cdn.example.com/logo.png', '//cdn.example.com/logo.png', 'javascript:alert(1)', 'data:image/png;base64,iVBORw0KGgo=',
    '/uploads/logos/../../etc/passwd', '/uploads/other/1765000000000-abcdef.png', '/uploads/logos/logo.png', `${NEW_SHAPE}.svg`, '/uploads/logos/1765000000000-ABCDEF12.png']) {
    const r = await req('PATCH', `/platform/${T}/branding`, { s: sA, body: { logoUrl: bad } });
    check(r.status === 400 && /uploaded to this server/.test(J(r.body)), `refused: ${bad}`, msg(r));
  }

  section('An uploaded logo\'s path is accepted, both file-name shapes; null and \'\' remove it');
  for (const good of [NEW_SHAPE, OLD_SHAPE]) {
    const r = await req('PATCH', `/platform/${T}/branding`, { s: sA, body: { logoUrl: good } });
    const row = await prisma.tenantBranding.findUnique({ where: { tenantId: T } });
    check(r.status === 200 && r.data?.logoUrl === good && r.data?.logoNeedsUpload === false && row?.logoUrl === good, `accepted and shown: ${good}`, msg(r));
  }
  for (const none of [null, '']) {
    const r = await req('PATCH', `/platform/${T}/branding`, { s: sA, body: { logoUrl: none } });
    const row = await prisma.tenantBranding.findUnique({ where: { tenantId: T } });
    check(r.status === 200 && row?.logoUrl === null && r.data?.logoUrl === null && r.data?.logoNeedsUpload === false, `${J(none)} removes the logo`, msg(r));
  }

  section('A link stored before 0.199 is kept, never handed to a page, and said to need an upload');
  await prisma.tenantBranding.update({ where: { tenantId: T }, data: { logoUrl: EXTERNAL } });
  const read = await req('GET', `/platform/${T}`, { s: sA });
  check(read.status === 200 && read.data?.branding?.logoUrl === null && read.data?.branding?.logoNeedsUpload === true,
    'the platform read: logoUrl null, logoNeedsUpload true', msg(read));
  check(!carriesStored(read.body), 'the platform read never carries the stored address', msg(read));
  const pub = await req('GET', '/public/rustdesk-config');
  check(pub.status === 200 && pub.data?.branding && pub.data.branding.logoUrl === null && !carriesStored(pub.body), 'the public sign-in branding: logoUrl null, the address never sent', msg(pub));
  if (quickBefore) await prisma.platformSettings.update({ where: { id: quickBefore.id }, data: { quickConnectEnabled: true } });
  const quick = await req('GET', '/public/quick-connect');
  check(quick.status === 200 && quick.data?.enabled === true && quick.data?.branding?.logoUrl === null && !carriesStored(quick.body),
    'Quick Connect\'s branding: logoUrl null, the address never sent', msg(quick));

  section('Saving the rest of the branding leaves the stored link alone');
  const save = await req('PATCH', `/platform/${T}/branding`, { s: sA, body: { portalTitle: `Logo Portal ${sfx}`, accentColor: '#3366CC' } });
  const row = await prisma.tenantBranding.findUnique({ where: { tenantId: T } });
  check(save.status === 200 && row?.logoUrl === EXTERNAL && row?.portalTitle === `Logo Portal ${sfx}` && save.data?.logoUrl === null && save.data?.logoNeedsUpload === true,
    'the title is saved; the stored link is unchanged and still not shown', `${msg(save)} stored ${row?.logoUrl}`);
  const up = await req('PATCH', `/platform/${T}/branding`, { s: sA, body: { logoUrl: NEW_SHAPE } });
  check(up.status === 200 && up.data?.logoUrl === NEW_SHAPE && up.data?.logoNeedsUpload === false, 'an upload replaces it', msg(up));

  section('Only a Platform Admin changes branding');
  const own = await req('PATCH', `/platform/${T}/branding`, { s: sO, body: { logoUrl: NEW_SHAPE } });
  check(own.status === 403 || own.status === 404, 'a Business Owner is refused', msg(own));
}

let crashed = null;
try { await all(); } catch (e) { crashed = e; console.error(e); }
finally {
  try {
    if (tenant) {
      if (brandingBefore) await prisma.tenantBranding.update({ where: { tenantId: tenant.id }, data: { portalTitle: brandingBefore.portalTitle, logoUrl: brandingBefore.logoUrl, accentColor: brandingBefore.accentColor } });
      else await prisma.tenantBranding.deleteMany({ where: { tenantId: tenant.id } });
    }
    if (quickBefore) await prisma.platformSettings.update({ where: { id: quickBefore.id }, data: { quickConnectEnabled: quickBefore.quickConnectEnabled } });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } }).catch(() => {});
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch(() => {});
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => {});
  } catch (e) { console.error('cleanup:', e.message); }
  api.kill('SIGTERM');
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (crashed || fail) { for (const f of failures) console.log(`  - ${f}`); if (crashed) console.log(`  - crashed: ${crashed.message}`); process.exit(1); }
