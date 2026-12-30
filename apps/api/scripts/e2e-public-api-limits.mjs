#!/usr/bin/env node
/**
 * End-to-end proof of 0.121 (in.security-api): the public API's rate limits
 * are per API key, and its OpenAPI document answers for the running API.
 *
 *   - two keys from one address get independent budgets;
 *   - one key from two addresses shares one budget;
 *   - no key, a made-up key and a revoked key are counted by address, so a
 *     made-up bearer buys no fresh budget;
 *   - over the limit a key is refused with 429 and Retry-After, and another
 *     key from the same address is not;
 *   - every operation in docs/contracts/public-api/openapi.json that can be
 *     called without side effects answers with a status the document lists,
 *     and a key without the scope gets the documented 401.
 *
 * Self-contained: the compiled API on its own port (4151) against a scratch
 * database, behind loopback as its trusted proxy so X-Forwarded-For stands
 * for the client address. Keys are written the way ApiKeysService writes
 * them (SHA-256 only); the console's create flow is e2e-public-api.mjs's.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-public-api-limits.mjs
 *
 * It removes its own business, users and keys when it finishes.
 */
import { PrismaClient } from '@prisma/client';
import { perKeyContract } from './lib/e2e-reference.mjs';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const PORT = Number(process.env.PUBLIMITS_API_PORT ?? 4151);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const spec = JSON.parse(readFileSync(path.join(here, '..', '..', '..', 'docs/contracts/public-api/openapi.json'), 'utf8'));

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// RFC 5737 documentation addresses, a fresh block per run.
const blk = 1 + (randomBytes(1)[0] % 250);
const addr = (n) => `198.51.100.${(blk + n) % 254 + 1}`;

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off',
  RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AUDIT_SEALER: 'off',
  ACTION_RETRY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', AUTOMATION_SWEEP: 'off', WARRANTY_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  SSO_SESSION_SWEEP: 'off', STALE_SWEEP: 'off',
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: path.join(here, '.no-geoip.mmdb'),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
delete apiEnv.APPROVAL_SIGNER_INTERNAL_URL;
let api;
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function call(method, p, { key, ip, body } = {}) {
  const h = { 'x-forwarded-for': ip };
  if (key) h.authorization = `Bearer ${key}`;
  if (body) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, h: r.headers };
}
const rem = (r) => Number(r.h.get('x-ratelimit-remaining-main'));

const created = { business: null, users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): one customer, its owner, and API keys made as ApiKeysService makes them');
  const biz = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PUBLIM ${sfx}` } });
  created.business = biz.id;
  const owner = await prisma.user.create({ data: { email: `publim-owner-${sfx}@test.invalid`, passwordHash: 'x', firstName: 'PUBLIM', lastName: 'Owner', status: 'ACTIVE' } });
  created.users.push(owner.id);
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: biz.id, roleId: roleOwner.id, capabilities: [] } });
  const mk = async (name, scopes, extra = {}) => {
    const raw = `rk_${randomBytes(24).toString('hex')}`;
    const row = await prisma.apiKey.create({ data: {
      tenantId: tenant.id, customerId: biz.id, createdById: owner.id, name: `publim ${name} ${sfx}`,
      keyHash: createHash('sha256').update(raw).digest('hex'), keyPrefix: raw.slice(0, 12), scopes, ...extra,
    } });
    return { raw, id: row.id };
  };
  // 0.130: security:read too, so the security routes are answered in the walk below.
  const READ = ['companies:read', 'users:read', 'computers:read', 'enrollment:write', 'security:read'];
  const A = await mk('a', READ), B = await mk('b', READ), C = await mk('burst', READ), D = await mk('burst-other', READ);
  const R = await mk('revoked', READ, { revokedAt: new Date() });
  const N = await mk('narrow', ['users:read']);
  check(true, `keys a, b, burst, burst-other, revoked and narrow (customer ${biz.id})`);

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();

  section('Two keys from one address get independent budgets; one key from two addresses shares one');
  {
    const a1 = await call('GET', '/pub/v1/whoami', { key: A.raw, ip: addr(1) });
    const b1 = await call('GET', '/pub/v1/whoami', { key: B.raw, ip: addr(1) });
    check(a1.status === 200 && b1.status === 200 && a1.body?.apiKeyId === A.id && b1.body?.apiKeyId === B.id, 'both keys work from the same address', `${a1.status} ${b1.status}`);
    check(rem(a1) === 299 && rem(b1) === 299, 'each has its own per-minute budget (299 left after one request)', `${rem(a1)} / ${rem(b1)}`);
    const a2 = await call('GET', '/pub/v1/whoami', { key: A.raw, ip: addr(2) });
    check(a2.status === 200 && rem(a2) === 298, 'key a from a second address draws on the same budget', `remaining ${rem(a2)}`);
    check(a1.h.get('x-ratelimit-limit-main') === '300' && a1.h.get('x-ratelimit-limit-burst') === '20' && a1.h.has('x-ratelimit-reset-main'),
      'the X-RateLimit-* headers say 300 a minute and 20 a second', `${a1.h.get('x-ratelimit-limit-main')} / ${a1.h.get('x-ratelimit-limit-burst')}`);
    const b2 = await call('GET', '/pub/v1/businesses', { key: B.raw, ip: addr(1) });
    check(b2.status === 200 && rem(b2) === 299, 'the budget is per route: key b on another route starts full', `remaining ${rem(b2)}`);
  }

  section('Without a known key, the address is counted');
  {
    const ip = addr(3);
    const seq = [];
    const r1 = await call('GET', '/pub/v1/whoami', { ip }); seq.push([r1.status, rem(r1)]);
    const r2 = await call('GET', '/pub/v1/whoami', { key: `rk_${randomBytes(24).toString('hex')}`, ip }); seq.push([r2.status, rem(r2)]);
    const r3 = await call('GET', '/pub/v1/whoami', { key: `rk_${randomBytes(24).toString('hex')}`, ip }); seq.push([r3.status, rem(r3)]);
    const r4 = await call('GET', '/pub/v1/whoami', { key: R.raw, ip }); seq.push([r4.status, rem(r4)]);
    check(JSON.stringify(seq) === JSON.stringify([[401, 299], [401, 298], [401, 297], [401, 296]]),
      'no key, two made-up keys and a revoked key share the address\'s budget (each a 401)', JSON.stringify(seq));
    check(r4.body?.message === 'API key invalid, revoked, or expired' && r1.body?.message === 'Missing or malformed API key',
      'the 401s say which: missing, or invalid / revoked / expired', `${r1.body?.message} | ${r4.body?.message}`);
    const ok = await call('GET', '/pub/v1/whoami', { key: B.raw, ip });
    check(ok.status === 200 && rem(ok) === 298, 'a known key from that address is still counted by key', `remaining ${rem(ok)}`);
  }

  section('Over the limit: refused per key, not per address');
  {
    const ip = addr(4);
    const burst = await Promise.all(Array.from({ length: 30 }, () => call('GET', '/pub/v1/users', { key: C.raw, ip })));
    const refused = burst.filter((r) => r.status === 429);
    check(refused.length >= 10 && burst.filter((r) => r.status === 200).length <= 20, `30 requests at once from one key: ${burst.length - refused.length} served, ${refused.length} refused`);
    const r429 = refused[0];
    check(r429 && r429.body?.code === 'TOO_MANY_REQUESTS' && r429.body?.statusCode === 429 && r429.h.has('retry-after-burst'),
      'the 429 has the error envelope and Retry-After-burst', JSON.stringify(r429?.body));
    const [other, sameKeyElsewhere, keyless] = await Promise.all([
      call('GET', '/pub/v1/users', { key: D.raw, ip }),
      call('GET', '/pub/v1/users', { key: C.raw, ip: addr(5) }),
      call('GET', '/pub/v1/users', { ip }),
    ]);
    check(other.status === 200, 'another key from the same address is served', `HTTP ${other.status}`);
    check(sameKeyElsewhere.status === 429, 'the refused key from another address is refused too', `HTTP ${sameKeyElsewhere.status}`);
    check(keyless.status === 401, 'a keyless request from that address is not throttled by the key (401, not 429)', `HTTP ${keyless.status}`);
  }

  section('The OpenAPI document answers for the running API');
  {
    await sleep(1100);
    const ops = Object.entries(spec.paths).flatMap(([p, o]) => Object.entries(o).map(([v, op]) => ({ p, v, op })));
    // 0.130 (in.security-api): thirteen operations, then ten security reads; 0.149 (§141): two security requests;
    // 0.153 (§145): a fix request read back. Inventory adds list and detail reads.
    check(perKeyContract(ops), `${ops.length} operations, each counted per key`);
    // GETs only: they change nothing. A POST's document entry is covered by the generator's --check.
    let i = 10;
    for (const { p, v, op } of ops.filter((x) => x.v === 'get')) {
      const url = p.replace(/^\/api\/v1/, '').replace('{id}', p.includes('businesses') || p.includes('companies') ? biz.id : 'no-such-device');
      const r = await call('GET', url, { key: A.raw, ip: addr(i++) });
      check(String(r.status) in op.responses, `${v.toUpperCase()} ${p} → ${r.status}, which the document lists`, `documented: ${Object.keys(op.responses)}`);
      const scopes = op['x-required-scopes'];
      if (scopes.length && !scopes.includes('users:read')) {
        const n = await call('GET', url, { key: N.raw, ip: addr(i++) });
        check(n.status === 401 && /Missing required scopes/.test(n.body?.message ?? '') && '401' in op.responses,
          `  a key without ${scopes.join(', ')} gets the documented 401`, `HTTP ${n.status} ${n.body?.message}`);
      }
    }
    const list = await call('GET', '/pub/v1/computers?page=1&limit=500', { key: A.raw, ip: addr(40) });
    const lim = spec.paths['/api/v1/pub/v1/computers'].get.parameters.find((x) => x.name === 'limit').schema;
    check(list.status === 200 && list.body?.data?.limit === lim.maximum && lim.maximum === 200,
      'a page size over the documented maximum is capped at it', `limit ${list.body?.data?.limit}, documented ${lim.maximum}`);
  }
}

try {
  await all();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e)); console.error(e);
} finally {
  await stopApi();
  if (created.business) {
    await prisma.apiKey.deleteMany({ where: { customerId: created.business } }).catch(() => {});
    await prisma.membership.deleteMany({ where: { customerId: created.business } }).catch(() => {});
  }
  if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => {});
  if (created.business) await prisma.customer.delete({ where: { id: created.business } }).catch(() => {});
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { console.log(failures.map((f) => `  - ${f}`).join('\n')); process.exit(1); }
