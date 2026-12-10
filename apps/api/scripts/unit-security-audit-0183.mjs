#!/usr/bin/env node
/**
 * Unit proof of 0.183 (§173): the account-takeover fix and the outbound
 * hardening of the 2026-12-10 security review. Against the compiled code with
 * in-memory stand-ins; no database. The only network is loopback servers this
 * test starts.
 *
 *   - AccessControlService.assertMayManage: a Business Owner is refused on an
 *     account holding any outside authority (Platform Admin, platform
 *     permissions, a technician assignment in any state, a technician group,
 *     another membership), with PERSON_HAS_OUTSIDE_AUTHORITY; a plain member
 *     of their own business, themselves, and anything a Platform Admin does
 *     still pass;
 *   - smtp-host classifyAddress (the judge safe-https uses): 6to4 judged by
 *     its embedded IPv4 and never public, Teredo, fec0::/10, 100::/64, SIIT
 *     ::ffff:0:a.b.c.d and 192.88.99.0/24 refused;
 *   - foreignSessionPayload refuses a launcher token (`type`) and an
 *     enrolment ticket (`purpose`), still accepts a session payload;
 *   - validateConfig refuses LAUNCHER_TOKEN_SECRET equal to JWT_SECRET;
 *   - readCapped: refuses, or truncates, a body over its cap without reading
 *     it whole;
 *   - postAlertWebhook: http only to loopback and only when allowed; https to
 *     a loopback or private address refused before any connection.
 *
 *   cd apps/api && npx nest build && node scripts/unit-security-audit-0183.mjs
 */
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ReadableStream } from 'node:stream/web';

const { Response } = globalThis;

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, '..', 'package.json'));
const dist = join(here, '..', 'dist');
require('reflect-metadata');
const { AccessControlService } = require(join(dist, 'rbac/access-control.service.js'));
const { classifyAddress } = require(join(dist, 'email/smtp-host.js'));
const { foreignSessionPayload } = require(join(dist, 'sso/identity-policy.js'));
const { validateConfig } = require(join(dist, 'config/configuration.js'));
const { readCapped, BodyTooLarge } = require(join(dist, 'common/read-capped.js'));
const { postAlertWebhook } = require(join(dist, 'common/alert-webhook.js'));

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const codeOf = (e) => e?.response?.code ?? e?.getResponse?.()?.code;

// ── assertMayManage ──────────────────────────────────────────────────────────
section('assertMayManage: outside authority is a Platform Admin\'s to manage');
function aclWith(u) {
  const prisma = {
    user: { findUnique: async () => ({ isPlatformAdmin: !!u.admin, platformPermissions: u.platformPermissions ?? [] }) },
    technicianAssignment: { count: async ({ where }) => (where.userId === u.id ? (u.assignments ?? 0) : 0) },
    technicianGroupMember: { count: async () => u.groups ?? 0 },
    membership: { count: async ({ where }) => (where.NOT?.customerId === 'biz-A' ? (u.otherMemberships ?? 0) : 99) },
  };
  return new AccessControlService(prisma);
}
const owner = { userId: 'owner', isPlatformAdmin: false, roleType: 'BUSINESS_OWNER', businessId: 'biz-A', capabilities: [] };
const admin = { userId: 'admin', isPlatformAdmin: true, roleType: null, businessId: null, capabilities: [] };
const target = (id) => ({ userId: id, roleType: 'BUSINESS_USER', isPlatformAdmin: false });
async function outcome(actor, u, t = target(u.id)) {
  try { await aclWith(u).assertMayManage(actor, t); return 'ok'; } catch (e) { return codeOf(e) ?? e.message; }
}
for (const [label, u] of [
  ['a technician assignment (any state)', { id: 't1', assignments: 1 }],
  ['a technician group membership', { id: 't2', groups: 1 }],
  ['platform permissions', { id: 't3', platformPermissions: ['audit:read'] }],
  ['a membership in another business', { id: 't4', otherMemberships: 1 }],
]) {
  check(await outcome(owner, u) === 'PERSON_HAS_OUTSIDE_AUTHORITY', `Business Owner on a member holding ${label}: PERSON_HAS_OUTSIDE_AUTHORITY`);
  check(await outcome(admin, u) === 'ok', `Platform Admin on the same account: allowed`);
}
check(/Platform Admin/.test(await outcome(owner, { id: 'pa', admin: true }, { userId: 'pa', roleType: 'BUSINESS_USER', isPlatformAdmin: true })), 'Business Owner on a Platform Admin: refused');
check(await outcome(owner, { id: 'plain' }) === 'ok', 'Business Owner on a plain member of their own business: allowed');
check(await outcome(owner, { id: 'owner', assignments: 3 }, { userId: 'owner', roleType: 'BUSINESS_OWNER', isPlatformAdmin: false }) === 'ok', 'Business Owner on themselves: allowed (no takeover of oneself)');

// ── classifyAddress ──────────────────────────────────────────────────────────
section('classifyAddress: tunnels and translated forms are judged by what they reach');
const cases = [
  ['2002:7f00:0001::1', 'loopback', '6to4 of 127.0.0.1'],
  ['2002:0a00:0001::1', 'private', '6to4 of 10.0.0.1'],
  ['2002:a9fe:a9fe::1', 'blocked', '6to4 of 169.254.169.254'],
  ['2002:0808:0808::1', 'blocked', '6to4 of a public address (a relay hop, never public)'],
  ['2001:0:4136:e378:8000:63bf:3fff:fdd2', 'blocked', 'Teredo 2001::/32'],
  ['fec0::1', 'blocked', 'site-local fec0::/10'],
  ['feff::1', 'blocked', 'site-local fec0::/10 upper end'],
  ['100::1', 'blocked', 'discard-only 100::/64'],
  ['::ffff:0:7f00:1', 'loopback', 'SIIT ::ffff:0:127.0.0.1'],
  ['::ffff:0:a00:1', 'private', 'SIIT ::ffff:0:10.0.0.1'],
  ['::ffff:7f00:1', 'loopback', 'IPv4-mapped 127.0.0.1 (unchanged)'],
  ['192.88.99.1', 'blocked', '6to4 relay anycast 192.88.99.0/24'],
  ['2606:4700::1111', 'public', 'an ordinary public IPv6 address'],
  ['8.8.8.8', 'public', 'an ordinary public IPv4 address'],
];
for (const [a, want, why] of cases) { const got = classifyAddress(a); check(got === want, `${a}: ${want} (${why})`, `got ${got}`); }

// ── Session tokens ───────────────────────────────────────────────────────────
section('A session token never carries `type` or `purpose`');
check(foreignSessionPayload({ sub: 'u', type: 'launcher' }), 'a launcher-shaped payload is refused as a session');
check(foreignSessionPayload({ sub: 'u', inv: 'i', purpose: 'invite-enrol' }), 'an enrolment ticket is refused as a session');
check(!foreignSessionPayload({ sub: 'u', email: 'a@b', tenantId: null, roleType: 'BUSINESS_USER', isPlatformAdmin: false, mfaVerified: true, businessId: null, customerId: null, capabilities: [], iat: 1 }), 'a real session payload is accepted');

section('The launcher secret must differ from the session secret');
const base = { DATABASE_URL: 'postgresql://x/y', ENCRYPTION_KEY: 'a'.repeat(64) };
const s1 = 'k'.repeat(40) + 'Zq81', s2 = 'm'.repeat(40) + 'Yp72';
let same = null; try { validateConfig({ ...base, JWT_SECRET: s1, LAUNCHER_TOKEN_SECRET: s1 }); } catch (e) { same = e; }
check(same && /LAUNCHER_TOKEN_SECRET must differ/.test(String(same.message ?? same)), 'equal secrets: the API refuses to start', String(same?.message ?? 'accepted'));
let diff = null; try { validateConfig({ ...base, JWT_SECRET: s1, LAUNCHER_TOKEN_SECRET: s2 }); } catch (e) { diff = e; }
check(!diff || !/must differ/.test(String(diff.message)), 'different secrets: not refused for this reason', String(diff?.message ?? ''));

// ── readCapped ───────────────────────────────────────────────────────────────
section('readCapped: a body over the cap is never read whole');
let pulled = 0;
const endless = () => new Response(new ReadableStream({ pull(c) { pulled++; c.enqueue(new Uint8Array(16 * 1024).fill(65)); } }));
let refused = null; try { await readCapped(endless(), 64 * 1024); } catch (e) { refused = e; }
check(refused instanceof BodyTooLarge && pulled < 10, `an endless body is refused after ${pulled} chunks`, String(refused));
const t = await readCapped(endless(), 2000, 'truncate');
check(t.length === 2000, 'truncate mode returns exactly the cap', String(t.length));
const declared = new Response('x'.repeat(10), { headers: { 'content-length': '999999' } });
let dRef = null; try { await readCapped(declared, 1000); } catch (e) { dRef = e; }
check(dRef instanceof BodyTooLarge, 'a declared length over the cap is refused before reading');
check(await readCapped(new Response('{"keys":[]}'), 1000) === '{"keys":[]}', 'a small body reads back exactly');

// ── postAlertWebhook ─────────────────────────────────────────────────────────
section('postAlertWebhook: plain http only to loopback when allowed; https only to public addresses');
let hits = 0;
const srv = createServer((req, res) => { hits++; req.resume(); res.end('ok'); });
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const port = srv.address().port;
const H = { 'content-type': 'application/json' };
let r = await postAlertWebhook(`http://127.0.0.1:${port}/hook`, H, '{}', { allowLoopback: false });
check(!r.ok && r.status === 'URL_REFUSED' && hits === 0, 'a customer destination on loopback http: refused, never connected', JSON.stringify(r));
r = await postAlertWebhook(`http://127.0.0.1:${port}/hook`, H, '{}', { allowLoopback: true });
check(r.ok && r.status === 'HTTP 200' && hits === 1, 'a Platform Admin destination on loopback http: delivered', JSON.stringify(r));
r = await postAlertWebhook('http://10.0.0.5/hook', H, '{}', { allowLoopback: true });
check(!r.ok && r.status === 'URL_REFUSED', 'plain http to a private address: refused', JSON.stringify(r));
r = await postAlertWebhook(`https://127.0.0.1:${port}/hook`, H, '{}', { allowLoopback: false });
check(!r.ok && r.status !== 'HTTP 200' && hits === 1, `https to a loopback literal: refused before connecting (${r.status})`, JSON.stringify(r));
r = await postAlertWebhook('https://[2002:7f00:1::1]/hook', H, '{}', { allowLoopback: false });
check(!r.ok, `https to a 6to4 loopback literal: refused (${r.status})`, JSON.stringify(r));
r = await postAlertWebhook('https://localhost/hook', H, '{}', { allowLoopback: false });
check(!r.ok && hits === 1, `https to a name resolving to loopback: refused (${r.status})`, JSON.stringify(r));
srv.close();

// ── Static: the senders use it ───────────────────────────────────────────────
section('Both alert senders go through postAlertWebhook, with loopback only for Platform Admin destinations');
const src = (p) => readFileSync(join(here, '..', 'src', p), 'utf8');
check(/postAlertWebhook\(d\.url, .*\{ allowLoopback: scopeKey === 'global' \}\)/.test(src('monitoring/monitoring.service.ts')) && !/\bfetch\(/.test(src('monitoring/monitoring.service.ts')), 'monitoring: postAlertWebhook, loopback only for the global policy, no fetch');
check(/postAlertWebhook\(d\.url,/.test(src('security-controls/alerts.service.ts')) && !/\bfetch\(/.test(src('security-controls/alerts.service.ts')), 'security alerts: postAlertWebhook, no fetch');

console.log(`\nsecurity audit 0.183: ${pass} passed, ${fail} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(fail ? 1 : 0);
