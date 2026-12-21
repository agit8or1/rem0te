#!/usr/bin/env node
/**
 * Unit proof of 0.241 (ra.support-invitations, §237): single-use, expiring
 * support invitations. Against the compiled code with an in-memory Prisma
 * stand-in; no database, no network.
 *
 *   - invitation-policy.ts: the token is 32 CSPRNG bytes (43 base64url
 *     characters, all distinct over a sample), stored only as its SHA-256;
 *     the shape check; the digest comparison is timingSafeEqual, false on a
 *     different, short, non-hex or missing digest without throwing; the
 *     expiry is 5..120 minutes (default 30), refused outside and never
 *     clamped; a live row past its expiry is EXPIRED; every public refusal;
 *     the ID normalised; connect only by the maker, after use, for an hour;
 *     the person sees a name, never an email;
 *   - SupportInvitationsService: the link is used once (a second accept and
 *     eight racing accepts give exactly one USED and one audit row); an
 *     expired link is refused, expired once and audited; a revoked one is
 *     refused; an unknown token writes nothing; a failed audit row undoes
 *     the step (AUDIT_UNAVAILABLE) and the link still works; the token is in
 *     no row and no audit meta; the expiry is refused past 120 minutes;
 *     another customer is refused before anything is read; with the policy
 *     asking, no fresh confirmation is STEP_UP_REQUIRED.
 *
 *   cd apps/api && npx nest build && node scripts/unit-support-invitations.mjs
 */
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, '..', 'package.json'));
const dist = join(here, '..', 'dist');
require('reflect-metadata');
const P = require(join(dist, 'support-invitations/invitation-policy.js'));
const { SupportInvitationsService } = require(join(dist, 'support-invitations/support-invitations.service.js'));
const review = require(join(dist, 'security-controls/review.js'));

let pass = 0; const failures = [];
const check = (c, n, d = '') => { if (c) pass++; else failures.push(`${n}${d ? ` — ${d}` : ''}`); };
const J = JSON.stringify;
const sha = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

// ── Pure: the token ─────────────────────────────────────────────────────────
const src = readFileSync(join(here, '..', 'src/support-invitations/invitation-policy.ts'), 'utf8');
check(/randomBytes\(TOKEN_BYTES\)\.toString\('base64url'\)/.test(src) && P.TOKEN_BYTES === 32, 'the token is 32 bytes from crypto.randomBytes (256 bits), base64url');
const sample = Array.from({ length: 500 }, () => P.newInvitationToken());
check(sample.every((t) => /^[A-Za-z0-9_-]{43}$/.test(t.token)), 'every token is 43 base64url characters');
check(new Set(sample.map((t) => t.token)).size === 500, '500 tokens, all distinct');
check(sample.every((t) => t.tokenHash === sha(t.token) && /^[0-9a-f]{64}$/.test(t.tokenHash)), 'the stored form is the hex SHA-256 of the token');
for (const [t, ok] of [[sample[0].token, true], ['a'.repeat(43), true], ['a'.repeat(42), false], ['a'.repeat(44), false], ['a'.repeat(42) + '=', false], ['a'.repeat(42) + '/', false], [null, false], [42, false], ['', false]]) {
  check(P.tokenShapeOk(t) === ok, `tokenShapeOk(${J(t)?.slice(0, 12)}) is ${ok}`);
}

// ── Pure: constant-time comparison ──────────────────────────────────────────
check(/timingSafeEqual\(Buffer\.from\(a, 'hex'\), Buffer\.from\(b, 'hex'\)\)/.test(src), 'digestsEqual compares with crypto.timingSafeEqual');
const body = src.slice(src.indexOf('export function digestsEqual'), src.indexOf('\n}\n', src.indexOf('export function digestsEqual')));
check(!/===\s*b\b|a\s*===|localeCompare|\.startsWith|\.includes\(b/.test(body.replace(/typeof [ab] !== 'string'/g, '')), 'digestsEqual never compares the digests with === or a string method');
const h1 = sha('x'), h2 = sha('y');
check(P.digestsEqual(h1, h1) && !P.digestsEqual(h1, h2), 'equal digests match; different ones do not');
const flipped = h1.slice(0, 63) + (h1[63] === '0' ? '1' : '0');
check(!P.digestsEqual(h1, flipped), 'a digest differing in its last nibble does not match');
let threw = false;
try {
  for (const [a, b] of [[h1, h1.slice(0, 62)], [h1, h1 + '00'], [h1, 'z'.repeat(64)], [h1, h1.toUpperCase()], [null, h1], [h1, undefined], ['', '']]) {
    check(P.digestsEqual(a, b) === false, `digestsEqual(${J(a)?.slice(0, 8)}…, ${J(b)?.slice(0, 8)}…) is false`);
  }
} catch { threw = true; }
check(!threw, 'a length mismatch or a non-hex value is false, never a throw');

// ── Pure: expiry, states, refusals ──────────────────────────────────────────
check(P.EXPIRY_MIN_MINUTES === 5 && P.EXPIRY_MAX_MINUTES === 120 && P.EXPIRY_DEFAULT_MINUTES === 30, 'the expiry is 5 to 120 minutes, 30 by default');
for (const [v, want] of [[undefined, 30], [null, 30], [5, 5], [30, 30], [120, 120], [4, null], [121, null], [0, null], [-5, null], [30.5, null], ['30', null], [1e9, null], [NaN, null]]) {
  check(P.expiryMinutes(v) === want, `expiryMinutes(${J(v)}) is ${want}`, String(P.expiryMinutes(v)));
}
const now = Date.parse('2026-12-20T12:00:00Z');
const at = (ms) => new Date(now + ms);
check(P.effectiveStatus({ status: 'CREATED', expiresAt: at(1) }, now) === 'CREATED', 'CREATED before its expiry is CREATED');
check(P.effectiveStatus({ status: 'OPENED', expiresAt: at(0) }, now) === 'EXPIRED', 'OPENED at its expiry is EXPIRED (the boundary is expired)');
check(P.effectiveStatus({ status: 'USED', expiresAt: at(-1) }, now) === 'USED', 'USED stays USED past the link expiry');
check(P.effectiveStatus({ status: 'REVOKED', expiresAt: at(-1) }, now) === 'REVOKED', 'REVOKED stays REVOKED');
for (const [row, want] of [
  [null, 'not_found'], [{ status: 'CREATED', expiresAt: at(60_000) }, null], [{ status: 'OPENED', expiresAt: at(60_000) }, null],
  [{ status: 'USED', expiresAt: at(60_000) }, 'used'], [{ status: 'REVOKED', expiresAt: at(60_000) }, 'revoked'],
  [{ status: 'EXPIRED', expiresAt: at(60_000) }, 'expired'], [{ status: 'CREATED', expiresAt: at(-1) }, 'expired'],
]) check(P.publicRefusal(row, now) === want, `publicRefusal(${row?.status ?? 'none'}) is ${want}`);
for (const [v, want] of [['123 456 789', '123456789'], ['123-456-789', '123456789'], ['12345', null], ['1'.repeat(17), null], ['12345a789', null], [123456789, null], ['', null], [' '.repeat(40), null]]) {
  check(P.normaliseRustdeskId(v) === want, `normaliseRustdeskId(${J(v)}) is ${J(want)}`);
}
const usedRow = { status: 'USED', createdById: 'u1', usedAt: at(-60_000), rustdeskId: '123456789' };
check(P.connectRefusal(usedRow, 'u1', now) === null, 'the maker may connect after the person sent their ID');
check(P.connectRefusal(usedRow, 'u2', now) === 'not_yours', 'nobody else may, an owner included');
check(P.connectRefusal({ ...usedRow, status: 'OPENED', usedAt: null, rustdeskId: null }, 'u1', now) === 'not_used', 'not before the person sent their ID');
check(P.connectRefusal({ ...usedRow, status: 'REVOKED' }, 'u1', now) === 'not_used', 'not once revoked');
check(P.connectRefusal({ ...usedRow, usedAt: at(-P.CONNECT_WINDOW_MS - 1) }, 'u1', now) === 'window_passed' && P.CONNECT_WINDOW_MS === 3_600_000, 'not more than an hour after');
check(P.displayName({ firstName: 'Ada', lastName: 'Lovelace' }) === 'Ada Lovelace' && P.displayName({ firstName: null, lastName: null }) === 'Your technician' && P.displayName(null) === 'Your technician', 'the person sees a name, or "Your technician"; the select carries no email');

// ── The service, against an in-memory store ─────────────────────────────────
function matches(r, w) {
  for (const [k, v] of Object.entries(w)) {
    if (k === 'OR') { if (!v.some((x) => matches(r, x))) return false; continue; }
    if (v && typeof v === 'object' && !(v instanceof Date)) {
      if ('in' in v && !v.in.includes(r[k])) return false;
      if ('gt' in v && !(r[k] > v.gt)) return false;
      if ('lte' in v && !(r[k] <= v.lte)) return false;
      if ('lt' in v && !(r[k] < v.lt)) return false;
      continue;
    }
    if (r[k] !== v) return false;
  }
  return true;
}
function world(opts = {}) {
  const rows = []; const audit = []; let auditFails = opts.auditFails ?? false; let n = 0;
  const inv = {
    async create({ data }) { const r = { id: `inv${++n}`, status: 'CREATED', openedAt: null, usedAt: null, rustdeskId: null, revokedAt: null, expiredAt: null, sessionId: null, ...data }; rows.push(r); return { id: r.id, tenantId: r.tenantId, customerId: r.customerId }; },
    async count({ where }) { return rows.filter((r) => matches(r, where)).length; },
    async findUnique({ where }) {
      const r = rows.find((x) => x.tokenHash === where.tokenHash);
      return r ? { ...r, createdBy: { firstName: 'Tess', lastName: 'Tech', status: 'ACTIVE' }, customer: { name: 'Acme', isActive: true, quickConnectEnabled: true }, tenant: { name: 'MSP', branding: null } } : null;
    },
    async findFirst({ where }) { return rows.find((r) => matches(r, where)) ?? null; },
    async findMany({ where }) { return rows.filter((r) => matches(r, where)).map((r) => ({ ...r, createdBy: { firstName: 'Tess', lastName: 'Tech', email: 'tess@test.invalid' }, customer: { name: 'Acme' } })); },
    async updateMany({ where, data }) {
      // One await before the write, so racing callers interleave like real ones.
      await null;
      const hit = rows.filter((r) => matches(r, where));
      for (const r of hit) Object.assign(r, data);
      return { count: hit.length };
    },
    async update({ where, data }) { const r = rows.find((x) => x.id === where.id); Object.assign(r, data); return r; },
    async deleteMany() { return { count: 0 }; },
  };
  // 0.246.1 (§245): the people a revoker's name is looked up among, with their memberships.
  const people = opts.people ?? [];
  let userQueries = 0;
  const prisma = {
    supportInvitation: inv,
    user: {
      async findMany({ where, select }) {
        userQueries++;
        return people.filter((u) => where.id.in.includes(u.id)).map((u) => ({
          id: u.id, firstName: u.firstName, lastName: u.lastName, email: u.email,
          memberships: u.memberships.filter((c) => select.memberships.where.customerId.in.includes(c)).map((customerId) => ({ customerId })),
        }));
      },
    },
    customer: { async findUnique({ where }) { return { id: where.id, tenantId: 't1' }; } },
    activityLog: { async create({ data }) { if (auditFails) throw new Error('refused'); audit.push(data); } },
    async $transaction(fn) {
      // Roll back the rows on a throw: snapshot and restore.
      const snap = rows.map((r) => ({ ...r })); const a = audit.length;
      try { return await fn(prisma); } catch (e) { rows.splice(0, rows.length, ...snap); audit.length = a; throw e; }
    },
  };
  const auditSvc = { entry: (p) => ({ action: p.action, tenantId: p.tenantId, customerId: p.customerId, actorId: p.actorId ?? null, actorIp: p.actorIp ?? null, resource: p.resource, resourceId: p.resourceId, metadata: p.meta }), async log(p) { if (!auditFails) audit.push(auditSvc.entry(p)); } };
  const acl = {
    requireScope(a, b) { if (b && b !== a.businessId && !a.isPlatformAdmin) { const e = new Error('cross'); e.status = 403; throw e; } return b ?? a.businessId; },
    businessWhere(a) { return a.isPlatformAdmin ? {} : { customerId: a.businessId }; },
    isBusinessOwner(a) { return !!a.owner; },
    can(a, cap) { return a.isPlatformAdmin || (a.capabilities ?? []).includes(cap); },
  };
  // 0.244.1 (§241): the actor a maker is rebuilt as. `lost` holds the users who no longer reach the customer.
  const lost = new Set();
  const actors = { async contextFor(userId, tenantId, businessId) { return lost.has(userId) ? { userId, tenantId, businessId: 'elsewhere', isPlatformAdmin: false, capabilities: ['support:quick_connect'] } : { userId, tenantId, businessId, isPlatformAdmin: false, capabilities: ['support:quick_connect'] }; } };
  let listener = null;
  const revocations = { on(_n, fn) { listener = fn; } };
  const platform = { async get() { return { quickConnectEnabled: true }; }, async availableClients() { return [{ os: 'windows', label: 'Windows', path: '/api/v1/public/quick-connect/download/windows' }]; } };
  const rustdesk = { async serverConfig() { return { host: 'relay.example.com', key: 'K'.repeat(43) + '=' }; } };
  const containment = { async assertOpen() {} };
  const qc = { async refusalIn() { return null; }, async connectInvitation(_a, i) { return { sessionId: 's1', rustdeskId: i.rustdeskId, password: null, launchUri: `rustdesk://connection/new/${i.rustdeskId}` }; } };
  const svc = new SupportInvitationsService(prisma, auditSvc, acl, platform, rustdesk, containment, qc, actors, revocations);
  return { svc, rows, audit, lost, emit: (e) => listener?.(e), setAuditFails: (v) => { auditFails = v; }, userQueries: () => userQueries };
}
const tech = { userId: 'u1', businessId: 'c1', tenantId: 't1', isPlatformAdmin: false, capabilities: ['support:quick_connect'], ip: '203.0.113.9' };
const actions = (w) => w.audit.map((a) => a.action);
const status = async (p) => { try { await p; return 200; } catch (e) { return e.status ?? e.getStatus?.() ?? 500; } };
review.setConfirmPolicy?.([]);

{
  const w = world();
  const made = await w.svc.create(tech, { expiresInMinutes: 30, contactName: 'Pat' }, null);
  const row = w.rows[0];
  check(made.token && made.path === `/support/invite#${made.token}`, 'the link carries the token in its fragment, never its path');
  check(row.tokenHash === sha(made.token) && !J(row).includes(made.token), 'the row holds the SHA-256 and never the token');
  check(!J(w.audit).includes(made.token) && !J(w.audit).includes(row.tokenHash), 'no audit row carries the token or its digest');
  check(row.customerId === 'c1' && row.createdById === 'u1' && row.expiresAt - row.createdAt === 30 * 60_000, 'bound to its maker and customer, expiring 30 minutes after it was made');
  check(J(actions(w)) === J(['SUPPORT_INVITATION_CREATED']), 'created is audited');

  const opened = await w.svc.publicOpen(made.token, '198.51.100.1');
  check(opened.technician === 'Tess Tech' && opened.organization === 'MSP' && opened.customerName === 'Acme' && !J(opened).includes('@'), 'the page names the technician and the organization, and carries no email');
  check(opened.relay?.host === 'relay.example.com' && !/password|secret|token/i.test(J(opened)), 'the page carries the relay host and public key and nothing secret');
  await w.svc.publicOpen(made.token, '198.51.100.1');
  check(actions(w).filter((a) => a === 'SUPPORT_INVITATION_OPENED').length === 1 && row.status === 'OPENED', 'opened is audited once, however often the page is opened');

  check(await status(w.svc.publicAccept(made.token, { rustdeskId: '123 456 789', acknowledged: false })) === 400 && row.status === 'OPENED', 'no acknowledgement: refused, and the link is not used');
  check(await status(w.svc.publicAccept(made.token, { rustdeskId: 'abc', acknowledged: true })) === 400 && row.status === 'OPENED', 'a mistyped ID: refused, and the link is not used');
  const ok = await w.svc.publicAccept(made.token, { rustdeskId: '123 456 789', acknowledged: true }, '198.51.100.1');
  check(ok.accepted && row.status === 'USED' && row.rustdeskId === '123456789', 'the first accept uses the link and records the ID');
  check(await status(w.svc.publicAccept(made.token, { rustdeskId: '987654321', acknowledged: true })) === 410 && row.rustdeskId === '123456789', 'a second accept is refused (410) and changes nothing');
  check(await status(w.svc.publicOpen(made.token)) === 410, 'the used link no longer opens');
  check(actions(w).filter((a) => a === 'SUPPORT_INVITATION_USED').length === 1 && actions(w).filter((a) => a === 'SUPPORT_INVITATION_REFUSED').length === 2, 'one USED row; each refusal of the known link is audited');

  const c = await w.svc.connect(tech, row.id);
  check(c.rustdeskId === '123456789' && row.sessionId === 's1', 'its maker connects with the ID through Quick Connect');
  check(await status(w.svc.connect({ ...tech, userId: 'u2', owner: true }, row.id)) === 403, 'another person, an owner included, may not connect with it');
}

{
  const w = world();
  const made = await w.svc.create(tech, {}, null);
  const results = await Promise.allSettled(Array.from({ length: 8 }, (_, i) => w.svc.publicAccept(made.token, { rustdeskId: `11122233${i}`, acknowledged: true })));
  check(results.filter((r) => r.status === 'fulfilled').length === 1, 'eight racing accepts: exactly one succeeds', J(results.map((r) => r.status)));
  check(actions(w).filter((a) => a === 'SUPPORT_INVITATION_USED').length === 1, 'and exactly one USED audit row');
  check(w.rows[0].expiresAt - w.rows[0].createdAt === 30 * 60_000, 'no expiry given: 30 minutes');
}

{
  const w = world();
  const made = await w.svc.create(tech, { expiresInMinutes: 5 }, null);
  const r = w.rows[0];
  r.expiresAt = new Date(Date.now() - 1);
  check(await status(w.svc.publicOpen(made.token)) === 410 && r.status === 'EXPIRED', 'an expired link is refused (410) and marked EXPIRED');
  check(await status(w.svc.publicAccept(made.token, { rustdeskId: '123456789', acknowledged: true })) === 410 && r.rustdeskId === null, 'and cannot be used');
  check(actions(w).filter((a) => a === 'SUPPORT_INVITATION_EXPIRED').length === 1, 'expired is audited once');
  const w2 = world();
  await w2.svc.create(tech, {}, null);
  w2.rows[0].expiresAt = new Date(Date.now() - 1);
  const s = await w2.svc.sweep();
  check(s.expired === 1 && w2.rows[0].status === 'EXPIRED' && actions(w2).includes('SUPPORT_INVITATION_EXPIRED'), 'the sweep expires it with its row');
}

{
  const w = world();
  const made = await w.svc.create(tech, {}, null);
  await w.svc.revoke(tech, w.rows[0].id);
  check(w.rows[0].status === 'REVOKED' && actions(w).includes('SUPPORT_INVITATION_REVOKED'), 'revoking is audited');
  check(await status(w.svc.publicOpen(made.token)) === 410 && await status(w.svc.publicAccept(made.token, { rustdeskId: '123456789', acknowledged: true })) === 410, 'a revoked link neither opens nor is used');
  check(await status(w.svc.revoke(tech, w.rows[0].id)) === 409, 'revoking twice is a conflict');
  const m2 = await w.svc.create(tech, {}, null);
  await w.svc.publicAccept(m2.token, { rustdeskId: '123456789', acknowledged: true });
  await w.svc.revoke(tech, w.rows[1].id);
  check(await status(w.svc.connect(tech, w.rows[1].id)) === 409, 'revoking a used invitation ends its connect window');
}

{
  const w = world();
  const before = J(w.audit);
  for (const t of ['a'.repeat(43), 'short', null, 42, '../../etc/passwd']) check(await status(w.svc.publicOpen(t)) === 410, `unknown token ${J(t)?.slice(0, 10)}: 410`);
  check(J(w.audit) === before, 'an unknown token writes nothing');
}

{
  const w = world();
  const made = await w.svc.create(tech, {}, null);
  w.setAuditFails(true);
  const s = await w.svc.publicAccept(made.token, { rustdeskId: '123456789', acknowledged: true }).catch((e) => e);
  check(s?.response?.code === 'AUDIT_UNAVAILABLE' && w.rows[0].status === 'CREATED' && w.rows[0].rustdeskId === null, 'a refused audit row undoes the use: AUDIT_UNAVAILABLE, the link still live');
  check(await status(w.svc.create(tech, {}, null)) === 503 && w.rows.length === 1, 'and no invitation is made without its row');
  w.setAuditFails(false);
  check((await w.svc.publicAccept(made.token, { rustdeskId: '123456789', acknowledged: true })).accepted, 'once the audit log is back, the link works');
}

{
  const w = world();
  check(await status(w.svc.create(tech, { expiresInMinutes: 121 }, null)) === 400 && await status(w.svc.create(tech, { expiresInMinutes: 4 }, null)) === 400 && w.rows.length === 0, 'an expiry outside 5..120 minutes is refused, never clamped');
  check(await status(w.svc.create(tech, { businessId: 'c2' }, null)) === 403 && w.rows.length === 0, 'another customer is refused, and nothing is made');
  check(await status(w.svc.create({ ...tech, machine: { keyId: 'k' } }, {}, null)) === 403, 'an API key cannot make one');
  review.setConfirmPolicy([{ key: 'support.invitation', value: 'ask' }]);
  const su = await w.svc.create(tech, {}, null).catch((e) => e);
  check(su?.response?.code === 'STEP_UP_REQUIRED' && su.response.action === 'support.invitation' && w.rows.length === 0, 'with the policy asking, no fresh confirmation: STEP_UP_REQUIRED, nothing made');
  check(!!(await w.svc.create(tech, {}, 'password')).token, 'with a fresh confirmation it is made');
  w.rows.length = 0;
  review.setConfirmPolicy([]);
  for (let i = 0; i < 10; i++) await w.svc.create(tech, {}, null);
  check(await status(w.svc.create(tech, {}, null)) === 409, 'at most ten live invitations per technician');
}

// ── 0.244.1 (§241): the maker leaving ──────────────────────────────────────
{
  const w = world();
  w.svc.onModuleInit(); w.svc.onModuleDestroy();
  const a = await w.svc.create(tech, {}, null);
  const b = await w.svc.create(tech, {}, null);
  const other = await w.svc.create({ ...tech, userId: 'u2' }, {}, null);
  w.lost.add('u1');
  check(await status(w.svc.publicOpen(a.token)) === 410 && w.rows.find((r) => r.id === a.id).status === 'CREATED'
    && w.audit.some((x) => x.action === 'SUPPORT_INVITATION_REFUSED' && x.metadata?.reason === 'unavailable'), 'a maker who no longer reaches the customer: the link is refused at open (unavailable), not revoked');
  await w.emit({ userId: 'u1', customerId: 'c1', trigger: 'user_moved', actorId: 'admin1' });
  const rv = w.audit.filter((x) => x.action === 'SUPPORT_INVITATION_REVOKED');
  check([a.id, b.id].every((id) => w.rows.find((r) => r.id === id).status === 'REVOKED') && rv.length === 2
    && rv.every((x) => x.actorId === 'admin1' && x.metadata?.reason === 'access_lost' && x.metadata?.trigger === 'user_moved' && x.metadata?.technicianId === 'u1'), 'an access-loss event revokes their waiting invitations, each audited with the reason and the trigger');
  check(w.rows.find((r) => r.id === other.id).status === 'CREATED', 'another technician\'s invitation is untouched');
  await w.emit({ userId: 'u2', customerId: 'c1', trigger: 'capabilities_narrowed', actorId: 'owner1' });
  check(w.rows.find((r) => r.id === other.id).status === 'CREATED', 'a loss that leaves Quick Connect in the customer revokes nothing');
  const n = await w.svc.withdrawForPerson('u2', { customerId: 'c1', reason: 'offboarding', actorId: 'owner1', onlyIfLost: false });
  check(n === 1 && w.rows.find((r) => r.id === other.id).status === 'REVOKED' && w.audit.at(-1).metadata?.reason === 'offboarding', 'offboarding revokes outright, with the reason offboarding');
}

// ── 0.246.1 (§245): why it was revoked, by whom, said in the list ───────────
{
  const { REVOCATION_TRIGGERS } = require(join(dist, 'offboarding/access-revocation-events.js'));
  check(J([...P.REVOKE_REASONS]) === J(['manual', 'offboarding', 'access_lost']), 'three reasons: manual, offboarding, access_lost');
  const missing = REVOCATION_TRIGGERS.filter((t) => typeof P.REVOKE_TRIGGER_WORDS?.[t] !== 'string' || !P.REVOKE_TRIGGER_WORDS[t]);
  check(missing.length === 0, 'every access-loss trigger has its words', J(missing));
  check(!Object.values(P.REVOKE_TRIGGER_WORDS ?? {}).some((w) => /\bcustomer|\bdevice/i.test(w)), 'the words say business and computer, never customer or device');
  check(P.revokeReasonText?.('manual', null) === 'Revoked from the invitations list.', 'manual: revoked from the list');
  check(P.revokeReasonText?.('offboarding', 'offboarding') === 'Revoked when the technician who made it was offboarded.', 'offboarding: the technician was offboarded');
  check(P.revokeReasonText?.('access_lost', 'user_moved') === 'Revoked when the technician who made it lost access: they were moved to another business.', 'access_lost with its trigger, in words');
  check(P.revokeReasonText?.('access_lost', 'something_new') === 'Revoked when the technician who made it lost access.' && P.revokeReasonText?.('access_lost', null) === 'Revoked when the technician who made it lost access.', 'access_lost with an unknown or no trigger: no words invented for it');
  for (const r of [null, undefined, '', 'bogus', 'MANUAL']) check(P.revokeReasonText?.(r, 'user_moved') === null, `no reason recorded (${J(r)}): no sentence`);
  check(P.storedRevokeTrigger?.('user_moved') === 'user_moved' && P.storedRevokeTrigger?.('User-Moved') === null && P.storedRevokeTrigger?.('a'.repeat(65)) === null && P.storedRevokeTrigger?.(undefined) === null, 'a trigger is stored only in the shape the database allows');
  const by = (o) => P.revokerFor?.({ revokedById: 'x', reason: 'manual', viewerId: 'v', makerId: 'm', makerName: 'Tess Tech', visibleName: null, ...o });
  check(by({ revokedById: 'v' })?.kind === 'you' && by({ revokedById: 'v' }).text === 'you', 'revoked by the viewer: "you"');
  check(by({ revokedById: 'm' })?.kind === 'maker' && by({ revokedById: 'm' }).name === 'Tess Tech', 'by the maker: their name, already on the row');
  check(by({ visibleName: 'Olive Owner' })?.kind === 'person' && by({ visibleName: 'Olive Owner' }).name === 'Olive Owner', 'by someone the viewer may see: their name');
  check(by({})?.kind === 'administrator' && by({}).text === 'an administrator' && by({}).name === null, 'by anyone else: "an administrator", no name');
  check(by({ revokedById: null, reason: 'access_lost' })?.kind === 'system' && by({ revokedById: null, reason: 'access_lost' }).text === 'the system', 'by no one, with a reason: "the system"');
  check(by({ revokedById: null, reason: null }) === null, 'by no one and no reason (before 0.246.1): not known, nobody named');

  // The writes: the reason with the status, in the audit row's transaction.
  const w = world({ people: [
    { id: 'owner1', firstName: 'Olive', lastName: 'Owner', email: 'o@test.invalid', memberships: ['c1'] },
    { id: 'admin1', firstName: 'Ada', lastName: 'Admin', email: 'a@test.invalid', memberships: [] },
  ] });
  w.svc.onModuleInit(); w.svc.onModuleDestroy();
  const m = await w.svc.create(tech, {}, null);
  const byOwner = await w.svc.create(tech, {}, null);
  const byAdmin = await w.svc.create(tech, {}, null);
  const old = await w.svc.create(tech, {}, null);
  const row = (id) => w.rows.find((r) => r.id === id);
  await w.svc.revoke(tech, m.id);
  check(row(m.id).revokeReason === 'manual' && row(m.id).revokeTrigger === null && w.audit.at(-1).metadata?.reason === 'manual', 'a revocation by hand stores manual, and its audit row says so');
  await w.svc.revoke({ ...tech, userId: 'owner1', owner: true }, byOwner.id);
  await w.emit({ userId: 'u1', customerId: 'c1', trigger: 'user_moved', actorId: 'admin1' });
  w.lost.add('u1');
  await w.emit({ userId: 'u1', customerId: 'c1', trigger: 'user_moved', actorId: 'admin1' });
  check(row(byAdmin.id).revokeReason === 'access_lost' && row(byAdmin.id).revokeTrigger === 'user_moved', 'an access-loss revocation stores access_lost and its trigger');
  // A row revoked before 0.246.1: no reason on it.
  Object.assign(row(old.id), { status: 'REVOKED', revokedAt: new Date(), revokedById: 'owner1', revokeReason: undefined, revokeTrigger: undefined });
  const w2 = world();
  const f = await w2.svc.create(tech, {}, null);
  w2.setAuditFails(true);
  const e = await w2.svc.revoke(tech, f.id).catch((x) => x);
  check(e?.response?.code === 'AUDIT_UNAVAILABLE' && w2.rows[0].status === 'CREATED' && w2.rows[0].revokeReason === undefined, 'a refused audit row undoes the revocation and its reason together');
  w2.setAuditFails(false);
  const n = await w2.svc.withdrawForPerson('u1', { customerId: 'c1', reason: 'offboarding', trigger: 'offboarding', actorId: 'owner1', onlyIfLost: false });
  check(n === 1 && w2.rows[0].revokeReason === 'offboarding' && w2.rows[0].revokeTrigger === 'offboarding', 'offboarding stores offboarding');

  // The list, as each viewer may be told.
  const tl = await w.svc.list(tech);
  const e1 = (id) => tl.find((x) => x.id === id)?.revocation;
  check(e1(m.id)?.by?.kind === 'you' && e1(m.id).reasonText === 'Revoked from the invitations list.' && e1(m.id).at instanceof Date, 'the maker: by you, from the list, with when');
  check(e1(byOwner.id)?.by?.kind === 'administrator' && !J(e1(byOwner.id)).includes('Olive'), 'a technician without users:view: the owner is "an administrator"');
  check(e1(byAdmin.id)?.reason === 'access_lost' && e1(byAdmin.id).trigger === 'user_moved' && e1(byAdmin.id).by?.kind === 'administrator', 'access lost, the path, and "an administrator"');
  check(e1(old.id)?.reason === null && e1(old.id).reasonText === null && e1(old.id).trigger === null, 'a row from before reads Revoked, with no reason');
  check(w.userQueries() === 0, 'without users:view no person is looked up at all');
  const ol = await w.svc.list({ ...tech, userId: 'owner2', owner: true, capabilities: ['support:quick_connect', 'users:view'] });
  const oe = (id) => ol.find((x) => x.id === id)?.revocation;
  check(oe(byOwner.id)?.by?.kind === 'person' && oe(byOwner.id).by.name === 'Olive Owner', 'with users:view, a member of the business is named');
  check(oe(byAdmin.id)?.by?.kind === 'administrator' && !J(oe(byAdmin.id)).includes('Ada'), '…someone who is no member of it is not');
  check(oe(m.id)?.by?.kind === 'maker' && oe(m.id).by.name === 'Tess Tech', '…and the maker is named as on the row');
  check(w.userQueries() === 1, 'one lookup for the whole list, bounded by its rows', String(w.userQueries()));
  const al = await w.svc.list({ ...tech, userId: 'pa', isPlatformAdmin: true, owner: true });
  check(al.find((x) => x.id === byAdmin.id)?.revocation?.by?.name === 'Ada Admin', 'a Platform Admin sees every name');
  check(tl.filter((x) => x.status !== 'REVOKED').every((x) => x.revocation === null), 'an invitation that is not revoked carries no revocation');
}

// ── Sources ─────────────────────────────────────────────────────────────────
const svcSrc = readFileSync(join(here, '..', 'src/support-invitations/support-invitations.service.ts'), 'utf8');
const ctl = readFileSync(join(here, '..', 'src/support-invitations/support-invitations.controller.ts'), 'utf8');
const mig = readFileSync(join(here, '..', 'prisma/migrations/0187_support_invitations/migration.sql'), 'utf8');
const mig193 = readFileSync(join(here, '..', 'prisma/migrations/0193_support_invitation_revoke_reason/migration.sql'), 'utf8');
check(/ADD COLUMN "revokeReason" TEXT;/.test(mig193) && /ADD COLUMN "revokeTrigger" TEXT;/.test(mig193) && /"revokeReason" IN \('manual', 'offboarding', 'access_lost'\) AND "status" = 'REVOKED'/.test(mig193) && !/UPDATE "SupportInvitation"/.test(mig193), '0193: the reason and trigger columns, the vocabulary held by the database, and no backfill');
check(/CHECK \("tokenHash" ~ '\^\[0-9a-f\]\{64\}\$'\)/.test(mig) && /"expiresAt" <= "createdAt" \+ INTERVAL '120 minutes'/.test(mig) && /CREATE UNIQUE INDEX "SupportInvitation_tokenHash_key"/.test(mig), '0184: a digest only, unique, and an expiry no later than 120 minutes after creation');
check(/@Post\('open'\)\s*\n\s*@Public\(\)\s*\n\s*@RateLimit\(20\)/.test(ctl) && /@Post\('accept'\)\s*\n\s*@Public\(\)\s*\n\s*@RateLimit\(5\)/.test(ctl), 'the two public routes are rate-limited (20 and 5 a minute)');
check(/assertFresh\(freshMethod, \{ action: 'support\.invitation'/.test(svcSrc) && /@StepUp\('support\.invitation'\)/.test(ctl), 'making one asks for a fresh confirmation under support.invitation');

console.log(`${failures.length ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${failures.length} failed\x1b[0m`);
if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
