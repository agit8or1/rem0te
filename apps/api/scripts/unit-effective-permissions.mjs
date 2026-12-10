#!/usr/bin/env node
// Tests for effective permissions (0.172, §162, rbac.effective-permissions),
// run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-effective-permissions.mjs
//
// The view must never be a second implementation of the access rules. So
// this test builds the real AccessControlService over an in-memory database
// and, for a matrix of actors (Platform Admin, Business Owner, Business Users
// with stored, legacy, device-granted, expired and company-wide access,
// technicians with a whole-customer grant and with split named grants, and
// another customer's owner), compares every answer with the real guards
// asked directly:
//
//   held on the customer  == CapabilitiesGuard.canActivate (the route guard)
//                            on the person's own JWT payload
//   allowed on a device   == the guard AND assertEndpointInScope(person, D,
//                            capability for a technician) — the :id rule
//   a site's count        == the number of its devices the per-id rule allows
//
// and with a hand-written table of known truths, so both cannot be wrong
// together. Also: who may read (Platform Admin everyone; a Business Owner
// their own customer's people only; nobody else), and the module is read
// only (no create, update, delete or audit). No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const { AccessControlService } = dist('rbac', 'access-control.service.js');
const { CapabilitiesGuard } = dist('common', 'guards', 'capabilities.guard.js');
const { effectiveCapabilities, ALL_BUSINESS_CAPABILITIES, PLATFORM_ONLY_CAPABILITIES } = dist('rbac', 'capabilities.js');
const { EffectivePermissionsService } = dist('effective-permissions', 'effective-permissions.service.js');
const E = dist('effective-permissions', 'explain.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const statusOf = (e) => e?.getStatus?.() ?? e?.status ?? null;
const thrown = async (fn) => { try { await fn(); return null; } catch (e) { return e; } };

// ── An in-memory database the real ACL runs against ─────────────────────────
const NOW = new Date('2026-12-10T12:00:00.000Z');
const PAST = new Date('2026-11-01T00:00:00.000Z');
const T = 'tenant-aaaa1';
const A = 'biz-aaaaaaaa', B = 'biz-bbbbbbbb';
const db = {
  customer: [{ id: A, name: 'Alpha', tenantId: T, isActive: true }, { id: B, name: 'Beta', tenantId: T, isActive: true }],
  site: [{ id: 'site-one-1', name: 'One', customerId: A }, { id: 'site-two-2', name: 'Two', customerId: A }],
  endpoint: [
    { id: 'ep-wide-001', name: 'wide', hostname: 'WIDE', customerId: A, tenantId: T, siteId: 'site-one-1', status: 'ACTIVE', accessMode: 'COMPANY_WIDE' },
    { id: 'ep-grant-02', name: 'grant', hostname: 'GRANT', customerId: A, tenantId: T, siteId: 'site-one-1', status: 'ACTIVE', accessMode: 'ASSIGNED_USERS' },
    { id: 'ep-other-03', name: 'other', hostname: 'OTHER', customerId: A, tenantId: T, siteId: 'site-two-2', status: 'ACTIVE', accessMode: 'ASSIGNED_USERS' },
    { id: 'ep-betaa-04', name: 'beta', hostname: 'BETA', customerId: B, tenantId: T, siteId: null, status: 'ACTIVE', accessMode: 'COMPANY_WIDE' },
  ],
  computerAccess: [
    { endpointId: 'ep-grant-02', userId: 'u-bu-stored', startsAt: null, expiresAt: null, schedule: null },
    { endpointId: 'ep-other-03', userId: 'u-bu-expire', startsAt: null, expiresAt: PAST, schedule: null },
  ],
  user: [], membership: [], technicianAssignment: [],
};
const person = (id, extra = {}) => db.user.push({ id, email: `${id}@example.com`, firstName: null, lastName: null, status: 'ACTIVE', isPlatformAdmin: false, ...extra });
const member = (userId, customerId, roleType, capabilities = []) => db.membership.push({ userId, customerId, isActive: true, capabilities, role: { type: roleType } });

// The people. A technician's context is what the actor resolver builds from
// their assignments; here it is written out, with one source per grant.
person('u-admin-pa', { isPlatformAdmin: true });
person('u-owner-a1'); member('u-owner-a1', A, 'BUSINESS_OWNER');
person('u-bu-stored'); member('u-bu-stored', A, 'BUSINESS_USER', ['computers:view', 'computers:connect']);
person('u-bu-legacy'); member('u-bu-legacy', A, 'READ_ONLY', []);
person('u-bu-expire'); member('u-bu-expire', A, 'BUSINESS_USER', ['computers:view']);
person('u-tech-whole'); person('u-tech-split'); person('u-tech-conn');
person('u-owner-b1'); member('u-owner-b1', B, 'BUSINESS_OWNER');
db.technicianAssignment.push({ userId: 'u-tech-whole', customerId: A, revokedAt: null, group: null }, { userId: 'u-tech-split', customerId: A, revokedAt: null, group: null }, { userId: 'u-tech-conn', customerId: A, revokedAt: null, group: null });
const src = (id, caps, endpointIds, extra = {}) => ({ assignmentId: id, via: 'DIRECT', groupName: null, capabilities: caps, endpointIds, presetId: null, presetTier: null, presetPolicy: null, expiresAt: null, schedule: null, ...extra });
const tech = (sources) => ({
  businessId: A, businessName: 'Alpha',
  capabilities: [...new Set(sources.flatMap((s) => s.capabilities))],
  endpointIds: sources.some((s) => s.endpointIds === null) ? null : [...new Set(sources.flatMap((s) => s.endpointIds))],
  sources,
});
const own = (userId) => db.membership.find((m) => m.userId === userId) ?? null;
const ctxOf = (userId) => {
  const u = db.user.find((x) => x.id === userId);
  const m = own(userId);
  const technician = userId === 'u-tech-whole' ? tech([src('asg-whole-1', ['computers:view', 'computers:connect'], null, { presetTier: 'L1' })])
    : userId === 'u-tech-split' ? tech([src('asg-split-1', ['computers:view', 'computers:connect'], ['ep-grant-02']), src('asg-split-2', ['computers:view'], ['ep-other-03'])])
    // 0.175 (rbac.split-grant-device-read): connect only on one device, view only on another.
    : userId === 'u-tech-conn' ? tech([src('asg-conn-1', ['computers:connect', 'computers:edit'], ['ep-grant-02']), src('asg-conn-2', ['computers:view'], ['ep-other-03'])])
    : null;
  const roleType = m?.role.type ?? null;
  const capabilities = technician ? technician.capabilities : effectiveCapabilities({ isPlatformAdmin: u.isPlatformAdmin, roleType, capabilities: m?.capabilities ?? [] });
  return {
    userId, email: u.email, tenantId: T, businessId: u.isPlatformAdmin ? A : technician ? A : m?.customerId ?? null,
    isPlatformAdmin: u.isPlatformAdmin, roleType: technician ? null : roleType, capabilities, ownBusinessId: m?.customerId ?? null,
    technician, assignedBusinessIds: technician ? [A] : [], platformPermissions: [],
  };
};

// A small Prisma where-evaluator: equality, null, in / not / lte / gt, AND, OR, relation `some`.
const opMatch = (v, cond) => {
  if (cond === null || typeof cond !== 'object' || cond instanceof Date) return (v ?? null) === cond || (v instanceof Date && cond instanceof Date && +v === +cond);
  for (const [op, x] of Object.entries(cond)) {
    if (op === 'in') { if (!x.includes(v)) return false; }
    else if (op === 'not') { if (x !== null && typeof x === 'object' ? opMatch(v, x) : v === x) return false; }
    else if (op === 'lte') { if (!(v !== null && +v <= +x)) return false; }
    else if (op === 'gt') { if (!(v !== null && +v > +x)) return false; }
    else if (op === 'gte') { if (!(v !== null && +v >= +x)) return false; }
    else return null;
  }
  return true;
};
const match = (row, where, table) => {
  for (const [k, cond] of Object.entries(where ?? {})) {
    if (k === 'AND') { if (!cond.every((w) => match(row, w, table))) return false; continue; }
    if (k === 'OR') { if (!cond.some((w) => match(row, w, table))) return false; continue; }
    if (table === 'endpoint' && k === 'computerAccess') {
      const rows = db.computerAccess.filter((c) => c.endpointId === row.id);
      if (!rows.some((c) => match(c, cond.some, 'computerAccess'))) return false; continue;
    }
    const v = row[k];
    if (v && typeof v === 'object' && !(v instanceof Date) && !Array.isArray(v)) { if (!match(v, cond, k)) return false; continue; }
    const r = opMatch(v, cond);
    if (r === null) throw new Error(`unsupported where on ${table}.${k}: ${JSON.stringify(cond)}`);
    if (!r) return false;
  }
  return true;
};
const writes = [];
const tableOf = (name, rows) => ({
  findUnique: async ({ where }) => rows().find((r) => match(r, where, name)) ?? null,
  findFirst: async ({ where }) => rows().find((r) => match(r, where, name)) ?? null,
  findMany: async ({ where, take }) => rows().filter((r) => match(r, where, name)).slice(0, take ?? 1e9),
  count: async ({ where }) => rows().filter((r) => match(r, where, name)).length,
  create: async () => { writes.push(name); }, update: async () => { writes.push(name); }, updateMany: async () => { writes.push(name); }, delete: async () => { writes.push(name); }, upsert: async () => { writes.push(name); },
});
const membershipRows = () => db.membership.map((m) => ({ ...m, user: db.user.find((u) => u.id === m.userId) }));
const assignmentRows = () => db.technicianAssignment;
const prisma = {
  customer: tableOf('customer', () => db.customer), site: tableOf('site', () => db.site), endpoint: tableOf('endpoint', () => db.endpoint),
  computerAccess: tableOf('computerAccess', () => db.computerAccess), user: tableOf('user', () => db.user),
  membership: tableOf('membership', membershipRows), technicianAssignment: tableOf('technicianAssignment', assignmentRows),
  activityLog: tableOf('activityLog', () => []),
};
const acl = new AccessControlService(prisma);
const actors = { contextFor: async (userId) => ctxOf(userId) };
const technicians = { resolve: async (userId) => ({ scopes: [], inactive: userId === 'u-tech-split' ? [{ businessId: A, assignmentId: 'asg-split-old', via: 'DIRECT', groupName: null, presetTier: null, inactiveReason: 'expired', capabilities: ['computers:connect'] }] : [] }) };
const svc = new EffectivePermissionsService(prisma, acl, actors, technicians);

// The route guard, as a request from this person would meet it.
const guardHolds = (ctx, cap) => {
  const payload = { sub: ctx.userId, email: ctx.email, tenantId: ctx.tenantId, businessId: ctx.businessId, isPlatformAdmin: ctx.isPlatformAdmin, roleType: ctx.roleType, capabilities: ctx.technician ? ctx.capabilities : own(ctx.userId)?.capabilities ?? [], technician: ctx.technician };
  const guard = new CapabilitiesGuard({ getAllAndOverride: () => [cap] });
  const context = { getHandler: () => null, getClass: () => null, switchToHttp: () => ({ getRequest: () => ({ user: payload }) }) };
  try { return guard.canActivate(context) === true; } catch { return false; }
};
const perIdAllows = async (ctx, cap, id) => guardHolds(ctx, cap) && !(await thrown(() => acl.assertEndpointInScope(ctx, id, ctx.technician ? cap : null)))
  // Connect (authorizeConnect) also reaches a technician's computer through a
  // View devices grant (canReachEndpoint with computers:view).
  && (!(ctx.technician && cap === 'computers:connect') || !(await thrown(() => acl.assertEndpointInScope(ctx, id, 'computers:view'))));

const PA = ctxOf('u-admin-pa');
const PEOPLE_A = ['u-admin-pa', 'u-owner-a1', 'u-bu-stored', 'u-bu-legacy', 'u-bu-expire', 'u-tech-whole', 'u-tech-split', 'u-tech-conn'];
const DEVICES_A = ['ep-wide-001', 'ep-grant-02', 'ep-other-03'];
const CAPS = ['computers:view', 'computers:connect', 'computers:edit', 'users:manage'].filter((c) => E.EVERY_CAPABILITY.includes(c));

// ── 1. Every answer is the real guards' answer ─────────────────────────────
for (const uid of PEOPLE_A) {
  const ctx = ctxOf(uid);
  for (const dev of DEVICES_A) {
    const a = await svc.explain(PA, { userId: uid, businessId: A, endpointId: dev }, NOW);
    for (const row of a.capabilities) {
      const held = guardHolds(ctx, row.capability);
      check(`${uid} ${row.capability}: held on the customer is the route guard's answer`, row.customer.held === held, `${row.customer.held} vs ${held}`);
      const allowed = await perIdAllows(ctx, row.capability, dev);
      check(`${uid} ${row.capability} on ${dev}: allowed is the :id rule's answer`, row.device.allowed === allowed, `${row.device.allowed} vs ${allowed}`);
      // 0.175: the device page (GET /endpoints/:id) asks for computers:view
      // through the grant on the device, so addressable is that rule's answer.
      const addressable = held && !(await thrown(() => acl.assertEndpointInScope(ctx, dev, 'computers:view')));
      check(`${uid} ${row.capability} on ${dev}: addressable is the device page's rule's answer`, row.device.addressable === addressable, `${row.device.addressable} vs ${addressable}`);
      if (row.capability === 'computers:view') {
        const listed = db.endpoint.some((e) => e.id === dev && match(e, { AND: [acl.endpointVisibilityWhere(ctx, A), acl.endpointRestrictionWhere(ctx, 'computers:view')] }, 'endpoint'));
        check(`${uid} on ${dev}: the device page opens exactly when the device list shows it`, row.device.addressable === (guardHolds(ctx, 'computers:view') && listed), `${row.device.addressable} vs listed ${listed}`);
      }
      if (row.device.allowed) check(`${uid} ${row.capability} on ${dev}: reachable now only if allowed and canReachEndpoint says so`,
        row.device.reachableNow === await acl.canReachEndpoint(ctx, db.endpoint.find((e) => e.id === dev), NOW, ctx.technician ? row.capability : null));
    }
  }
  for (const site of ['site-one-1', 'site-two-2']) {
    const a = await svc.explain(PA, { userId: uid, businessId: A, siteId: site }, NOW);
    for (const cap of CAPS) {
      const row = a.capabilities.find((c) => c.capability === cap);
      let n = 0;
      for (const d of db.endpoint.filter((e) => e.siteId === site)) if (await perIdAllows(ctx, cap, d.id)) n++;
      check(`${uid} ${cap} at ${site}: the list where and the :id rule agree on the count`, row.site.allowed === n, `${row.site.allowed} vs ${n}`);
    }
  }
}

// ── 2. Known truths, written out, so the guards and the view cannot both be wrong ──
const on = async (uid, dev, cap) => (await svc.explain(PA, { userId: uid, businessId: A, endpointId: dev }, NOW)).capabilities.find((c) => c.capability === cap).device;
const TRUTH = [
  ['u-admin-pa', 'ep-other-03', 'computers:connect', true],
  ['u-owner-a1', 'ep-other-03', 'computers:connect', true],
  ['u-bu-stored', 'ep-wide-001', 'computers:connect', true], // COMPANY_WIDE
  ['u-bu-stored', 'ep-grant-02', 'computers:connect', true], // their device grant
  ['u-bu-stored', 'ep-other-03', 'computers:view', false], // no grant
  ['u-bu-expire', 'ep-other-03', 'computers:view', false], // the grant expired
  ['u-bu-legacy', 'ep-wide-001', 'computers:view', true], // READ_ONLY translates to computers:view
  ['u-bu-legacy', 'ep-wide-001', 'computers:connect', false],
  ['u-tech-whole', 'ep-other-03', 'computers:connect', true],
  ['u-tech-split', 'ep-grant-02', 'computers:connect', true],
  ['u-tech-split', 'ep-other-03', 'computers:view', true],
  ['u-tech-split', 'ep-other-03', 'computers:connect', false], // capability and computer from different grants
  ['u-tech-split', 'ep-wide-001', 'computers:view', false],
  ['u-tech-conn', 'ep-grant-02', 'computers:connect', false], // connect needs a view grant on it too (authorizeConnect)
  ['u-tech-conn', 'ep-grant-02', 'computers:edit', true], // edit through its own grant
  ['u-tech-conn', 'ep-grant-02', 'computers:view', false], // no grant carries view on it
  ['u-tech-conn', 'ep-other-03', 'computers:view', true],
];
for (const [uid, dev, cap, want] of TRUTH) check(`truth: ${uid} ${cap} on ${dev} is ${want}`, (await on(uid, dev, cap)).allowed === want);
// The device page (GET /endpoints/:id) asks, from 0.175, for computers:view
// through the grant on the computer; split grants still make it differ from
// another capability's answer, both ways.
const ADDRESSABLE = [
  ['u-tech-split', 'ep-other-03', 'computers:connect', true, 'split_assignment'],
  ['u-tech-split', 'ep-wide-001', 'computers:connect', false, null],
  // 0.175: connect-only on ep-grant-02 no longer opens its device page (the
  // list hides it), and the view says why; view on ep-other-03 opens it.
  ['u-tech-conn', 'ep-grant-02', 'computers:edit', false, 'assignment_no_view'],
  ['u-tech-conn', 'ep-grant-02', 'computers:connect', false, null],
  ['u-tech-conn', 'ep-grant-02', 'computers:view', false, null],
  ['u-tech-conn', 'ep-other-03', 'computers:connect', true, 'split_assignment'],
  ['u-tech-conn', 'ep-other-03', 'computers:view', true, 'assignment'],
  ['u-bu-stored', 'ep-other-03', 'computers:view', false, null],
  ['u-bu-stored', 'ep-grant-02', 'computers:view', true, 'device_grant'],
];
for (const [uid, dev, cap, want, pathWant] of ADDRESSABLE) {
  const d = await on(uid, dev, cap);
  check(`addressable: ${uid} ${cap} on ${dev} is ${want}, path ${pathWant}`, d.addressable === want && d.path === pathWant, JSON.stringify(d));
}
check('nobody but a Platform Admin holds a platform-only capability',
  (await Promise.all(PEOPLE_A.filter((u) => u !== 'u-admin-pa').map(async (u) => (await svc.explain(PA, { userId: u, businessId: A }, NOW)).capabilities.filter((c) => PLATFORM_ONLY_CAPABILITIES.includes(c.capability) && c.customer.held).length))).every((n) => n === 0));
check('the capability list is the vocabulary, business then platform-only', JSON.stringify(E.EVERY_CAPABILITY) === JSON.stringify([...ALL_BUSINESS_CAPABILITIES, ...PLATFORM_ONLY_CAPABILITIES]));

// ── 3. The why ─────────────────────────────────────────────────────────────
{
  const split = await svc.explain(PA, { userId: 'u-tech-split', businessId: A, endpointId: 'ep-other-03' }, NOW);
  const view = split.capabilities.find((c) => c.capability === 'computers:view');
  check('a technician\'s capability names each assignment that carries it', JSON.stringify(view.customer.sources.map((s) => s.assignmentId)) === JSON.stringify(['asg-split-1', 'asg-split-2']));
  check('a grant that does not count now is listed with its reason', split.notCounting.length === 1 && split.notCounting[0].reason === 'expired');
  check('a technician\'s level and path', split.level === 'technician' && split.path === 'assignment');
  const whole = await svc.explain(PA, { userId: 'u-tech-whole', businessId: A }, NOW);
  check('a preset is named', /preset L1/.test(whole.capabilities.find((c) => c.capability === 'computers:view').customer.why));
  const owner = await svc.explain(PA, { userId: 'u-owner-a1', businessId: A }, NOW);
  check('a Business Owner\'s capabilities come from the role', owner.capabilities.every((c) => !c.customer.held || c.customer.sources[0].kind === 'business_owner'));
  const stored = await svc.explain(PA, { userId: 'u-bu-stored', businessId: A, endpointId: 'ep-grant-02' }, NOW);
  check('a Business User\'s come from their membership', stored.capabilities.find((c) => c.capability === 'computers:view').customer.sources[0].kind === 'membership');
  check('a device reached by a grant says so', stored.capabilities.find((c) => c.capability === 'computers:view').device.path === 'device_grant' && stored.deviceGrant !== null);
  const legacy = await svc.explain(PA, { userId: 'u-bu-legacy', businessId: A }, NOW);
  check('a legacy role is named', legacy.capabilities.find((c) => c.capability === 'computers:view').customer.sources[0].kind === 'legacy_role');
  const wide = await svc.explain(PA, { userId: 'u-bu-stored', businessId: A, endpointId: 'ep-wide-001' }, NOW);
  check('a company-wide device says so', wide.capabilities.find((c) => c.capability === 'computers:view').device.path === 'company_wide');
  const notHeld = owner.capabilities.find((c) => PLATFORM_ONLY_CAPABILITIES.includes(c.capability));
  check('not held says why in words', notHeld && /only a Platform Admin/.test(notHeld.customer.why));
  const other = await svc.explain(PA, { userId: 'u-owner-b1', businessId: A }, NOW);
  check('another customer\'s owner holds nothing here', other.level === 'none' && other.capabilities.every((c) => !c.customer.held));
}

// ── 4. Who may read ───────────────────────────────────────────────────────
{
  const BO = ctxOf('u-owner-a1');
  const ok = await svc.explain(BO, { userId: 'u-bu-stored', businessId: A }, NOW);
  check('a Business Owner may read their own customer\'s people', ok.person.userId === 'u-bu-stored');
  check('… and lists them', (await svc.people(BO, { businessId: A })).people.every((p) => own(p.userId)?.customerId === A));
  check('… but not the technicians or Platform Admins', (await svc.people(BO, { businessId: A })).people.every((p) => p.level !== 'technician' && p.level !== 'platform_admin'));
  const paList = (await svc.people(PA, { businessId: A })).people;
  check('a Platform Admin\'s list adds the technicians and Platform Admins',
    ['u-tech-whole', 'u-tech-split', 'u-tech-conn', 'u-admin-pa'].every((u) => paList.some((p) => p.userId === u)));
  check('a Business Owner asking about a technician: 404', statusOf(await thrown(() => svc.explain(BO, { userId: 'u-tech-split', businessId: A }, NOW))) === 404);
  check('a Business Owner asking about a Platform Admin: 404', statusOf(await thrown(() => svc.explain(BO, { userId: 'u-admin-pa', businessId: A }, NOW))) === 404);
  check('a Business Owner naming another customer: refused', [403, 404].includes(statusOf(await thrown(() => svc.people(BO, { businessId: B })))));
  check('another customer\'s person: 404', statusOf(await thrown(() => svc.explain(BO, { userId: 'u-owner-b1', businessId: A }, NOW))) === 404);
  check('a Business User: 403', statusOf(await thrown(() => svc.people(ctxOf('u-bu-stored'), { businessId: A }))) === 403);
  check('a technician: 403', statusOf(await thrown(() => svc.people(ctxOf('u-tech-whole'), { businessId: A }))) === 403);
  check('an API key: refused by name', /MACHINE/.test(JSON.stringify((await thrown(() => svc.people({ ...BO, machine: { keyId: 'k' } }, { businessId: A })))?.getResponse?.() ?? '')));
  check('a malformed query: 400', statusOf(await thrown(() => svc.explain(PA, { userId: 'x', businessId: A }, NOW))) === 400);
  check('an unknown parameter: 400', statusOf(await thrown(() => svc.explain(PA, { userId: 'u-bu-stored', businessId: A, sneaky: '1' }, NOW))) === 400);
  check('a device of another customer: 404', statusOf(await thrown(() => svc.explain(PA, { userId: 'u-bu-stored', businessId: A, endpointId: 'ep-betaa-04' }, NOW))) === 404);
  const m = await svc.matrix(BO, { businessId: A, endpointId: 'ep-grant-02' }, NOW);
  check('the matrix answers per person with the same rule', m.people.find((p) => p.userId === 'u-bu-stored').allowed.includes('computers:connect')
    && !m.people.find((p) => p.userId === 'u-bu-legacy').allowed.includes('computers:view'));
}

// ── 5. Read only, and no parallel rule ─────────────────────────────────────
check('nothing was written', writes.length === 0, writes.join(', '));
{
  const svcSrc = readFileSync(join(here, '..', 'src', 'effective-permissions', 'effective-permissions.service.ts'), 'utf8');
  check('the service writes nothing and audits nothing', !/\.(create|createMany|update|updateMany|upsert|delete|deleteMany|\$executeRaw\w*)\(/.test(svcSrc) && !/AuditService|activityLog/.test(svcSrc));
  check('the service decides through the ACL, never its own rule',
    /this\.acl\.can\(/.test(svcSrc) && /this\.acl\.assertEndpointInScope\(/.test(svcSrc) && /this\.acl\.canReachEndpoint\(/.test(svcSrc)
      && /this\.acl\.endpointVisibilityWhere\(/.test(svcSrc) && /this\.acl\.endpointRestrictionWhere\(/.test(svcSrc) && /this\.actors\.contextFor\(/.test(svcSrc)
      && !/technicianGrantAllows|computerAccessActive|effectiveCapabilities|LEGACY_ROLE_CAPABILITIES/.test(svcSrc));
  const ex = readFileSync(join(here, '..', 'src', 'effective-permissions', 'explain.ts'), 'utf8');
  check('explain.ts imports only the capability vocabulary', [...ex.matchAll(/from '([^']+)'/g)].map((x) => x[1]).join() === '../rbac/capabilities');
}

console.log(`effective permissions: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);
