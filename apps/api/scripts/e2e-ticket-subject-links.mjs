#!/usr/bin/env node
/**
 * End-to-end proof of 0.173 (§163, cs.ticket-subject-links): a ticket this
 * device already has (a PSA ticket, or a ClientSt0r request on the agreed
 * contract) linked to one of its security findings or to its connectivity
 * state, with stable ids and the time that state was observed.
 *
 *   - scope: another business's device is a 404, to read and to link;
 *   - linking needs tickets:create (computers:view alone reads only);
 *   - a ticket of another device is refused (404 TICKET_NOT_FOUND), and so
 *     is a control the device has no finding for;
 *   - a second identical link returns the first (idempotent);
 *   - freshness is decided on read: current, changed, stale (past the
 *     control's freshness limit is unknown, never still failing) and gone;
 *     a device link reads its connectivity now;
 *   - unlink once, then 409 LINK_ENDED;
 *   - the database refuses an edit, a second end, a cross-device ticket and
 *     another business's row, whoever writes them; a device that changes
 *     business loses its links;
 *   - audit rows carry ids and closed values, never evidence or a title;
 *   - nothing is sent anywhere: no peers file, no PSA connector.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=…/reboot_remote_test node scripts/e2e-ticket-subject-links.mjs
 *
 * API on TSL_API_PORT (4723), 4724 reserved.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const CT = require(path.join(dist, 'security-center/controls.js'));

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.TSL_API_PORT ?? 4723);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}: that is a production port.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'ticket-links-e2e-password-1';
const TAG = `TSL${sfx}`;
const HOUR = 3_600_000, DAY = 24 * HOUR;

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], {
    env: {
      ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
      JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
      ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
      HBBS_PRESENCE_HOST: '127.0.0.2', MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', SCORE_SWEEP: 'off',
      PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', VULN_FEED_SWEEP: 'off', STALE_SWEEP: 'off',
      INTEGRATION_PEERS_FILE: '',
      VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, s, body) {
  const h = { 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  await sleep(40);
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { email, cookie: `access_token=${mm[1]}` };
}
const msg = (r) => `HTTP ${r.status} ${J(r.body).slice(0, 300)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.data?.code;
const list = (s, id) => req('GET', `/endpoints/${id}/ticket-links`, s);
const link = (s, id, body) => req('POST', `/endpoints/${id}/ticket-links`, s, body);
const unlink = (s, id, linkId) => req('DELETE', `/endpoints/${id}/ticket-links/${linkId}`, s);
const created = { businesses: [], users: [], endpoints: [] };
const S = {};

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, a device each, tickets on A\'s device');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme Dental` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch Legal` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (t) => { const u = await prisma.user.create({ data: { email: `tsl-${t}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'TSL', lastName: t, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), viewA = await mkUser('view-a');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: viewA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const mkEp = async (biz, name) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name, hostname: `${name.toLowerCase()}.corp.example`, platform: 'Windows', osVersion: 'Windows 11 Pro 23H2',
      status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(Date.now() - 120_000), agentVersion: '0.170.0',
    } });
    created.endpoints.push(e.id);
    return e;
  };
  const epA = await mkEp(A, `${TAG}-FRONTDESK`);
  const epA2 = await mkEp(A, `${TAG}-BACKOFFICE`);
  const epB = await mkEp(B, `${TAG}-BIRCH`);
  const win = CT.CONTROLS.filter((c) => c.platform === 'windows' && c.method !== 'inventory_v1');
  const [C1, C2, C3, C4] = win;
  const EVIDENCE = `${TAG}-EVIDENCE-NEVER-IN-A-LINK`;
  const mkFinding = (ep, biz, c, status, ageMs) => prisma.endpointSecurityFinding.create({ data: {
    endpointId: ep.id, tenantId: tenant.id, customerId: biz.id, controlId: c.id, category: c.category, severity: c.severity,
    status, evidence: EVIDENCE, basis: { fixture: TAG }, fingerprint: randomBytes(32).toString('hex'), method: c.method,
    checkedAt: new Date(Date.now() - ageMs), statusSince: new Date(Date.now() - ageMs),
  } });
  for (const c of [C1, C2, C3, C4]) await mkFinding(epA, A, c, 'fail', HOUR);
  const psaA = await prisma.psaTicket.create({ data: { tenantId: tenant.id, customerId: A.id, endpointId: epA.id, sourceRef: `alert:${TAG}`, fingerprint: randomBytes(16).toString('hex'), connectorKind: 'webhook', connectorScope: 'business', ref: 'T-1001', createdById: ownerA.id } });
  const psaA2 = await prisma.psaTicket.create({ data: { tenantId: tenant.id, customerId: A.id, endpointId: epA2.id, sourceRef: `alert:${TAG}2`, fingerprint: randomBytes(16).toString('hex'), connectorKind: 'webhook', connectorScope: 'business', ref: 'T-2002', createdById: ownerA.id } });
  const csA = await prisma.integrationRequest.create({ data: {
    peerId: 'clientst0r-tsl', kind: 'diagnostic', requestId: randomBytes(8).toString('hex'), idempotencyKey: randomBytes(8).toString('hex'), payloadSha256: randomBytes(32).toString('hex'),
    tenantId: tenant.id, customerId: A.id, actorUserId: ownerA.id, externalOrgId: `org-${sfx}`, externalTechnicianId: `tech-${sfx}`, endpointId: epA.id,
    ticketId: `cs-${sfx}`, ticketRef: 'CS-12', state: 'completed', diagnosticKey: 'disk_space', maxResultBytes: 4096,
  } });
  check(true, `devices ${epA.id} / ${epA2.id} / ${epB.id}; controls ${C1.id}, ${C2.id}, ${C3.id}, ${C4.id}`);

  startApi(); await waitUp();
  for (const [k, u] of Object.entries({ ownerA, ownerB, viewA })) S[k] = await login(u.email);

  section('Reading and who may link');
  {
    const r = await list(S.ownerA, epA.id);
    check(r.status === 200 && r.data.links.length === 0 && r.data.canLink === true, 'owner reads: no links, may link', msg(r));
    const ts = (r.data?.tickets ?? []).map((t) => `${t.source}:${t.ref}`).sort().join(',');
    check(ts === 'clientst0r:CS-12,psa:T-1001', 'offered tickets are this device\'s own: a PSA ticket and a ClientSt0r request', ts);
    check(!J(r.body).includes(EVIDENCE) && !J(r.body).includes('corp.example'), 'the read carries no evidence and no host name');
    check(r.data.findings.length === 4 && r.data.findings.every((f) => f.status === 'fail'), 'findings are offered with their effective status', msg(r));
    const v = await list(S.viewA, epA.id);
    check(v.status === 200 && v.data.canLink === false, 'computers:view alone reads, canLink false', msg(v));
    const vl = await link(S.viewA, epA.id, { ticket: { source: 'psa', id: psaA.id }, subject: { kind: 'device' } });
    check(vl.status === 403, 'computers:view alone cannot link (tickets:create)', msg(vl));
    const o = await list(S.ownerB, epA.id);
    check(o.status === 404, 'another business\'s owner: the device is a 404', msg(o));
    const ol = await link(S.ownerB, epA.id, { ticket: { source: 'psa', id: psaA.id }, subject: { kind: 'device' } });
    check(ol.status === 404, 'another business\'s owner cannot link either (404)', msg(ol));
  }

  section('Refusals before any write');
  {
    const before = await prisma.activityLog.count({ where: { action: 'TICKET_SUBJECT_LINKED', resourceId: { in: [epA.id, epA2.id] } } });
    const other = await link(S.ownerA, epA.id, { ticket: { source: 'psa', id: psaA2.id }, subject: { kind: 'device' } });
    check(other.status === 404 && code(other) === 'TICKET_NOT_FOUND', 'another device\'s ticket → 404 TICKET_NOT_FOUND', msg(other));
    const noF = await link(S.ownerA, epA.id, { ticket: { source: 'psa', id: psaA.id }, subject: { kind: 'finding', controlId: win[5].id } });
    check(noF.status === 404 && code(noF) === 'FINDING_NOT_FOUND', 'a control with no finding here → 404 FINDING_NOT_FOUND', msg(noF));
    for (const [name, body] of [
      ['an extra field', { ticket: { source: 'psa', id: psaA.id }, subject: { kind: 'device' }, note: 'x' }],
      ['an unknown source', { ticket: { source: 'zendesk', id: psaA.id }, subject: { kind: 'device' } }],
      ['a device subject with a control', { ticket: { source: 'psa', id: psaA.id }, subject: { kind: 'device', controlId: C1.id } }],
      ['a control id with a slash', { ticket: { source: 'psa', id: psaA.id }, subject: { kind: 'finding', controlId: '../x' } }],
      ['evidence in the body', { ticket: { source: 'psa', id: psaA.id }, subject: { kind: 'finding', controlId: C1.id, evidence: 'x' } }],
    ]) {
      const r = await link(S.ownerA, epA.id, body);
      check(r.status === 400, `${name} → 400`, msg(r));
    }
    const after = await prisma.activityLog.count({ where: { action: 'TICKET_SUBJECT_LINKED', resourceId: { in: [epA.id, epA2.id] } } });
    check(after === before && (await prisma.ticketSubjectLink.count({ where: { endpointId: epA.id } })) === 0, 'no refusal wrote a link or an audit row');
  }

  section('Linking: findings, the device, idempotent');
  const L = {};
  {
    for (const [k, c] of [['c1', C1], ['c2', C2], ['c3', C3], ['c4', C4]]) {
      const r = await link(S.ownerA, epA.id, { ticket: { source: 'psa', id: psaA.id }, subject: { kind: 'finding', controlId: c.id } });
      check(r.status === 200 && r.data.existing === false, `finding ${c.id} linked to T-1001`, msg(r));
      L[k] = r.data?.id;
    }
    const d = await link(S.ownerA, epA.id, { ticket: { source: 'clientst0r', id: csA.id }, subject: { kind: 'device' } });
    check(d.status === 200 && d.data.existing === false, 'device state linked to the ClientSt0r request CS-12', msg(d));
    L.dev = d.data?.id;
    const again = await link(S.ownerA, epA.id, { ticket: { source: 'psa', id: psaA.id }, subject: { kind: 'finding', controlId: C1.id } });
    check(again.status === 200 && again.data.existing === true && again.data.id === L.c1, 'the same link again returns the first (idempotent)', msg(again));
    const racing = await Promise.all([1, 2, 3].map(() => link(S.ownerA, epA.id, { ticket: { source: 'clientst0r', id: csA.id }, subject: { kind: 'finding', controlId: C1.id } })));
    const ids = new Set(racing.map((r) => r.data?.id));
    check(racing.every((r) => r.status === 200) && ids.size === 1, 'three racing identical links make one link', racing.map(msg).join(' | '));
    L.race = [...ids][0];
    const row = await prisma.ticketSubjectLink.findUnique({ where: { id: L.c1 } });
    check(row.observedStatus === 'fail' && row.controlId === C1.id && row.observedAt && row.psaTicketId === psaA.id && row.customerId === A.id, 'the row: ids, the observed status and when it was checked', J(row));
    check(!J(row).includes(EVIDENCE) && !J(row).includes('T-1001'), 'the row carries no evidence and no ticket reference');
    const drow = await prisma.ticketSubjectLink.findUnique({ where: { id: L.dev } });
    check(drow.observedStatus === 'online' && drow.controlId === null, 'the device link observed "online"', J(drow));
  }

  section('Freshness, decided on every read');
  {
    let r = await list(S.ownerA, epA.id);
    const f = (id) => r.data.links.find((x) => x.id === id);
    check(r.data.links.length === 6 && [L.c1, L.c2, L.c3, L.c4, L.dev].every((id) => f(id)?.freshness === 'current'), 'just linked: all current', J(r.data?.links?.map((x) => x.freshness)));
    check(f(L.c1).ticket.ref === 'T-1001' && f(L.dev).ticket.ref === 'CS-12' && f(L.c1).subject.deviceId === epA.id && f(L.c1).subject.controlId === C1.id, 'each link names its ticket (by its own row) and its subject by stable ids');
    // C2 now passes (re-checked), C3 was not re-checked past its limit, C4's finding is gone, the device went offline.
    await prisma.endpointSecurityFinding.update({ where: { endpointId_controlId: { endpointId: epA.id, controlId: C2.id } }, data: { status: 'pass', checkedAt: new Date() } });
    await prisma.endpointSecurityFinding.update({ where: { endpointId_controlId: { endpointId: epA.id, controlId: C3.id } }, data: { checkedAt: new Date(Date.now() - C3.freshnessMs - DAY) } });
    await prisma.endpointSecurityFinding.delete({ where: { endpointId_controlId: { endpointId: epA.id, controlId: C4.id } } });
    await prisma.endpoint.update({ where: { id: epA.id }, data: { isOnline: false, lastSeenAt: new Date(Date.now() - 2 * HOUR) } });
    r = await list(S.ownerA, epA.id);
    check(f(L.c1)?.freshness === 'current' && f(L.c1).now.status === 'fail', 'C1 still failing: current', J(f(L.c1)));
    check(f(L.c2)?.freshness === 'changed' && f(L.c2).now.status === 'pass' && f(L.c2).observed.status === 'fail', 'C2 passes now: changed, with both states', J(f(L.c2)));
    check(f(L.c3)?.freshness === 'stale' && f(L.c3).now.status === 'unknown', 'C3 not re-checked past its limit: stale, unknown now — never still failing', J(f(L.c3)));
    check(f(L.c4)?.freshness === 'gone' && f(L.c4).now.status === null, 'C4 no longer reported: gone', J(f(L.c4)));
    check(f(L.dev)?.freshness === 'changed' && f(L.dev).now.status === 'offline', 'the device went offline: changed', J(f(L.dev)));
    check(!J(r.body).includes(EVIDENCE), 'still no evidence in the read');
  }

  section('Unlinking');
  {
    const v = await unlink(S.viewA, epA.id, L.c4);
    check(v.status === 403, 'computers:view alone cannot remove a link', msg(v));
    const o = await unlink(S.ownerB, epA.id, L.c4);
    check(o.status === 404, 'another business cannot remove one (404)', msg(o));
    const u1 = await unlink(S.ownerA, epA.id, L.c4);
    check(u1.status === 200, 'removed once', msg(u1));
    const u2 = await unlink(S.ownerA, epA.id, L.c4);
    check(u2.status === 409 && code(u2) === 'LINK_ENDED', 'removed again → 409 LINK_ENDED', msg(u2));
    const r = await list(S.ownerA, epA.id);
    check(!r.data.links.some((x) => x.id === L.c4), 'a removed link is not listed');
    const kept = await prisma.ticketSubjectLink.findUnique({ where: { id: L.c4 } });
    check(kept && kept.unlinkedAt && kept.unlinkedById === ownerA.id, 'the row is kept as history, ended by its remover');
    const re = await link(S.ownerA, epA.id, { ticket: { source: 'psa', id: psaA.id }, subject: { kind: 'device' } });
    check(re.status === 200 && re.data.existing === false, 'a new link after a removal is a new row', msg(re));
  }

  section('The database refuses what the service never does');
  {
    const refused = async (name, fn) => { try { await fn(); check(false, name, 'accepted'); } catch (e) { check(true, `${name} (${String(e.message).split('\n').pop().slice(0, 90)})`); } };
    await refused('editing a link\'s observed status', () => prisma.ticketSubjectLink.update({ where: { id: L.c1 }, data: { observedStatus: 'pass' } }));
    await refused('ending a link a second time', () => prisma.ticketSubjectLink.update({ where: { id: L.c4 }, data: { unlinkedAt: new Date() } }));
    await refused('re-opening an ended link', () => prisma.ticketSubjectLink.update({ where: { id: L.c4 }, data: { unlinkedAt: null, unlinkedById: null } }));
    await refused('another device\'s ticket', () => prisma.ticketSubjectLink.create({ data: { tenantId: tenant.id, customerId: A.id, endpointId: epA.id, ticketSource: 'psa', psaTicketId: psaA2.id, subjectKind: 'device', observedStatus: 'online', linkedById: ownerA.id } }));
    await refused('another business on the row', () => prisma.ticketSubjectLink.create({ data: { tenantId: tenant.id, customerId: B.id, endpointId: epA.id, ticketSource: 'psa', psaTicketId: psaA.id, subjectKind: 'device', observedStatus: 'offline', linkedById: ownerA.id } }));
    await refused('a status outside the closed list', () => prisma.ticketSubjectLink.create({ data: { tenantId: tenant.id, customerId: A.id, endpointId: epA.id, ticketSource: 'psa', psaTicketId: psaA.id, subjectKind: 'finding', controlId: C2.id, observedStatus: 'fixed', observedAt: new Date(), linkedById: ownerA.id } }));
    await refused('both tickets on one row', () => prisma.ticketSubjectLink.create({ data: { tenantId: tenant.id, customerId: A.id, endpointId: epA.id, ticketSource: 'psa', psaTicketId: psaA.id, integrationRequestId: csA.id, subjectKind: 'device', observedStatus: 'offline', linkedById: ownerA.id } }));
    await refused('a second open identical link', () => prisma.ticketSubjectLink.create({ data: { tenantId: tenant.id, customerId: A.id, endpointId: epA.id, ticketSource: 'psa', psaTicketId: psaA.id, subjectKind: 'finding', controlId: C1.id, observedStatus: 'fail', observedAt: new Date(), linkedById: ownerA.id } }));
  }

  section('Audit: ids and closed values, never text');
  {
    const rows = await prisma.activityLog.findMany({ where: { action: { in: ['TICKET_SUBJECT_LINKED', 'TICKET_SUBJECT_UNLINKED'] }, resourceId: epA.id } });
    const linked = rows.filter((r) => r.action === 'TICKET_SUBJECT_LINKED'), un = rows.filter((r) => r.action === 'TICKET_SUBJECT_UNLINKED');
    const rowsMade = await prisma.ticketSubjectLink.count({ where: { endpointId: epA.id } });
    // A racer that lost the unique index was audited before its insert (logOrFail comes first), so at most two more.
    check(rowsMade === 7 && linked.length >= 7 && linked.length <= 9 && un.length === 1, 'a LINKED row before every insert (7 links), one UNLINKED; a plain repeat audits nothing', `${rowsMade} rows, ${linked.length}/${un.length}`);
    const keys = new Set(linked.flatMap((r) => Object.keys(r.metadata ?? {})));
    check([...keys].sort().join(',') === 'controlId,observedAt,observedStatus,subjectKind,ticketId,ticketSource', 'LINKED meta keys are the six ids and values', [...keys].join(','));
    const metas = J(rows.map((r) => r.metadata));
    check(!metas.includes(EVIDENCE) && !metas.includes('T-1001') && !metas.includes('CS-12') && !metas.includes(C1.title), 'no evidence, ticket reference or control title in any audit row');
    check(rows.every((r) => r.customerId === A.id), 'every row is in the device\'s business');
  }

  section('A device that changes business loses its links');
  {
    const n = await prisma.ticketSubjectLink.count({ where: { endpointId: epA.id } });
    await prisma.endpoint.update({ where: { id: epA.id }, data: { customerId: B.id } });
    const m = await prisma.ticketSubjectLink.count({ where: { endpointId: epA.id } });
    check(n > 0 && m === 0, `moved: ${n} links → ${m}`);
  }
}

async function cleanup() {
  await stopApi();
  try {
    await prisma.ticketSubjectLink.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.integrationRequest.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.psaTicket.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch(() => { /* scratch database */ });
  } catch (e) { console.error('cleanup failed:', e.message); }
  await prisma.$disconnect();
}

try {
  await all();
} catch (e) {
  check(false, 'suite crashed', e.stack ?? String(e));
  if (api) console.log('--- api log tail ---\n' + api.log.slice(-2500));
} finally {
  await cleanup();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
