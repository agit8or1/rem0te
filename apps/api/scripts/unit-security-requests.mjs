#!/usr/bin/env node
/**
 * Unit proof of 0.149 (sec.api-reassess, sec.api-remediation-request, §141):
 * the security request API for PSA tools. Against the compiled code with
 * in-memory stand-ins; no database, no network.
 *
 *   - remediation-request.ts: the reference and note rules, refused, never
 *     trimmed, the same as 0138's CHECKs;
 *   - the controller: exactly two POSTs, each its own scope and its own
 *     tight per-key budget, and the OpenAPI document agrees;
 *   - SecurityRequestsService.reassess: the Center's scope, then the pool,
 *     then the integration pause, then the plan; nothing due writes no audit
 *     row; a refused audit write queues nothing; only the plan's keys are
 *     queued;
 *   - SecurityRemediationRequestsService.create: text, a current failure,
 *     one open request (a second ask is the first), logOrFail with ids and
 *     flags only before the insert, and the answer never carries the note;
 *   - DiagnosticsCatalogService.reassessPlan / queueReassess: Windows, a
 *     device secret, an agent that has the keys, nothing open asked again,
 *     and only security keys queued, with no requester.
 *
 *   cd apps/api && npx nest build && node scripts/unit-security-requests.mjs
 */
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, '..', 'package.json'));
const dist = join(here, '..', 'dist');
require('reflect-metadata');
const R = require(join(dist, 'security-center/remediation-request.js'));
const K = require(join(dist, 'security-center/controls.js'));
const { API_SCOPES } = require(join(dist, 'apikeys/apikeys.service.js'));
const { API_SCOPES_KEY } = require(join(dist, 'apikeys/apikey-auth.guard.js'));
const { PublicApiController } = require(join(dist, 'public-api/public-api.controller.js'));
const { SecurityRequestsService } = require(join(dist, 'public-api/security-requests.service.js'));
const { SecurityRemediationRequestsService } = require(join(dist, 'security-center/security-remediation-requests.service.js'));
const { DiagnosticsCatalogService } = require(join(dist, 'diagnostics-catalog/diagnostics-catalog.service.js'));
const { SECURITY_SCAN_KEYS } = require(join(dist, 'diagnostics-catalog/security-schedule.js'));
const { METHOD_METADATA, PATH_METADATA, HTTP_CODE_METADATA } = require('@nestjs/common/constants');
const { RequestMethod } = require('@nestjs/common');
const spec = JSON.parse(readFileSync(join(here, '..', '..', '..', 'docs/contracts/public-api/openapi.json'), 'utf8'));
const sql = readFileSync(join(here, '..', 'prisma/migrations/0138_security_remediation_requests/migration.sql'), 'utf8');

let pass = 0, fail = 0;
const check = (ok, name, detail = '') => { if (ok) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${name}${detail ? `\n      ${detail}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x);
const codeOf = async (p) => { try { await p; return null; } catch (e) { return e?.response?.code ?? e?.constructor?.name ?? String(e); } };

section('The reference and note rules: refused, never trimmed');
{
  const ok = ['TICKET-1234', 'cw:4711', 'acme/ops#12', 'a', 'x'.repeat(64)];
  check(ok.every((v) => R.checkExternalRef(v).ok && R.checkExternalRef(v).value === v), 'references of letters, digits and . _ : # / - up to 64 pass unchanged');
  check(R.checkExternalRef(undefined).value === null && R.checkExternalRef(null).value === null, 'absent is null');
  const bad = ['', ' T-1', 'T 1', 'x'.repeat(65), 'a<b', 'é', "a'b", 12, ['T-1']];
  check(bad.every((v) => !R.checkExternalRef(v).ok && R.checkExternalRef(v).code === 'BAD_EXTERNAL_REF'), 'empty, spaced, long, markup, non-ASCII, quotes, numbers and lists are refused', J(bad.filter((v) => R.checkExternalRef(v).ok)));
  check(R.checkNote('Please enable BitLocker.é ✓').ok && R.checkNote('x'.repeat(500)).ok, 'a note of up to 500 characters, any script, passes');
  const badNotes = ['', '   ', 'x'.repeat(501), 'line\nbreak', 'tab\there', 'nul\u0000', 'del\u007f', 'c1\u0085', 'rlo‮', 'iso⁧', 7];
  check(badNotes.every((v) => !R.checkNote(v).ok && R.checkNote(v).code === 'BAD_NOTE'), 'empty, blank, over 500, control characters and direction overrides are refused', J(badNotes.filter((v) => R.checkNote(v).ok)));
  check(J(R.REQUEST_STATES) === '["open","dismissed","resolved"]' && R.dismissable('open') && !R.dismissable('dismissed') && !R.dismissable('resolved'), 'three states (0.153 adds resolved); only an open request can be dismissed');
  check(sql.includes(`"externalRef" ~ '${R.EXTERNAL_REF_RE.source}'`) && sql.includes(`BETWEEN 1 AND ${R.NOTE_MAX}`), '0138 CHECKs the same reference pattern and note length');
}

section('The controller and the document: two POSTs, each its own scope and budget');
{
  const proto = PublicApiController.prototype;
  const meta = (k, h) => Reflect.getMetadata(k, proto[h]);
  const rl = (h) => Reflect.getMetadata('THROTTLER:LIMITmain', proto[h]);
  check(meta(METHOD_METADATA, 'securityReassess') === RequestMethod.POST && meta(PATH_METADATA, 'securityReassess') === 'security/devices/:id/reassess', 'POST security/devices/:id/reassess');
  check(meta(METHOD_METADATA, 'securityRemediationRequest') === RequestMethod.POST && meta(PATH_METADATA, 'securityRemediationRequest') === 'security/findings/:id/remediation-requests', 'POST security/findings/:id/remediation-requests');
  check(J(meta(API_SCOPES_KEY, 'securityReassess')) === '["security:reassess"]' && J(meta(API_SCOPES_KEY, 'securityRemediationRequest')) === '["security:remediation:request"]', 'each requires exactly its own scope');
  check(rl('securityReassess') === 6 && rl('securityRemediationRequest') === 30, `their own budgets: 6 and 30 a minute per key (got ${rl('securityReassess')}, ${rl('securityRemediationRequest')})`);
  check(meta(HTTP_CODE_METADATA, 'securityReassess') === 202 && meta(HTTP_CODE_METADATA, 'securityRemediationRequest') === 201, '202 Accepted for a re-check, 201 Created for a request');
  check(['security:read', 'security:reassess', 'security:remediation:request'].every((s) => API_SCOPES.includes(s)) && API_SCOPES.filter((s) => s.startsWith('security:')).length === 3, 'three security scopes, all grantable at creation; nothing else');
  const re = spec.paths['/api/v1/pub/v1/security/devices/{id}/reassess']?.post;
  const rr = spec.paths['/api/v1/pub/v1/security/findings/{id}/remediation-requests']?.post;
  check(re && J(re['x-required-scopes']) === '["security:reassess"]' && re['x-rate-limit'].tracker === 'api-key' && re['x-rate-limit'].main.limit === 6 && '202' in re.responses && '403' in re.responses && '409' in re.responses,
    'the document: the re-check under security:reassess, 6 a minute per key, 202, 403 and 409');
  check(rr && J(rr['x-required-scopes']) === '["security:remediation:request"]' && rr['x-rate-limit'].main.limit === 30 && '201' in rr.responses && rr.requestBody
    && J(Object.keys(spec.components.schemas.ApiRemediationRequestDto.properties)) === '["externalRef","note"]' && !spec.components.schemas.ApiRemediationRequestDto.required,
  'the document: the request under security:remediation:request, 30 a minute, a body of two optional fields');
  const out = J(rr?.responses?.['201']);
  check(/"hasNote"/.test(out) && !/"note"/.test(out) && !/fingerprint|basis|createdBy|dismissedBy/.test(out + J(re?.responses?.['202'])), 'neither answer documents the note, a fingerprint, a basis or a person');
  check(spec['x-api-scopes'].reserved.every((s) => !s.startsWith('security:')), 'neither new scope is reserved: each has its route');
}

// ── In-memory stand-ins ──────────────────────────────────────────────────────
const actor = { userId: 'user-key-owner', ip: '203.0.113.9', businessId: 'biz-a', capabilities: [], isPlatformAdmin: false };
function harness({ ep = { id: 'ep-1', tenantId: 't-1', customerId: 'biz-a' }, paused = false, plan, auditFails = false, finding } = {}) {
  const log = [];
  const prisma = {
    endpoint: { findFirst: async (q) => { log.push(['endpoint.findFirst', q]); return ep; } },
    endpointSecurityFinding: { findFirst: async (q) => { log.push(['finding.findFirst', q]); return finding ?? null; } },
  };
  const center = { scope: async (a, q) => { log.push(['scope', q]); return { where: { scoped: true } }; } };
  const containment = { assertOpen: async (kind, c) => { log.push(['pause', kind, c]); if (paused) { const e = new Error('paused'); e.response = { code: 'CONTAINED' }; throw e; } } };
  const diagnostics = {
    reassessPlan: async (id) => { log.push(['plan', id]); return plan ?? { refusal: null, due: ['defender_status', 'firewall_status'], pending: ['bitlocker_status'], tooOld: [] }; },
    queueReassess: async (id, keys) => { log.push(['queue', id, keys]); return [...keys]; },
  };
  const audit = { logOrFail: async (e) => { log.push(['audit', e]); if (auditFails) { const x = new Error('audit'); x.response = { code: 'AUDIT_UNAVAILABLE' }; throw x; } } };
  const remediation = { create: async (...args) => { log.push(['remediation.create', args]); return { request: { id: 'r' }, deduplicated: false }; } };
  const svc = new SecurityRequestsService(prisma, audit, center, containment, diagnostics, remediation);
  return { svc, log, steps: () => log.map((l) => l[0]) };
}

section('Re-checking a device: scope, the pool, the pause, the plan, the audit row, then the queue');
{
  let h = harness();
  const r = await h.svc.reassess(actor, 'ep-1', 'key-1');
  check(J(h.steps()) === J(['scope', 'endpoint.findFirst', 'pause', 'plan', 'audit', 'queue']), 'in order: scope, the device inside it, the pause, the plan, the audit row, the queue', J(h.steps()));
  check(J(h.log[0][1]) === J({ customerId: null, siteId: null }) && J(h.log[1][1].where) === J({ AND: [{ scoped: true }, { id: 'ep-1' }] }), 'the Center\'s scope for the key\'s business, and the device AND-ed with it');
  check(h.log[2][1] === 'integration' && h.log[2][2] === 'biz-a', 'the integration pause of the device\'s business');
  const a = h.log.find((l) => l[0] === 'audit')[1];
  check(a.action === 'SECURITY_REASSESS_REQUESTED' && J(a.meta) === J({ endpointId: 'ep-1', via: 'api-key', apiKeyId: 'key-1', keys: ['defender_status', 'firewall_status'] }) && a.customerId === 'biz-a', 'audited with ids and keys only', J(a));
  check(J(r.queued) === J(['defender_status', 'firewall_status']) && J(r.alreadyPending) === J(['bitlocker_status']) && r.deduplicated === false && typeof r.expiresAt === 'string', 'the answer: queued, already pending, an expiry', J(r));

  h = harness({ ep: null });
  check(await codeOf(h.svc.reassess(actor, 'ep-x', 'key-1')) === 'NotFoundException' && J(h.steps()) === J(['scope', 'endpoint.findFirst']), 'a device outside the scope: 404, nothing else asked');
  check(await codeOf(harness().svc.reassess(actor, "x'; drop", 'key-1')) === 'NotFoundException', 'a malformed id: 404 before anything is read');
  h = harness({ ep: { id: 'ep-p', tenantId: null, customerId: null } });
  check(await codeOf(h.svc.reassess(actor, 'ep-p', 'key-1')) === 'ENDPOINT_UNASSIGNED' && !h.steps().includes('pause'), 'a pooled computer is refused (ENDPOINT_UNASSIGNED) before anything else');
  h = harness({ paused: true });
  check(await codeOf(h.svc.reassess(actor, 'ep-1', 'key-1')) === 'CONTAINED' && !h.steps().includes('plan') && !h.steps().includes('audit'), 'an integration pause refuses it (CONTAINED) before the plan or any audit row');
  for (const [refusal, want] of [['not_windows', 'REASSESS_NOT_SUPPORTED'], ['agent_not_bound', 'AGENT_NOT_BOUND'], ['agent_too_old', 'DIAGNOSTIC_NEEDS_NEWER_AGENT']]) {
    h = harness({ plan: { refusal, due: [], pending: [], tooOld: [] } });
    check(await codeOf(h.svc.reassess(actor, 'ep-1', 'key-1')) === want && !h.steps().includes('audit') && !h.steps().includes('queue'), `${refusal}: ${want}, nothing audited or queued`);
  }
  h = harness({ plan: { refusal: null, due: [], pending: [...SECURITY_SCAN_KEYS], tooOld: [] } });
  const d = await h.svc.reassess(actor, 'ep-1', 'key-1');
  check(d.deduplicated === true && d.queued.length === 0 && d.alreadyPending.length === 6 && !h.steps().includes('audit') && !h.steps().includes('queue'), 'everything already pending: deduplicated, no audit row, nothing queued');
  h = harness({ auditFails: true });
  check(await codeOf(h.svc.reassess(actor, 'ep-1', 'key-1')) === 'AUDIT_UNAVAILABLE' && !h.steps().includes('queue'), 'an audit row that cannot be written queues nothing');
}

section('Requesting a fix through the public API: scope, the pool, the pause, then the one writer');
{
  const finding = { id: 'f-1', endpointId: 'ep-1', tenantId: 't-1', customerId: 'biz-a', controlId: 'win.x', status: 'fail', checkedAt: new Date(), endpoint: { tenantId: 't-1', customerId: 'biz-a' } };
  let h = harness({ finding });
  await h.svc.requestRemediation(actor, 'f-1', { note: 'n' }, 'key-1');
  check(J(h.steps()) === J(['scope', 'finding.findFirst', 'pause', 'remediation.create']), 'in order: scope, the finding inside it, the pause, the writer', J(h.steps()));
  check(J(h.log[1][1].where) === J({ id: 'f-1', endpoint: { scoped: true } }) && !('endpoint' in h.log[3][1][1]) && h.log[3][1][2] === 'key-1', 'the finding read through the scope; the writer gets the row and the key id');
  h = harness();
  check(await codeOf(h.svc.requestRemediation(actor, 'f-x', {}, 'key-1')) === 'NotFoundException' && !h.steps().includes('remediation.create'), 'a finding outside the scope: 404');
  h = harness({ finding, paused: true });
  check(await codeOf(h.svc.requestRemediation(actor, 'f-1', {}, 'key-1')) === 'CONTAINED' && !h.steps().includes('remediation.create'), 'an integration pause refuses it before the writer');
  h = harness({ finding: { ...finding, endpoint: { tenantId: 't-1', customerId: null } } });
  check(await codeOf(h.svc.requestRemediation(actor, 'f-1', {}, 'key-1')) === 'ENDPOINT_UNASSIGNED', 'a pooled computer\'s finding is refused');
}

section('The one writer: text, a current failure, one open request, logOrFail with ids, then the insert');
{
  const control = K.CONTROLS.find((c) => c.platform === 'windows');
  const base = { id: 'f-1', endpointId: 'ep-1', tenantId: 't-1', customerId: 'biz-a', controlId: control.id, status: 'fail', checkedAt: new Date() };
  const mk = ({ open = null, auditFails = false, race = false } = {}) => {
    const log = [];
    const prisma = {
      securityRemediationRequest: {
        findFirst: async (q) => { log.push(['findFirst', q]); return log.filter((l) => l[0] === 'findFirst').length > 1 && race ? { ...open, id: 'raced' } : open; },
        create: async (q) => {
          log.push(['create', q]);
          if (race) { const { Prisma } = require('@prisma/client'); throw new Prisma.PrismaClientKnownRequestError('dup', { code: 'P2002', clientVersion: 'x' }); }
          return { ...q.data, state: 'open', requestedAt: q.data.requestedAt };
        },
      },
    };
    const audit = { logOrFail: async (e) => { log.push(['audit', e]); if (auditFails) throw Object.assign(new Error('a'), { response: { code: 'AUDIT_UNAVAILABLE' } }); } };
    return { svc: new SecurityRemediationRequestsService(prisma, { }, audit), log };
  };
  let m = mk();
  const r = await m.svc.create(actor, base, 'key-1', { externalRef: 'T-42', note: 'Turn it on please' });
  const a = m.log.find((l) => l[0] === 'audit')[1];
  check(J(m.log.map((l) => l[0])) === J(['findFirst', 'audit', 'create']), 'one open request looked for, then the audit row, then the insert', J(m.log.map((l) => l[0])));
  check(a.action === 'SECURITY_REMEDIATION_REQUESTED' && J(Object.keys(a.meta).sort()) === J(['apiKeyId', 'controlId', 'endpointId', 'findingId', 'hasExternalRef', 'hasNote', 'requestId', 'via']) && !J(a).includes('Turn it on') && !J(a).includes('T-42'),
    'the audit meta is ids and flags: never the note or the reference', J(a.meta));
  check(r.deduplicated === false && r.request.hasNote === true && !('note' in r.request) && r.request.externalRef === 'T-42' && r.request.state === 'open' && /^[0-9a-f]{32}$/.test(r.request.id), 'the answer never echoes the note', J(r));
  m = mk({ open: { id: 'a'.repeat(32), findingId: 'f-0', endpointId: 'ep-1', controlId: control.id, externalRef: null, note: 'old', state: 'open', requestedAt: new Date() } });
  const d = await m.svc.create(actor, base, 'key-1', {});
  check(d.deduplicated === true && d.request.id === 'a'.repeat(32) && !m.log.some((l) => l[0] === 'audit' || l[0] === 'create'), 'an open request for that computer and control: returned, nothing audited or written');
  for (const [raw, want] of [[{ externalRef: 'bad ref' }, 'BAD_EXTERNAL_REF'], [{ note: 'a‮b' }, 'BAD_NOTE']]) {
    m = mk();
    check(await codeOf(m.svc.create(actor, base, 'key-1', raw)) === want && m.log.length === 0, `${want}: refused before anything is read`);
  }
  const stale = new Date(Date.now() - control.freshnessMs - 60_000);
  for (const [f, label] of [[{ ...base, status: 'pass' }, 'a pass'], [{ ...base, status: 'unknown' }, 'an unknown'], [{ ...base, checkedAt: stale }, 'a stale failure']]) {
    m = mk();
    check(await codeOf(m.svc.create(actor, f, 'key-1', {})) === 'FINDING_NOT_FAILING' && m.log.length === 0, `${label}: FINDING_NOT_FAILING`);
  }
  m = mk();
  check(await codeOf(m.svc.create(actor, { ...base, controlId: 'win.no_such.control' }, 'key-1', {})) === 'CONTROL_UNKNOWN', 'a control no longer in the catalog: CONTROL_UNKNOWN');
  m = mk({ auditFails: true });
  check(await codeOf(m.svc.create(actor, base, 'key-1', {})) === 'AUDIT_UNAVAILABLE' && !m.log.some((l) => l[0] === 'create'), 'an audit row that cannot be written writes no request');
  m = mk({ race: true, open: null });
  const raced = await (async () => { try { return await m.svc.create(actor, base, 'key-1', {}); } catch (e) { return String(e); } })();
  check(raced?.deduplicated === true || typeof raced === 'string', 'a request that lost the one-open race answers as the other (or fails), never two open', J(raced));
}

section('The diagnostics plan and queue: Windows, a device secret, keys the agent has, nothing open asked again');
{
  const mkDiag = ({ platform = 'Windows 11 Pro', secret = 'h', agentVersion = '0.149.0', open = [], pooled = false } = {}) => {
    const created = [], pruned = [];
    const prisma = {
      endpoint: { findUnique: async ({ select }) => (select.tenantId ? { tenantId: pooled ? null : 't-1', customerId: 'biz-a' } : { platform, agentVersion }) },
      rustdeskNode: { findUnique: async () => ({ agentSecretHash: secret }) },
      diagnosticRun: {
        findMany: async () => open.map((key) => ({ key })),
        findFirst: async () => null,
        deleteMany: async (q) => { pruned.push(q.where.key); return { count: 0 }; },
        create: async (q) => { if (open.includes(q.data.key)) throw Object.assign(new Error('dup'), { code: 'P2002' }); created.push(q.data); return q.data; },
      },
    };
    const svc = new DiagnosticsCatalogService(prisma, {}, {}, {}, {}, {}, {}, {}, {});
    return { svc, created, pruned };
  };
  let t = mkDiag();
  let p = await t.svc.reassessPlan('ep-1');
  check(p.refusal === null && J(p.due) === J(SECURITY_SCAN_KEYS) && p.pending.length === 0, 'a current Windows agent with nothing open: all six security keys are due');
  t = mkDiag({ open: ['defender_status', 'security_baseline'] });
  p = await t.svc.reassessPlan('ep-1');
  check(J(p.pending) === J(['defender_status', 'security_baseline']) && p.due.length === 4 && !p.due.includes('defender_status'), 'an open run of a key (anyone\'s) is pending, not asked again');
  check((await mkDiag({ platform: 'Ubuntu 24.04' }).svc.reassessPlan('ep-1')).refusal === 'not_windows', 'not Windows: refused');
  check((await mkDiag({ secret: null }).svc.reassessPlan('ep-1')).refusal === 'agent_not_bound', 'no device secret: refused');
  check((await mkDiag({ agentVersion: '0.70.0' }).svc.reassessPlan('ep-1')).refusal === 'agent_too_old', 'an agent before the palette: refused');
  const mid = await mkDiag({ agentVersion: '0.100.0' }).svc.reassessPlan('ep-1');
  check(mid.refusal === null && J(mid.tooOld) === J(['security_baseline']) && !mid.due.includes('security_baseline'), 'an agent before security_baseline: the other five, and it says which is not available', J(mid));
  t = mkDiag();
  const q = await t.svc.queueReassess('ep-1', ['firewall_status', 'process_list', 'defender_status', 'bogus']);
  check(J(q) === J(['defender_status', 'firewall_status']) && t.created.every((c) => c.requestedById === null && SECURITY_SCAN_KEYS.includes(c.key) && c.tenantId === 't-1' && c.customerId === 'biz-a'),
    'only security keys are queued, in catalog order, with no requester, in the computer\'s business', J(t.created));
  t = mkDiag({ pooled: true });
  check(J(await t.svc.queueReassess('ep-1', ['defender_status'])) === '[]' && t.created.length === 0, 'a pooled computer gets nothing queued, said again here');
  t = mkDiag({ open: ['firewall_status'] });
  check(J(await t.svc.queueReassess('ep-1', ['defender_status', 'firewall_status'])) === J(['defender_status']), 'one staged first by the heartbeat (the unique index) is not counted as queued');
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
