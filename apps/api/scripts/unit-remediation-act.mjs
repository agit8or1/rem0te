#!/usr/bin/env node
/**
 * Unit proof of 0.153 (sec.remediation-request-act, §145): acting on a PSA's
 * fix request. Against the compiled code and the web's pure module, with
 * in-memory stand-ins; no database, no network.
 *
 *   - remediation-request.ts: three states in order; `resolvesOn` closes an
 *     open request only on a fresh pass read after it was made (never a
 *     failure, unknown, stale, not-applicable or an earlier pass, never a
 *     closed request); `closedAt` names the right time per state;
 *   - SecurityRemediationRequestsService.resolvePassed: reads the open
 *     requests and their findings, closes each one a fresh pass settles by
 *     one conditional write (open only) with its audit row (no actor, ids
 *     and the evidence time) in one transaction, leaves the rest; a lost
 *     race writes no audit row;
 *   - readForApi / readRemediation: a malformed id is a 404 before any read;
 *     the Center's scope first, the request read inside it; the answer
 *     carries the state and when it closed, never the note or a person;
 *   - the controller: one GET under exactly security:remediation:request,
 *     and the OpenAPI document lists it with the three states;
 *   - the findings service closes requests only after it wrote, and a
 *     failure there never fails the assessment;
 *   - apps/web/lib/remediation-routes.ts: pure; links only to existing
 *     console paths, the device and business ids only by their shape, the
 *     schedule prefill only as `business`, nothing for a control of another
 *     shape, and nothing a person cannot open.
 *
 *   cd apps/api && npx nest build && node scripts/unit-remediation-act.mjs
 */
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, '..', '..', '..');
const require = createRequire(join(here, '..', 'package.json'));
const dist = join(here, '..', 'dist');
require('reflect-metadata');
const R = require(join(dist, 'security-center/remediation-request.js'));
const K = require(join(dist, 'security-center/controls.js'));
const { API_SCOPES_KEY } = require(join(dist, 'apikeys/apikey-auth.guard.js'));
const { PublicApiController } = require(join(dist, 'public-api/public-api.controller.js'));
const { SecurityRequestsService } = require(join(dist, 'public-api/security-requests.service.js'));
const { SecurityRemediationRequestsService } = require(join(dist, 'security-center/security-remediation-requests.service.js'));
const { SecurityFindingsService } = require(join(dist, 'security-center/security-findings.service.js'));
const { METHOD_METADATA, PATH_METADATA } = require('@nestjs/common/constants');
const { RequestMethod } = require('@nestjs/common');
const spec = JSON.parse(readFileSync(join(ROOT, 'docs/contracts/public-api/openapi.json'), 'utf8'));
const sql = readFileSync(join(here, '..', 'prisma/migrations/0141_remediation_request_resolved/migration.sql'), 'utf8');

let pass = 0, fail = 0;
const check = (ok, name, detail = '') => { if (ok) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${name}${detail ? `\n      ${detail}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x);
const codeOf = async (p) => { try { await p; return null; } catch (e) { return e?.response?.code ?? e?.constructor?.name ?? String(e); } };
const actor = { userId: 'u-key', ip: '203.0.113.9', isPlatformAdmin: false };
const H = 3_600_000;

section('remediation-request.ts: the states, and when a fresh pass closes a request');
{
  check(J(R.REQUEST_STATES) === '["open","dismissed","resolved"]', 'three states, in order');
  check(sql.includes(`CHECK ("state" IN (${R.REQUEST_STATES.map((s) => `'${s}'`).join(', ')}))`), '0141 CHECKs the same states, in the same order');
  const req = { state: 'open', requestedAt: 1_000 };
  check(R.resolvesOn(req, { effective: 'pass', checkedAt: 2_000 }) === true, 'an open request and a fresh pass read after it: resolved');
  const no = [
    [{ effective: 'fail', checkedAt: 2_000 }, 'a failure'], [{ effective: 'unknown', checkedAt: 2_000 }, 'unknown (stale reads as unknown)'],
    [{ effective: 'not_applicable', checkedAt: 2_000 }, 'not applicable'], [{ effective: 'unsupported', checkedAt: 2_000 }, 'unsupported'],
    [{ effective: 'pass', checkedAt: 1_000 }, 'a pass read at the same moment'], [{ effective: 'pass', checkedAt: 500 }, 'a pass read before the request'], [null, 'no finding'],
  ];
  for (const [f, what] of no) check(R.resolvesOn(req, f) === false, `${what}: stays open`);
  check(R.resolvesOn({ state: 'dismissed', requestedAt: 1_000 }, { effective: 'pass', checkedAt: 2_000 }) === false
    && R.resolvesOn({ state: 'resolved', requestedAt: 1_000 }, { effective: 'pass', checkedAt: 2_000 }) === false, 'a dismissed or resolved request is never resolved again');
  check(R.closedAt({ state: 'open', dismissedAt: null, resolvedAt: null }) === null && R.closedAt({ state: 'dismissed', dismissedAt: 5, resolvedAt: null }) === 5
    && R.closedAt({ state: 'resolved', dismissedAt: null, resolvedAt: 7 }) === 7, 'closedAt: null while open, the dismissal or the resolution time');
  const c = K.CONTROLS.find((x) => x.id === 'win.defender.realtime');
  const now = Date.now();
  check(K.effectiveStatus(c, 'pass', new Date(now - c.freshnessMs - 60_000), now) === 'unknown', 'a pass past its control\'s freshness limit reads as unknown, so never resolves');
}

section('resolvePassed: one conditional write and its audit row per request a fresh pass settles');
{
  const ctl = 'win.defender.realtime', ctl2 = 'win.firewall.profile.public', ctl3 = 'win.uac.enabled';
  const asked = new Date(Date.now() - 2 * H);
  const mk = ({ lose = false } = {}) => {
    const log = [];
    const open = [
      { id: 'a'.repeat(32), tenantId: 't-1', customerId: 'biz-a', endpointId: 'ep-1', controlId: ctl, state: 'open', requestedAt: asked, note: 'secret note', externalRef: 'T-1' },
      { id: 'b'.repeat(32), tenantId: 't-1', customerId: 'biz-a', endpointId: 'ep-1', controlId: ctl2, state: 'open', requestedAt: asked, note: null, externalRef: null },
      { id: 'c'.repeat(32), tenantId: 't-1', customerId: 'biz-a', endpointId: 'ep-1', controlId: ctl3, state: 'open', requestedAt: asked, note: null, externalRef: null },
    ];
    const findings = [
      { id: 'f-1', controlId: ctl, status: 'pass', checkedAt: new Date(Date.now() - H) },
      { id: 'f-2', controlId: ctl2, status: 'fail', checkedAt: new Date(Date.now() - H) },
      { id: 'f-3', controlId: ctl3, status: 'pass', checkedAt: new Date(asked.getTime() - H) },
    ];
    const tx = {
      securityRemediationRequest: { updateMany: async (q) => { log.push(['updateMany', q]); return { count: lose ? 0 : 1 }; } },
      activityLog: { create: async (q) => { log.push(['activityLog', q]); return q.data; } },
      // 0.156 (§148): each close also inserts its insert-only close row (unit-remediation-webhooks.mjs checks it).
      securityRemediationClose: { create: async (q) => { log.push(['close', q]); return q.data; } },
    };
    const prisma = {
      securityRemediationRequest: { findMany: async (q) => { log.push(['findMany', q]); return open; } },
      endpointSecurityFinding: { findMany: async (q) => { log.push(['findings', q]); return findings; } },
      $transaction: async (fn) => { log.push(['tx']); return fn(tx); },
    };
    const audit = { entry: (e) => ({ ...e, entry: true }), logOrFail: async () => { throw new Error('not here'); } };
    return { svc: new SecurityRemediationRequestsService(prisma, {}, audit), log, findings };
  };
  let m = mk();
  const n = await m.svc.resolvePassed('ep-1');
  const upd = m.log.filter((l) => l[0] === 'updateMany');
  const aud = m.log.filter((l) => l[0] === 'activityLog');
  check(n === 1 && upd.length === 1 && aud.length === 1, 'of three open requests, only the one with a fresh pass read after it closes', J(m.log.map((l) => l[0])));
  check(J(m.log[0][1].where) === J({ endpointId: 'ep-1', state: 'open' }) && J(m.log[1][1].where) === J({ endpointId: 'ep-1', controlId: { in: [ctl, ctl2, ctl3] } }), 'it reads that computer\'s open requests, then their findings');
  check(J(upd[0][1].where) === J({ id: 'a'.repeat(32), state: 'open' }) && upd[0][1].data.state === 'resolved' && +upd[0][1].data.resolvedEvidenceAt === +m.findings[0].checkedAt && upd[0][1].data.resolvedAt instanceof Date,
    'the write is conditional on the request still being open, and records the passing reading\'s time', J(upd[0][1]));
  const e = aud[0][1].data;
  check(e.action === 'SECURITY_REMEDIATION_RESOLVED' && !('actorId' in e) && e.resourceId === 'a'.repeat(32) && e.customerId === 'biz-a'
    && J(Object.keys(e.meta).sort()) === J(['controlId', 'endpointId', 'evidenceAt', 'findingId', 'requestId', 'via']) && e.meta.via === 'finding_pass' && !J(e).includes('secret note') && !J(e).includes('T-1'),
    'its audit row: no actor, ids and the evidence time, never the note or the reference', J(e));
  check(m.log.indexOf(upd[0]) < m.log.indexOf(aud[0]) && m.log.filter((l) => l[0] === 'tx').length === 1, 'the write, then its audit row, in one transaction');
  m = mk({ lose: true });
  check(await m.svc.resolvePassed('ep-1') === 0 && !m.log.some((l) => l[0] === 'activityLog'), 'a request closed meanwhile (the conditional write lost): no audit row');
  const none = { securityRemediationRequest: { findMany: async () => [] }, endpointSecurityFinding: { findMany: async () => { throw new Error('read'); } } };
  check(await new SecurityRemediationRequestsService(none, {}, {}).resolvePassed('ep-1') === 0, 'no open request: nothing else is read');
}

section('Reading a request back through the public API');
{
  const row = { id: 'd'.repeat(32), tenantId: 't-1', customerId: 'biz-a', endpointId: 'ep-1', findingId: 'f-1', controlId: 'win.defender.realtime', apiKeyId: 'k-1', externalRef: 'T-9', note: 'keep this private',
    state: 'resolved', requestedAt: new Date(1_000), dismissedAt: null, dismissedById: null, resolvedAt: new Date(3_000), resolvedEvidenceAt: new Date(2_000) };
  const log = [];
  const prisma = { securityRemediationRequest: { findFirst: async (q) => { log.push(['findFirst', q]); return q.where.id === row.id ? row : null; } } };
  const rem = new SecurityRemediationRequestsService(prisma, {}, {});
  const center = { scope: async (a, s) => { log.push(['scope', s]); return { where: { scoped: true } }; } };
  const svc = new SecurityRequestsService({}, {}, center, { assertOpen: async () => { log.push(['pause']); } }, {}, rem);
  const v = await svc.readRemediation(actor, row.id);
  check(J(log.map((l) => l[0])) === J(['scope', 'findFirst']) && J(log[0][1]) === J({ customerId: null, siteId: null }) && J(log[1][1].where) === J({ id: row.id, endpoint: { scoped: true } }),
    'the Center\'s scope for the key\'s business, then the request inside it; no pause (a read)', J(log));
  check(v.state === 'resolved' && v.closedAt === new Date(3_000).toISOString() && v.resolvedEvidenceAt === new Date(2_000).toISOString() && v.hasNote === true,
    'the answer: the state, when it closed and the passing reading\'s time', J(v));
  check(!J(v).includes('keep this private') && !('note' in v) && !('dismissedById' in v) && !('apiKeyId' in v), 'never the note, who dismissed it or the key', J(v));
  log.length = 0;
  check(await codeOf(svc.readRemediation(actor, "x' OR 1=1")) === 'NotFoundException' && log.length === 0, 'a malformed id: 404 before anything is read');
  check(await codeOf(svc.readRemediation(actor, 'e'.repeat(32))) === 'NotFoundException', 'outside the scope: 404');
  const d = await rem.readForApi(row.id, { scoped: true }).then(() => null);
  void d;
  const dismissed = { ...row, state: 'dismissed', dismissedAt: new Date(4_000), dismissedById: 'u-9', resolvedAt: null, resolvedEvidenceAt: null };
  const rem2 = new SecurityRemediationRequestsService({ securityRemediationRequest: { findFirst: async () => dismissed } }, {}, {});
  const dv = await rem2.readForApi(row.id, { scoped: true });
  check(dv.state === 'dismissed' && dv.closedAt === new Date(4_000).toISOString() && dv.resolvedEvidenceAt === null && !J(dv).includes('u-9'), 'a dismissed request: when, never who', J(dv));
}

section('The controller and the OpenAPI document');
{
  const proto = PublicApiController.prototype;
  const meta = (k, m) => Reflect.getMetadata(k, proto[m]);
  check(meta(METHOD_METADATA, 'securityRemediationRequestRead') === RequestMethod.GET && meta(PATH_METADATA, 'securityRemediationRequestRead') === 'security/remediation-requests/:id', 'GET security/remediation-requests/:id');
  check(J(meta(API_SCOPES_KEY, 'securityRemediationRequestRead')) === '["security:remediation:request"]', 'under exactly security:remediation:request: the key that may ask reads back');
  const op = spec.paths['/api/v1/pub/v1/security/remediation-requests/{id}']?.get;
  const out = J(op?.responses?.['200'] ?? null);
  check(op && J(op['x-required-scopes']) === '["security:remediation:request"]' && /"resolved"/.test(out) && /"closedAt"/.test(out) && !/"note"|dismissedBy|fingerprint|basis/.test(out),
    'the document lists it with the three states and closedAt, and never a note or a person', out.slice(0, 300));
  const post = J(spec.paths['/api/v1/pub/v1/security/findings/{id}/remediation-requests']?.post?.responses?.['201'] ?? null);
  check(/"resolved"/.test(post) && /"closedAt"/.test(post), 'the request\'s answer documents the same states');
}

section('The findings service closes requests only after it wrote, and never fails an assessment over it');
{
  const src = readFileSync(join(here, '..', 'src/security-center/security-findings.service.ts'), 'utf8');
  check(/if \(written\) \{\s*try \{\s*await this\.remediation\.resolvePassed\(run\.endpointId\);\s*\} catch \(e\) \{/.test(src) && (src.match(/resolvePassed\(/g) ?? []).length === 1, 'one call, after a judgement was written, inside a catch');
  const calls = [];
  const svc = new SecurityFindingsService({}, {}, { reconcileEndpoint: async () => 0 }, { resolvePassed: async (id) => { calls.push(id); throw new Error('boom'); } });
  check(typeof svc.assess === 'function' && calls.length === 0, 'constructed with the remediation writer');
}

section('apps/web/lib/remediation-routes.ts: links only, to existing flows, by id shape');
{
  const ts = require(join(ROOT, 'apps/web/node_modules/typescript'));
  const src = readFileSync(join(ROOT, 'apps/web/lib/remediation-routes.ts'), 'utf8');
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  const mod = { exports: {} };
  new Function('module', 'exports', js)(mod, mod.exports);
  const L = mod.exports;
  const code = src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  check(!/^\s*import\b/m.test(src) && !/\brequire\s*\(/.test(js) && !/Date\.now|new Date|window\.|document\.|localStorage|fetch\(|axios|process\./.test(code), 'pure: no import, clock, window, storage or network');
  const all = { computersView: true, securityView: true };
  const req = { deviceId: 'cmdev0001', customerId: 'cmbiz0001', controlId: 'win.defender.signatures' };
  const r = L.fixRoutes(req, all);
  check(J(r.map((x) => x.kind)) === J(['updates', 'script', 'schedule', 'policy']), 'definition updates, a script, a schedule and a policy for Windows signatures', J(r.map((x) => x.kind)));
  check(J(r.map((x) => x.href)) === J(['/endpoints/cmdev0001?tab=patches', '/automation/scripts', '/automation/schedules/new?business=cmbiz0001', '/security/compliance/policies']), 'each an existing console path; the only prefills are the tab and the business', J(r.map((x) => x.href)));
  const pages = ['app/(app)/endpoints/[id]/page.tsx', 'app/(app)/automation/scripts/page.tsx', 'app/(app)/automation/schedules/new/page.tsx', 'app/(app)/security/compliance/policies/page.tsx'];
  const sched = readFileSync(join(ROOT, 'apps/web', pages[2]), 'utf8');
  check(pages.every((p) => { try { return !!readFileSync(join(ROOT, 'apps/web', p), 'utf8'); } catch { return false; } }) && /business: p\.get\('business'\)/.test(sched), 'every page exists, and the schedule page already reads ?business=');
  check(J(L.fixRoutes({ ...req, controlId: 'win.uac.enabled' }, all).map((x) => x.kind)) === J(['script', 'schedule', 'policy']), 'another Windows control: no updates link');
  check(J(L.fixRoutes({ ...req, controlId: 'mac.filevault.enabled' }, all).map((x) => x.kind)) === J(['policy']) && /only reads/.test(L.platformNote('mac.filevault.enabled'))
    && /Linux agent only reads/.test(L.platformNote('linux.firewall.active')) && L.platformNote('win.uac.enabled') === null, 'macOS and Linux: only the policy, and a note that the agent only reads');
  check(L.fixRoutes({ ...req, controlId: 'evil"><script>' }, all).length === 0 && L.fixRoutes({ ...req, deviceId: '../admin' }, all).length === 0 && L.fixRoutes({ ...req, controlId: 'javascript:alert(1)' }, all).length === 0,
    'a control or device id of another shape: nothing');
  check(!L.fixRoutes({ ...req, customerId: 'a/b?c' }, all).some((x) => x.kind === 'schedule') && !L.fixRoutes({ ...req, customerId: null }, all).some((x) => x.kind === 'schedule'), 'a customer id of another shape, or none: no schedule link');
  check(J(L.fixRoutes(req, { computersView: false, securityView: true }).map((x) => x.kind)) === J(['policy']) && J(L.fixRoutes(req, { computersView: true, securityView: false }).map((x) => x.kind)) === J(['updates', 'script', 'schedule']),
    'nothing the person cannot open is drawn');
  check(r.every((x) => /approv|changes nothing|confirm/i.test(x.description)), 'each says what it still asks for, or that it changes nothing', J(r.map((x) => x.description)));
  const card = readFileSync(join(ROOT, 'apps/web/components/endpoints/workspace/remediation-requests-card.tsx'), 'utf8');
  check((card.match(/useMutation\(/g) ?? []).length === 1 && /fixRoutes\(request, access\)/.test(card) && !/dangerouslySetInnerHTML/.test(card), 'the card draws the links and still has one mutation (dismiss)');
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);
